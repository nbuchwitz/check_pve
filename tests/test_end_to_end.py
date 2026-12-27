"""End-to-end tests against a fake API."""

import shlex
import sys
import time
from typing import Any, Dict
from unittest.mock import MagicMock, patch

import pytest

from check_pve import CheckState, main

GIB = 2**30
NOW = int(time.time())
VM = {
    "type": "qemu",
    "name": "web",
    "vmid": 100,
    "node": "n1",
    "status": "running",
    "cpu": 0.1,
    "mem": 1,
    "maxmem": 10,
    "disk": 0,
    "maxdisk": 10,
}
NODES = [{"type": "node", "node": "n1", "status": "online"}]
HALF_USED_MEMORY = {"nodes/n1/status": {"memory": {"used": 4 * GIB, "total": 8 * GIB}}}


def service(name: str, state: str, active_state: str) -> Dict[str, Any]:
    """Build the API response for one enabled service."""
    return {
        "nodes/n1/services": [
            {
                "name": name,
                "desc": name,
                "state": state,
                "active-state": active_state,
                "unit-state": "enabled",
            }
        ]
    }


@pytest.mark.parametrize(
    "args, api, exit_code, expected_output",
    [
        pytest.param(
            "-m services -n n1",
            service("pveproxy", "failed", "failed"),
            2,
            "pveproxy",
            id="crashed service",
        ),
        pytest.param(
            "-m services -n n1",
            service("corosync", "dead", "inactive"),
            0,
            "All services are running",
            id="corosync on standalone node",
        ),
        pytest.param(
            "-m vm -n n2 --name web -w 50",
            {"cluster/resources": [VM]},
            1,
            "instead of 'n2'",
            id="vm on wrong node with usage below thresholds",
        ),
        pytest.param(
            "-m memory -n n1 -w usage:40",
            HALF_USED_MEMORY,
            1,
            "usage=50.0%;40.0;",
            id="named threshold",
        ),
        pytest.param(
            "-m memory -n n1 -w 80 -c 90",
            HALF_USED_MEMORY,
            0,
            "used=4096.0MiB;;;",
            id="percent threshold is not applied to used MiB",
        ),
        pytest.param(
            "-m storage -n n1 --name nfs",
            {
                "nodes/n1/storage": [{"storage": "nfs", "active": 0}],
                "nodes/n1/storage/nfs/status": {"active": 0, "used": 0, "total": 0},
            },
            2,
            "is inactive",
            id="offline storage",
        ),
        pytest.param(
            "-m zfs-fragmentation -n n1 -c fragmentation_rpool:50",
            {"nodes/n1/disks/zfs": [{"name": "rpool", "frag": 70}, {"name": "tank", "frag": 70}]},
            2,
            "1 of 2 ZFS pools",
            id="threshold for one zfs pool",
        ),
        pytest.param(
            "-m snapshot-age --name db -c 10",
            {
                "cluster/resources": [VM, {**VM, "name": "db", "vmid": 101}],
                "nodes/n1/qemu/100/snapshot": [{"name": "old", "snaptime": NOW - 999}],
                "nodes/n1/qemu/101/snapshot": [{"name": "current"}],
            },
            0,
            "No snapshots of 'db'",
            id="old snapshot of another vm",
        ),
        pytest.param(
            "-m certificate",
            {
                "cluster/resources": [
                    {"type": "node", "node": "n1"},
                    {"type": "node", "node": "n2"},
                ],
                "nodes/n1/certificates/info": [
                    {"filename": "pve-ssl.pem", "notafter": NOW + 90 * 86400}
                ],
                "nodes/n2/certificates/info": [],
            },
            3,
            "n2",
            id="certificate of one node missing",
        ),
        pytest.param(
            "-m replication -n n1",
            {"nodes/n1/replication": [{"id": "100-0", "guest": 100, "fail_count": 0}]},
            0,
            "No failed replication jobs",
            id="replication job which never ran",
        ),
        pytest.param(
            "-m cluster",
            {"cluster/status": [{"unexpected": "data"}]},
            3,
            "Unexpected error",
            id="unexpected api data is not a warning",
        ),
        pytest.param(
            "-m backup --ignore-no-backup",
            {
                "cluster/resources": NODES,
                "nodes/n1/tasks": [{"type": "vzdump", "status": "WARNINGS: 1", "starttime": NOW}],
            },
            0,
            "1 backup tasks successful, 0 backup tasks failed",
            id="backup finished with warnings",
        ),
        pytest.param(
            "-m backup",
            {
                "cluster/resources": NODES,
                "nodes/n1/tasks": [{"type": "vzdump", "status": "job errors", "starttime": NOW}],
                "cluster/backup-info/not-backed-up": [{"vmid": 100}],
            },
            2,
            "not covered by any backup schedule: 100",
            id="failed backup and guest without backup",
        ),
        pytest.param(
            "-m task-queue -w 1 -c 2",
            {
                "cluster/tasks": [
                    {"type": "x", "node": "n1", "status": "error", "starttime": NOW - 60}
                ]
                * 3
            },
            2,
            "failed_tasks=3;1.0;2.0;",
            id="unnamed critical threshold is no time window",
        ),
        pytest.param(
            "-m task-queue -w failed_tasks:5 -c failed_tasks:10",
            {
                "cluster/tasks": [
                    {"type": "x", "node": "n1", "status": "error", "starttime": NOW - 60}
                ]
                * 3
            },
            0,
            "3 tasks failed",
            id="failed tasks below thresholds",
        ),
        pytest.param(
            "-m task-queue -c running:2",
            {
                "cluster/tasks": [
                    {"type": "x", "node": "n1", "status": "error", "starttime": NOW - 60}
                ]
                + [{"type": "x", "node": "n1", "starttime": NOW - 60}] * 3
            },
            2,
            "3 tasks running",
            id="failed task does not hide too many running tasks",
        ),
        pytest.param(
            "-m task-queue -c delta:30",
            {
                "cluster/resources": NODES,
                "nodes/n1/tasks": [
                    {"type": "x", "node": "n1", "status": "error", "starttime": NOW - 60},
                    {"type": "x", "node": "n1", "status": "RUNNING", "starttime": NOW},
                ],
            },
            0,
            "1 tasks running (1 x) within the last 30.0s",
            id="failed task outside of time window",
        ),
        pytest.param(
            "-m task-queue",
            {"cluster/tasks": []},
            0,
            "0 tasks running",
            id="empty task list",
        ),
        pytest.param(
            "-m updates -n n1 -w 1 -c 3",
            {"nodes/n1/apt/update": [{}] * 4},
            2,
            "4 pending updates",
            id="critical number of updates",
        ),
        pytest.param(
            "-m updates -n n1 -w 5 -c 10",
            {"nodes/n1/apt/update": [{}] * 4},
            0,
            "4 pending updates",
            id="updates below thresholds",
        ),
        pytest.param(
            "-m vm-status --name web",
            {"cluster/resources": [VM]},
            0,
            "'web' is running",
            id="vm-status without node",
        ),
        pytest.param(
            "-m memory",
            {},
            3,
            "requires node name",
            id="missing node",
        ),
        pytest.param(
            "-m memory -n n1 -w 90 -c 80",
            {},
            3,
            "Critical value must be greater",
            id="critical threshold below warning",
        ),
        pytest.param(
            "-m zfs-fragmentation -n n1 -c fragmentation_VM-Data:50",
            {"nodes/n1/disks/zfs": [{"name": "VM-Data", "frag": 70}]},
            2,
            "1 of 1 ZFS pools",
            id="threshold for name with uppercase and hyphen",
        ),
        pytest.param(
            "-m vm --name web -c cpu:10:20",
            {},
            3,
            "Invalid threshold format",
            id="threshold with trailing garbage",
        ),
        pytest.param(
            "-m backup --ignore-pools test",
            {
                "cluster/resources": NODES,
                "nodes/n1/tasks": [],
                "cluster/backup-info/not-backed-up": [{"vmid": 100}],
                "pools": 403,
                "pools/test": 403,
            },
            1,
            "Unable to fetch members of pool 'test'",
            id="pool without permission",
        ),
        pytest.param(
            "-m snapshot-age -c 10",
            {"cluster/resources": []},
            3,
            "VM.Audit",
            id="no permission for any guest",
        ),
        pytest.param(
            "-m backup --ignore-no-backup",
            {
                "cluster/resources": NODES,
                "nodes/n1/tasks": [
                    {"type": "vzdump", "status": "job errors", "starttime": NOW - 2 * 86400}
                ],
            },
            0,
            "0 backup tasks failed within the last 86400.0s",
            id="failed backup two days ago",
        ),
        pytest.param(
            "-m backup --ignore-no-backup",
            {
                "cluster/resources": NODES + [{"type": "node", "node": "n2", "status": "offline"}],
                "nodes/n1/tasks": [],
            },
            3,
            "Could not fetch tasks of node(s): n2",
            id="backups of offline node",
        ),
        pytest.param(
            "-m services -n n1",
            service("pveproxy", "reload", "reloading"),
            0,
            "All services are running",
            id="service is reloading",
        ),
        pytest.param(
            "-m services -n n1",
            service("postfix", "exited", "active"),
            0,
            "All services are running",
            id="finished oneshot service",
        ),
        pytest.param(
            "-m replication -n n1",
            {"nodes/n1/replication": [{"id": "100-0", "guest": 100, "fail_count": 2}]},
            1,
            "GUEST: 100, FAIL_COUNT: 2",
            id="failed replication without error message",
        ),
        pytest.param(
            "-m disk-health -n n1",
            {"nodes/n1/disks/list": [{"devpath": "/dev/sda"}]},
            1,
            "1 of 1 disks have unknown health status",
            id="disk without health status",
        ),
        pytest.param(
            "-m network-status -n n1",
            {"nodes/n1/network": [{"iface": "vmbr0", "type": "OVSBridge"}]},
            2,
            "'vmbr0' is down",
            id="ovs bridge is down",
        ),
        pytest.param(
            "-m network-status -n n1",
            {
                "nodes/n1/network": [
                    {"iface": "bond0", "type": "OVSBond", "ovs_bonds": "eno1 eno2"},
                    {"iface": "eno1", "type": "eth", "active": 1},
                    {"iface": "eno2", "type": "eth"},
                ]
            },
            1,
            "'bond0' degraded: 1/2",
            id="degraded ovs bond",
        ),
        pytest.param(
            "-m backup --ignore-pools parent/child",
            {
                "cluster/resources": NODES,
                "nodes/n1/tasks": [],
                "cluster/backup-info/not-backed-up": [{"vmid": 100}],
                "pools": [{"poolid": "parent/child", "members": [{"vmid": 100}]}],
            },
            0,
            "0 backup tasks failed",
            id="guest in ignored nested pool",
        ),
        pytest.param(
            "-m network-status -n n1",
            {"nodes/n1/network": [{"iface": "eno1", "type": "eth", "active": 1}]},
            0,
            "SDN.Audit",
            id="no permission for bridges",
        ),
    ],
)
def test_exit_code_and_output(
    args: str,
    api: Dict[str, Any],
    exit_code: int,
    expected_output: str,
    capsys: pytest.CaptureFixture,
) -> None:
    """Check exit code and output."""

    def fake_get(url: str, **kwargs: Any) -> MagicMock:
        data = api[url.split("/api2/json/")[1]]
        if isinstance(data, int):
            return MagicMock(ok=False, status_code=data, reason="error")
        params = kwargs.get("params") or {}
        if "since" in params:
            data = [task for task in data if task["starttime"] >= params["since"]]
        return MagicMock(ok=True, json=lambda: {"data": data})

    argv = ["check_pve.py", "-e", "pve", "-u", "icinga@pve", "-t", "id=secret", *shlex.split(args)]
    with patch.object(sys, "argv", argv), patch("check_pve.requests.get", fake_get):
        with pytest.raises(SystemExit) as result:
            main()

    output = capsys.readouterr().out
    assert output.startswith(f"{CheckState(exit_code).name} - ")
    assert expected_output in output
    assert result.value.code == exit_code
