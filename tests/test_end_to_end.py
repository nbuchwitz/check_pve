"""End-to-end tests against a fake API."""

import json
import re
import shlex
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from unittest.mock import MagicMock, patch

import pytest
import requests

from check_pve import CHECK_MODES, PBS, PVE, CheckState, main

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
GROUP_100 = {
    "backup-type": "vm",
    "backup-id": "100",
    "last-backup": NOW - 86400,
    "files": ["index.json.blob"],
}
GROUP_101 = {**GROUP_100, "backup-type": "ct", "backup-id": "101", "last-backup": NOW - 2 * 86400}
BACKUP_GROUPS = {
    "admin/datastore": [{"store": "ds1"}],
    "admin/datastore/ds1/namespace": [{"ns": ""}, {"ns": "ns1"}],
    "admin/datastore/ds1/groups": [{**GROUP_100, "ns": ""}, {**GROUP_101, "ns": "ns1"}],
}
# Jobs without state are running or never ran
PBS_JOBS = {
    "admin/gc": [{"store": "ds1", "last-run-state": "OK"}],
    "admin/prune": [{"store": "ds1", "id": "p-1"}],
    "admin/verify": [],
    "admin/sync": [],
}
# An estimate in the past means that the usage does not grow
DATASTORE = {"store": "ds1", "total": 110, "used": 50, "avail": 50, "estimated-full-date": 1}
PERMISSIONS = {
    "/": {"Sys.Audit": 1},
    "/nodes": {"Sys.Audit": 1},
    "/storage": {"Datastore.Audit": 1},
    "/vms": {"VM.Audit": 1},
    "/sdn/zones/localnetwork": {"SDN.Audit": 1},
    "/pool": {"Pool.Audit": 0},
}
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


def guest(vmid: int, name: str, mem: int = 10, **values: object) -> Dict[str, Any]:
    """Get a guest as listed in cluster/resources."""
    return {
        "type": "qemu",
        "vmid": vmid,
        "name": name,
        "node": "n1",
        "status": "running",
        "cpu": 0.01,
        "mem": mem * GIB,
        "maxmem": 100 * GIB,
        "disk": 5 * GIB,
        "maxdisk": 100 * GIB,
        **values,
    }


def minute(timestamp: float) -> str:
    """Get the local time as shown in the output."""
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(timestamp))


def failed_backup(node: str, starttime: float = NOW) -> Dict[str, Any]:
    """Get a failed backup task, its log is at nodes/<node>/tasks/UPID/log."""
    return {
        "type": "vzdump",
        "node": node,
        "upid": "UPID",
        "id": "",
        "starttime": starttime,
        "status": "job errors",
    }


def run(
    args: str,
    api: Dict[str, Any],
    capsys: pytest.CaptureFixture,
    timeouts: Optional[List[float]] = None,
) -> Tuple[int, str]:
    """Run the plugin against a fake API and return exit code and output."""

    def fake_get(url: str, params: Optional[Dict] = None, **kwargs: object) -> MagicMock:
        if timeouts is not None:
            timeouts.append(kwargs["timeout"])
        path = url.split("/api2/json/")[1]
        data = api.get(path, 403) if path.endswith("/log") else {"cluster/backup": [], **api}[path]
        if isinstance(data, Exception):
            raise data
        if isinstance(data, bytes):
            return MagicMock(ok=True, json=lambda: json.loads(data))
        if isinstance(data, int):
            return MagicMock(ok=False, status_code=data, reason="error")
        params = params or {}
        if path == "cluster/resources" and params.get("type") == "vm":
            data = [item for item in data if item.get("type") != "node"]
        if "since" in params:
            data = [task for task in data if task["starttime"] >= params["since"]]
        if "ns" in params:
            if params["ns"] == "slow":
                raise requests.exceptions.ReadTimeout
            if params["ns"] == "partial":
                raise requests.exceptions.ConnectionError("Read timed out.")
            if params["ns"] == "broken":
                return MagicMock(ok=False, status_code=500, reason="error")
            data = [group for group in data if group["ns"] == params["ns"]]
        if "iterations" in params:
            data = [event for event in data if event["timestamp"] > params["starttime"]]
            data = data[: params["iterations"]]
        if params.get("limit"):
            data = data[: params["limit"]]
        return MagicMock(ok=True, json=lambda: {"data": data})

    argv = ["check_pve.py", "-e", "pve", "-u", "icinga@pve", "-t", "id=secret", *shlex.split(args)]
    with patch.object(sys, "argv", argv), patch("check_pve.requests.get", fake_get):
        with pytest.raises(SystemExit) as result:
            main()

    return result.value.code, capsys.readouterr().out


def test_guest_named_like_template(capsys: pytest.CaptureFixture) -> None:
    """Prefer a guest over a template with the same name."""
    template = guest(101, "web", template=1, status="stopped")
    code, output = run("-m vm-status --name web", {"cluster/resources": [template, VM]}, capsys)
    assert code == 0
    assert "is running" in output


def test_storage_with_host_vmid(capsys: pytest.CaptureFixture) -> None:
    """Icinga can pass a host VMID to a storage service."""
    api = {"nodes/n1/storage": [{"storage": "x", "active": 1, "used": 1, "total": 2}]}
    code, output = run("-m storage -n n1 --name x --vmid 5", api, capsys)
    assert code == 0
    assert "Usage of storage 'x' is 50.0 %" in output


@pytest.mark.parametrize("args", ["-c memory:90", "--vmid 101 --expected-vm-status stopped"])
def test_guest_without_capacity(args: str, capsys: pytest.CaptureFixture) -> None:
    """A missing disk limit must not hide another alert."""
    guests = [guest(100, "db", mem=95), guest(101, "ct", type="lxc", maxdisk=0)]
    code, output = run(f"-m vm {args}", {"cluster/resources": guests}, capsys)
    assert code == 2
    assert "memory" in output
    assert "disk" not in output


def test_absolute_guest_usage_without_capacity(capsys: pytest.CaptureFixture) -> None:
    """Absolute limits still apply when only the used space is known."""
    vm = guest(101, "ct", type="lxc", maxdisk=0)
    args = "-m vm --vmid 101 -M --unit GiB -c disk:4"
    code, output = run(args, {"cluster/resources": [vm]}, capsys)
    assert code == 2
    assert output.rstrip().endswith("disk=5.0GiB;;4.0;0;")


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
            "-m memory -n n1 -w used:3000 -c 90",
            HALF_USED_MEMORY,
            1,
            "Memory usage is 50.0 %|usage=50.0%;;90.0;0; used=4096.0MiB;3000.0;;0;8192.0",
            id="thresholds with different units",
        ),
        pytest.param(
            "-m memory -n n1 -M -w 3000 -c used:2000",
            HALF_USED_MEMORY,
            3,
            "Critical value must be greater",
            id="wrong order of thresholds with the same unit",
        ),
        pytest.param(
            "-m memory -n n1 -c usgae:10",
            HALF_USED_MEMORY,
            3,
            "--mode memory has no threshold 'usgae' (available: usage, used)",
            id="typo in threshold name",
        ),
        pytest.param(
            "-m zfs-fragmentation -n n1 -c fragmentation:50",
            {"nodes/n1/disks/zfs": [{"name": "rpool", "frag": 70}]},
            3,
            "(available: fragmentation_<pool>)",
            id="threshold name without zfs pool",
        ),
        pytest.param(
            "-m snapshot-age -c snapshot_age_web:10",
            {},
            3,
            "(available: snapshot_age_<guest>_<snapshot>)",
            id="threshold name without snapshot",
        ),
        pytest.param(
            "-m backup -w delta:3600",
            {},
            3,
            "delta) can only be set with --critical",
            id="time frame as warning threshold",
        ),
        pytest.param(
            "-m vm --vmid 100 --name ''",
            {},
            3,
            "argument --name: must not be empty",
            id="empty name",
        ),
        pytest.param(
            "-m snapshot-age -n ''",
            {},
            3,
            "argument -n/--node: must not be empty",
            id="empty node",
        ),
        pytest.param(
            "--product pbs -m backup",
            {
                "nodes/localhost/tasks": [
                    {
                        "worker_type": "backup",
                        "worker_id": "ds1:vm/1",
                        "starttime": NOW,
                        "status": "command 'a | b --threads=1' failed",
                    }
                ]
            },
            2,
            "- ds1:vm/1: command 'a / b --threads=1' failed",
            id="pipe in message",
        ),
        pytest.param(
            "--product pbs -m jobs --name ds1 --ignore-datastore ds1",
            {},
            3,
            "'ds1' can not be selected with --name and ignored",
            id="datastore selected and ignored",
        ),
        pytest.param(
            "-m storage -n n1 --name nfs --ignore-storage nfs",
            {},
            3,
            "'nfs' can not be selected with --name and ignored",
            id="storage selected and ignored",
        ),
        pytest.param(
            "-m vm -n n1 -w memory:80 -c memory:90,memory_104:98 "
            "--ignore-vmid 105 --ignore-pools lab",
            {
                "cluster/resources": [
                    guest(101, "web", mem=85),
                    guest(104, "db", mem=95),
                    guest(105, "ignored", mem=99),
                    guest(106, "ignored pool", mem=99),
                    guest(107, "other node", mem=99, node="n2"),
                    guest(108, "template", status="stopped", template=1),
                    guest(110, "test", status="stopped"),
                    guest(111, "ct", type="lxc"),
                ],
                "nodes/n1/qemu/110/config": {"name": "test"},
                "pools": [{"members": [{"vmid": 106}, {"storage": "local"}]}],
            },
            1,
            "2 of 4 guests have problems, 3 running, 1 stopped:\n"
            "- web (101): running, CPU 1.0 %, memory 85.0 % (WARNING)\n"
            "- db (104): running, CPU 1.0 %, memory 95.0 % (WARNING)\n"
            "- test (110): stopped\n"
            "- ct (111): running, CPU 1.0 %, memory 10.0 %, disk 5.0 %|cpu_101=1.0%;;;0;",
            id="all guests of a node",
        ),
        pytest.param(
            "-m vm-status",
            {
                "cluster/resources": [
                    guest(101, "web"),
                    guest(102, "crashed", status="stopped"),
                    guest(103, "timeout", status="stopped"),
                    guest(104, "after timeout", status="stopped"),
                    guest(105, "offline node", status="unknown"),
                ],
                "nodes/n1/qemu/102/config": {"onboot": 1},
                "nodes/n1/qemu/103/config": requests.exceptions.ReadTimeout(),
            },
            2,
            "- crashed (102): stopped, but starts at boot (CRITICAL)\n"
            "- timeout (103): stopped, could not check if it starts at boot (UNKNOWN)\n"
            "- after timeout (104): stopped, could not check if it starts at boot (UNKNOWN)\n"
            "- offline node (105): unknown (UNKNOWN)\n- web (101): running\n",
            id="status of all guests",
        ),
        pytest.param(
            "-m vm-status --expected-vm-status running",
            {"cluster/resources": [guest(101, "web"), guest(102, "test", status="stopped")]},
            2,
            "- test (102): stopped, expected running (CRITICAL)",
            id="all guests have to be running",
        ),
        pytest.param(
            "-m vm -n n2",
            {
                "cluster/resources": [
                    guest(101, "web"),
                    guest(0, "", type="node", node="n2", template=1),
                ]
            },
            0,
            "No guests to check on node 'n2'",
            id="node without guests",
        ),
        pytest.param(
            "-m vm --ignore-pools lab",
            {"cluster/resources": [guest(106, "web")], "pools": 403, "pools/lab": 403},
            3,
            "Unable to fetch members of pool 'lab'",
            id="all guests with unreadable pool",
        ),
        pytest.param(
            "-m vm -c memory_web:90",
            {},
            3,
            "has no threshold 'memory_web'",
            id="threshold with guest name",
        ),
        pytest.param(
            "-m vm",
            {"cluster/resources": [], "access/permissions": {"/vms": {}}},
            3,
            "No guests found (requires the 'VM.Audit' permission)",
            id="all guests without permission",
        ),
        pytest.param(
            "-m task-queue -w running:10 -c running_tasks:5",
            {},
            3,
            "Critical value must be greater",
            id="inverted thresholds of short form",
        ),
        pytest.param(
            "--product pbs -m datastore -w usage_ds1:90 -c usage:80",
            {},
            3,
            "Critical value must be greater",
            id="inverted thresholds of one datastore",
        ),
        pytest.param(
            "--product pbs -m datastore --ignore-datastore ds1",
            {
                "admin/datastore": [{"store": "ds1"}],
                "status/datastore-usage": [{"store": "ds1", "total": 100, "used": 1, "avail": 99}],
            },
            3,
            "All datastores are ignored",
            id="all datastores ignored",
        ),
        pytest.param(
            "-m certificate -w 3",
            {},
            3,
            "must be lower than warning value (warning: 3.0, critical: 7)",
            id="certificate warning below default critical",
        ),
        pytest.param(
            "-m backup -c delta:0 --ignore-no-backup",
            {
                "cluster/resources": [{"type": "node", "node": "n1", "status": "online"}],
                "nodes/n1/tasks": [],
            },
            0,
            "within the last 0.0s",
            id="backup time frame of zero",
        ),
        pytest.param(
            "-m replication -n n1 -c duration_100-0:10",
            {},
            3,
            "has no threshold 'duration_100-0' (available: none)",
            id="threshold for a metric which is not checked",
        ),
        pytest.param(
            "-m storage -n n1 --name nfs",
            {"nodes/n1/storage": [{"storage": "nfs", "active": 0, "used": 0, "total": 0}]},
            2,
            "is inactive",
            id="offline storage",
        ),
        pytest.param(
            "-m storage -n n1 --name nfs -w 80 -c 90",
            {
                "nodes/n1/storage": [
                    {"storage": "local", "active": 1, "used": 10 * GIB, "total": 100 * GIB},
                    {"storage": "nfs", "active": 1, "used": 95 * GIB, "total": 100 * GIB},
                ]
            },
            2,
            "Usage of storage 'nfs' is 95.0 %|usage=95.0%;80.0;90.0;",
            id="full storage",
        ),
        pytest.param(
            "-m storage -n n1 -w 80 -c usage:90,usage_nfs:97 --ignore-storage usb",
            {
                "nodes/n1/storage": [
                    {"storage": "local", "active": 1, "used": 10 * GIB, "total": 100 * GIB},
                    {"storage": "nfs", "active": 1, "used": 95 * GIB, "total": 100 * GIB},
                    {"storage": "iscsi", "active": 1, "used": 0, "total": 0},
                    {"storage": "usb", "active": 0},
                    {"storage": "old", "active": 0, "enabled": 0},
                ]
            },
            1,
            "1 of 3 storages have problems:\n- local: 10.0 % used\n"
            "- nfs: 95.0 % used (WARNING)\n- iscsi: available|usage_local=10.0%;80.0;90.0;",
            id="all storages",
        ),
        pytest.param(
            "-m storage -n n1",
            {
                "nodes/n1/storage": [
                    {"storage": "local", "active": 1, "used": 10 * GIB, "total": 100 * GIB},
                    {"storage": "nfs", "active": 0},
                ]
            },
            2,
            "- nfs: inactive (CRITICAL)",
            id="one of all storages inactive",
        ),
        pytest.param(
            "-m storage -n n1",
            {"nodes/n1/storage": []},
            3,
            "No storages found on node 'n1'",
            id="no storages",
        ),
        pytest.param(
            "-m storage -n n1 --ignore-storage local",
            {"nodes/n1/storage": [{"storage": "local", "active": 1, "used": 1, "total": 2}]},
            3,
            "All storages on node 'n1' are disabled or ignored",
            id="all storages ignored",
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
            "-m snapshot-age -c 10",
            {
                "cluster/resources": [
                    {"type": "qemu", "vmid": 100, "name": "web", "node": "n1"},
                    {"type": "lxc", "vmid": 101, "name": "db", "node": "n2"},
                ],
                "nodes/n1/qemu/100/snapshot": 595,
                "nodes/n2/lxc/101/snapshot": [{"name": "old", "snaptime": NOW - 999}],
            },
            2,
            "is CRITICAL\nCould not read snapshots of: all guests on node 'n1'",
            id="old snapshot and offline node",
        ),
        pytest.param(
            "-m snapshot-age -c 10",
            {
                "cluster/resources": [
                    {"type": "qemu", "vmid": 100, "name": "web", "node": "n1"},
                    {"type": "lxc", "vmid": 101, "name": "db", "node": "n2"},
                ],
                "nodes/n1/qemu/100/snapshot": [{"name": "old", "snaptime": NOW - 999}],
                "nodes/n2/lxc/101/snapshot": requests.exceptions.ReadTimeout(),
            },
            2,
            "is CRITICAL\nCould not read snapshots of: 101 (no response",
            id="old snapshot and timeout",
        ),
        pytest.param(
            "-m certificate",
            {
                "cluster/resources": [
                    {"type": "node", "node": "n1", "status": "online"},
                    {"type": "node", "node": "n2", "status": "online"},
                ],
                "nodes/n1/certificates/info": [{"filename": "pve-ssl.pem", "notafter": NOW - 999}],
                "nodes/n2/certificates/info": requests.exceptions.ReadTimeout(),
            },
            2,
            "expired: n1/pve-ssl.pem\nCould not fetch certificate of node(s): n2",
            id="expired certificate and timeout",
        ),
        pytest.param(
            "-m certificate -w days_left:60 -c days_left:14",
            {
                "cluster/resources": [{"type": "node", "node": "n1"}],
                "nodes/n1/certificates/info": [
                    {"filename": "pve-ssl.pem", "notafter": NOW + 40.5 * 86400}
                ],
            },
            1,
            "expires in 40 days|days_left=40;60.0:;14.0:;0;",
            id="certificate with threshold name",
        ),
        pytest.param(
            "-m backup --ignore-no-backup",
            {
                "cluster/resources": [
                    {"type": "node", "node": "n1", "status": "online"},
                    {"type": "node", "node": "n2", "status": "online"},
                ],
                "nodes/n1/tasks": [failed_backup("n1")],
                "nodes/n2/tasks": requests.exceptions.ReadTimeout(),
            },
            2,
            "Could not fetch tasks of node(s): n2",
            id="failed backup and timeout",
        ),
        pytest.param(
            "-m backup -n n1",
            {
                "cluster/resources": [
                    {"type": "node", "node": "n1", "status": "online"},
                    {"type": "node", "node": "n2", "status": "online"},
                ],
                "nodes/n1/tasks": [failed_backup("n1")],
                "cluster/backup-info/not-backed-up": 500,
            },
            2,
            "Could not check for guests without backup",
            id="failed backup and unreadable backup schedule",
        ),
        pytest.param(
            "-m backup -n n1 --ignore-pools test",
            {
                "cluster/resources": [{"type": "node", "node": "n1", "status": "online"}],
                "nodes/n1/tasks": [failed_backup("n1")],
                "cluster/backup-info/not-backed-up": [{"vmid": 100}],
                "pools": [],
                "pools/test": 500,
            },
            2,
            "Unable to fetch members of pool 'test'",
            id="failed backup and unknown pool",
        ),
        pytest.param(
            "-m backup --ignore-no-backup",
            {
                "cluster/resources": [
                    {"type": "node", "node": "n1", "status": "online"},
                    {"type": "node", "node": "n2", "status": "online"},
                ],
                "nodes/n1/tasks": [{**failed_backup("n1", NOW - 60), "status": "hook failed"}],
                "nodes/n2/tasks": [failed_backup("n2", NOW - 120)],
                "nodes/n1/tasks/UPID/log": [
                    {"n": 1, "t": "INFO: Starting Backup of VM 101 (qemu)"},
                    {"n": 2, "t": "ERROR: VM 101 not running"},
                    {"n": 3, "t": "ERROR: Backup of VM 101 failed - no space left"},
                    {"n": 4, "t": "INFO: Finished Backup of VM 102 (00:00:05)"},
                    {"n": 5, "t": "ERROR: Backup of VM 103 failed - timeout"},
                    {"n": 6, "t": "TASK ERROR: job errors"},
                ],
                "nodes/n2/tasks/UPID/log": 403,
            },
            2,
            "0 backup tasks successful, 2 backup tasks failed within the last 86400.0s\n"
            f"- Guest 101 on node 'n1' at {minute(NOW - 60)}: no space left\n"
            f"- Guest 103 on node 'n1' at {minute(NOW - 60)}: timeout\n"
            f"- Job on node 'n1' at {minute(NOW - 60)}: hook failed\n"
            f"- Job on node 'n2' at {minute(NOW - 120)}: job errors",
            id="reasons of failed backups",
        ),
        pytest.param(
            "--product pbs -m jobs",
            {
                "admin/gc": [{"store": "ds1", "last-run-state": "error"}],
                "admin/prune": 500,
                "admin/verify": [],
                "admin/sync": requests.exceptions.ReadTimeout(),
            },
            2,
            "Could not read: Prune, Sync (no response",
            id="failed job and unreadable jobs",
        ),
        pytest.param(
            "-m network-status -n n1",
            {
                "nodes/n1/network": [{"iface": "eno1", "type": "eth", "autostart": 1}],
                "access/permissions": 500,
            },
            2,
            "Interface 'eno1' is down",
            id="interface down and unreadable permissions",
        ),
        pytest.param(
            "-m snapshot-age -c 10",
            {
                "cluster/resources": [VM, {**VM, "name": "db", "vmid": 101}],
                "nodes/n1/qemu/100/snapshot": None,
                "nodes/n1/qemu/101/snapshot": [{"name": "old", "snaptime": NOW - 999}],
            },
            2,
            "is CRITICAL\nCould not read snapshots of: 100",
            id="old snapshot and guest without data",
        ),
        pytest.param(
            "-m snapshot-age -c 10",
            {
                "cluster/resources": [VM, {**VM, "name": "db", "vmid": 101}],
                "nodes/n1/qemu/100/snapshot": [{"name": "old", "snaptime": NOW - 999}],
                "nodes/n1/qemu/101/snapshot": [{"name": "new"}],
            },
            2,
            "is CRITICAL\nCould not read snapshots of: 101 (no time for 'new')",
            id="old snapshot and snapshot without time",
        ),
        pytest.param(
            "-m snapshot-age -c 10",
            {
                "cluster/resources": [
                    {"type": "qemu", "vmid": 100, "name": "web", "node": "n1"},
                    {"type": "lxc", "vmid": 101, "name": "db", "node": "n2"},
                ],
                "nodes/n1/qemu/100/snapshot": 500,
                "nodes/n2/lxc/101/snapshot": [{"name": "current"}],
            },
            3,
            "No snapshots found\nCould not read snapshots of: 100",
            id="no snapshots and unreadable guest",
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
                "nodes/n1/tasks": [failed_backup("n1")],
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
            {"cluster/resources": [], "access/permissions": {}},
            3,
            "VM.Audit",
            id="no permission for any guest",
        ),
        pytest.param(
            "-m snapshot-age -c 10",
            {"cluster/resources": [], "access/permissions": PERMISSIONS},
            0,
            "No snapshots exist",
            id="cluster without guests",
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
                ],
                "access/permissions": PERMISSIONS,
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
            {
                "nodes/n1/network": [{"iface": "eno1", "type": "eth", "active": 1}],
                "access/permissions": {},
            },
            0,
            "SDN.Audit",
            id="no permission for bridges",
        ),
        pytest.param(
            "-m network-status -n n1",
            {
                "nodes/n1/network": [{"iface": "eno1", "type": "eth", "active": 1}],
                "access/permissions": PERMISSIONS,
            },
            0,
            "are healthy\n",
            id="node without bridges",
        ),
        pytest.param(
            "-m qdevice",
            {"cluster/config/qdevice": {"State": "Connected", "QNetd host": "q:5403"}},
            0,
            "connected to q:5403",
            id="qdevice connected",
        ),
        pytest.param(
            "-m qdevice",
            {"cluster/config/qdevice": {"State": "Connecting", "QNetd host": "q:5403"}},
            2,
            "not connected to q:5403 (state: Connecting)",
            id="qdevice not connected",
        ),
        pytest.param(
            "-m qdevice",
            {"cluster/config/qdevice": {}},
            2,
            "not running",
            id="qdevice service not running",
        ),
        pytest.param(
            "-m network-status -n n1",
            {
                "nodes/n1/network": [
                    {"iface": "bond0", "type": "bond", "slaves": "eno1 eno2"},
                    {"iface": "eno1", "type": "eth", "active": 1},
                    {"iface": "eno2", "type": "eth", "active": 1},
                    {"iface": "vmbr0", "type": "bridge", "active": 1},
                ]
            },
            2,
            "'bond0' is down",
            id="inactive bond with active members",
        ),
        pytest.param(
            "-m replication -n n1",
            {"nodes/n1/replication": [], "access/permissions": {"/vms": {}}},
            3,
            "'VM.Audit' permission",
            id="replication without permission",
        ),
        pytest.param(
            "-m backup -c 864000 --ignore-no-backup",
            {
                "cluster/resources": NODES,
                "nodes/n1/tasks": [
                    *[{"type": "vzdump", "status": "OK", "starttime": NOW}] * 10000,
                    failed_backup("n1", NOW - 60),
                ],
            },
            2,
            "10000 backup tasks successful, 1 backup tasks failed",
            id="failed backup in a long task history",
        ),
        pytest.param(
            "--product pbs -m services",
            {
                "nodes/localhost/services": [
                    {"name": "cron", "desc": "cron", "state": "running", "unit-state": "enabled"}
                ]
            },
            0,
            "All services are running",
            id="pbs running service",
        ),
        pytest.param(
            "--product pbs -m services",
            {
                "nodes/localhost/services": [
                    {"name": "cron", "desc": "cron", "state": "dead", "unit-state": "disabled"}
                ]
            },
            0,
            "All services are running",
            id="pbs disabled service",
        ),
        pytest.param(
            "--product pbs -m services",
            {
                "nodes/localhost/services": [
                    {"name": "cron", "desc": "cron", "state": "dead", "unit-state": "enabled"}
                ]
            },
            2,
            "cron",
            id="pbs stopped service",
        ),
        pytest.param(
            "--product pbs -m services",
            {
                "nodes/localhost/services": [
                    {"name": "cron", "desc": "cron", "state": "failed", "unit-state": "static"}
                ]
            },
            2,
            "cron",
            id="pbs failed service",
        ),
        pytest.param(
            "--product pbs -m disk-health",
            {
                "nodes/localhost/disks/list": [
                    {"devpath": "/dev/sda", "status": "passed", "wearout": 90.0},
                    {"devpath": "/dev/sdb", "status": "passed", "wearout": None},
                ]
            },
            0,
            "All disks are healthy",
            id="pbs healthy disk",
        ),
        pytest.param(
            "--product pbs -m disk-health",
            {"nodes/localhost/disks/list": [{"devpath": "/dev/sda", "status": "failed"}]},
            2,
            "1 of 1 disks failed",
            id="pbs failed disk",
        ),
        pytest.param(
            "--product pbs -m cpu -w 80 -c 90",
            {"nodes/localhost/status": {"cpu": 0.95}},
            2,
            "CPU usage is 95.0 %",
            id="pbs cpu",
        ),
        pytest.param(
            "--product pbs -m ceph-health",
            {},
            3,
            "invalid choice: 'ceph-health'",
            id="pbs without support for mode",
        ),
        pytest.param(
            "--product pbs -m cpu --vmid 100",
            {},
            3,
            "unrecognized arguments: --vmid",
            id="pbs without support for option",
        ),
        pytest.param(
            "--product pbs -m datastore ",
            {"admin/datastore": [], "status/datastore-usage": [DATASTORE]},
            0,
            "Datastore 'ds1': 50.0 % used|usage_ds1=50.0%;;;0;",
            id="datastore without growth",
        ),
        pytest.param(
            "--product pbs -m datastore -w 40 -c 90",
            {"admin/datastore": [], "status/datastore-usage": [DATASTORE]},
            1,
            "50.0 % used (WARNING)|",
            id="datastore usage",
        ),
        pytest.param(
            "--product pbs -m datastore -w usage:80,days_left:30 -c usage:90,days_left:7",
            {
                "admin/datastore": [],
                "status/datastore-usage": [
                    {**DATASTORE, "estimated-full-date": NOW + 5 * 86400 + 60}
                ],
            },
            2,
            "full in 5 days (CRITICAL)|usage_ds1=50.0%;80.0;90.0;0; days_left_ds1=5;30.0:;7.0:;0;",
            id="datastore full soon",
        ),
        pytest.param(
            "--product pbs -m datastore -w 80 -c 90",
            {
                "admin/datastore": [],
                "status/datastore-usage": [
                    {**DATASTORE, "estimated-full-date": NOW + 5 * 86400 + 60}
                ],
            },
            0,
            "full in 5 days",
            id="datastore limits do not apply to days",
        ),
        pytest.param(
            "--product pbs -m datastore -w 80 -c 90 --name ds1",
            {
                "admin/datastore": [],
                "status/datastore-usage": [DATASTORE, {"store": "ds2", "error": "broken"}],
            },
            0,
            "usage=50.0%",
            id="one of several datastores",
        ),
        pytest.param(
            "--product pbs -m datastore ",
            {
                "admin/datastore": [],
                "status/datastore-usage": [
                    DATASTORE,
                    {"store": "ds2", "error": "unable to open chunk store"},
                ],
            },
            2,
            "- ds2: unable to open chunk store (CRITICAL)",
            id="datastore with error",
        ),
        pytest.param(
            "--product pbs -m datastore ",
            {
                "admin/datastore": [],
                "status/datastore-usage": [
                    DATASTORE,
                    {"store": "usb", "mount-status": "notmounted"},
                ],
            },
            2,
            "- usb: not mounted (CRITICAL)",
            id="unmounted datastore",
        ),
        pytest.param(
            "--product pbs -m datastore --ignore-datastore usb",
            {
                "admin/datastore": [],
                "status/datastore-usage": [
                    DATASTORE,
                    {"store": "usb", "mount-status": "notmounted"},
                ],
            },
            0,
            "Datastore 'ds1'",
            id="ignored datastore",
        ),
        pytest.param(
            "--product pbs -m datastore ",
            {
                "admin/datastore": [
                    {"store": "ds1", "maintenance": "type=offline,message=new disks"}
                ],
                "status/datastore-usage": [{"store": "ds1", "error": "offline"}],
            },
            1,
            "in maintenance mode 'offline' (WARNING)",
            id="datastore in maintenance",
        ),
        pytest.param(
            "--product pbs -m datastore ",
            {"admin/datastore": [], "status/datastore-usage": [{"store": "ds1"}]},
            3,
            "'Datastore.Audit'",
            id="datastore without permission",
        ),
        pytest.param(
            "--product pbs -m datastore ",
            {"admin/datastore": [], "status/datastore-usage": []},
            3,
            "No datastores found",
            id="no datastores",
        ),
        pytest.param(
            "--product pbs -m datastore -w days_left:7 -c days_left:30",
            {"admin/datastore": [], "status/datastore-usage": []},
            3,
            "must be lower than warning",
            id="datastore with swapped limits",
        ),
        pytest.param(
            "--product pbs -m datastore -w 30 -c 40",
            {
                "admin/datastore": [{"store": "ds1", "maintenance": "read-only"}],
                "status/datastore-usage": [DATASTORE],
            },
            1,
            "in maintenance mode 'read-only', 50.0 % used (WARNING)|usage_ds1=50.0%;30.0;40.0;0;",
            id="full datastore in maintenance",
        ),
        pytest.param(
            "--product pbs -m datastore -w 30 -c 40",
            {
                "admin/datastore": [],
                "status/datastore-usage": [{**DATASTORE, "backend-type": "s3"}],
            },
            0,
            "Datastore 'ds1': local cache 50.0 % used|cache_usage_ds1=50.0%;;;0;",
            id="s3 datastore",
        ),
        pytest.param(
            "--product pbs -m jobs",
            PBS_JOBS,
            0,
            "No failed jobs, 2 checked|failed_jobs=0;;;0;2",
            id="pbs jobs",
        ),
        pytest.param(
            "--product pbs -m jobs",
            {
                **PBS_JOBS,
                "admin/verify": [
                    {"store": "ds1", "id": "v-1", "last-run-state": "verification failed"}
                ],
            },
            2,
            "- Verify (ds1, v-1): verification failed",
            id="pbs failed job",
        ),
        pytest.param(
            "--product pbs -m jobs --ignore-datastore ds1",
            {
                **PBS_JOBS,
                "admin/gc": [
                    {"store": "ds1", "last-run-state": "error"},
                    {"store": "ds2", "last-run-state": "OK"},
                ],
            },
            0,
            "No failed jobs, 1 checked",
            id="pbs failed job of ignored datastore",
        ),
        pytest.param(
            "--product pbs -m jobs",
            {**PBS_JOBS, "admin/gc": [{"store": "ds1", "last-run-state": "unknown"}]},
            1,
            "- Garbage collection (ds1): unknown",
            id="pbs interrupted job",
        ),
        pytest.param(
            "--product pbs -m jobs --name ds9",
            PBS_JOBS,
            3,
            "No jobs found",
            id="pbs jobs of unknown datastore",
        ),
        pytest.param(
            "--product pbs -m backup",
            {
                "nodes/localhost/tasks": [
                    {
                        "worker_type": "backup",
                        "worker_id": "ds1:vm/100",
                        "starttime": NOW - 60,
                        "status": "OK",
                    },
                    {
                        "worker_type": "backup",
                        "worker_id": "ds1:vm/100",
                        "starttime": NOW - 60,
                        "status": "WARNINGS: 1",
                    },
                    {"worker_type": "backup", "worker_id": "ds1:vm/100", "starttime": NOW - 60},
                    {
                        "worker_type": "tape-backup",
                        "worker_id": "ds1:vm/100",
                        "starttime": NOW - 60,
                        "status": "error",
                    },
                    {
                        "worker_type": "backup",
                        "worker_id": "ds1:vm/100",
                        "starttime": NOW - 90000,
                        "status": "error",
                    },
                ]
            },
            0,
            "2 backup tasks successful, 0 backup tasks failed within the last 86400.0s",
            id="pbs backups",
        ),
        pytest.param(
            "--product pbs -m backup",
            {
                "nodes/localhost/tasks": [
                    {
                        "worker_type": "backup",
                        "worker_id": "ds1:vm/100",
                        "starttime": NOW - 60,
                        "status": "OK",
                    },
                    {
                        "worker_type": "backup",
                        "worker_id": "ds1:vm/100",
                        "starttime": NOW - 60,
                        "status": "backup ended but finished flag is not set",
                    },
                ]
            },
            2,
            "- ds1:vm/100: backup ended",
            id="pbs failed backup",
        ),
        pytest.param(
            "--product pbs -m backup --name ds2",
            {
                "nodes/localhost/tasks": [
                    {
                        "worker_type": "backup",
                        "worker_id": "ds1:vm/100",
                        "starttime": NOW - 60,
                        "status": "error",
                    },
                    {
                        "worker_type": "backup",
                        "worker_id": "ds2:ct/101",
                        "starttime": NOW - 60,
                        "status": "OK",
                    },
                ]
            },
            0,
            "1 backup tasks successful, 0 backup",
            id="pbs failed backup of other datastore",
        ),
        pytest.param(
            "--product pbs -m backup-age -w 200000 -c 300000",
            BACKUP_GROUPS,
            0,
            "2 last backups checked, the oldest is ds1:ns1/ct/101 (2.0 days)|",
            id="recent backups",
        ),
        pytest.param(
            "--product pbs -m backup-age -w 100000 -c 300000",
            BACKUP_GROUPS,
            1,
            "1 of 2 last backups are too old:\n- ds1:ns1/ct/101: 2.0 days (WARNING)",
            id="old backup in namespace",
        ),
        pytest.param(
            "--product pbs -m backup-age -w 3600 -c 100000",
            BACKUP_GROUPS,
            2,
            "- ds1:ns1/ct/101: 2.0 days (CRITICAL)\n- ds1:vm/100: 1.0 days (WARNING)",
            id="several old backups",
        ),
        pytest.param(
            "--product pbs -m backup-age -w 100000 -c 100000 --ignore-group ct/101",
            BACKUP_GROUPS,
            0,
            "1 last backups checked",
            id="ignored backup group",
        ),
        pytest.param(
            "--product pbs -m backup-age -w 200000 -c 300000",
            {**BACKUP_GROUPS, "admin/datastore/ds1/namespace": 400},
            3,
            "Could not read: ds1",
            id="unreadable datastore",
        ),
        pytest.param(
            "--product pbs -m backup-age -w 3600 -c 7200",
            {**BACKUP_GROUPS, "admin/datastore/ds1/namespace": [{"ns": ""}, {"ns": "broken"}]},
            2,
            "- ds1:vm/100: 1.0 days (CRITICAL)\nCould not read: ds1:broken",
            id="old backup and unreadable namespace",
        ),
        pytest.param(
            "--product pbs -m backup-age -w 200000 -c 300000",
            {
                **BACKUP_GROUPS,
                "admin/datastore/ds1/groups": [
                    {**GROUP_100, "ns": ""},
                    {**GROUP_101, "ns": "", "files": []},
                ],
            },
            0,
            "No finished backup yet: ds1:ct/101",
            id="unfinished first backup",
        ),
        pytest.param(
            "--product pbs -m backup-age -w 200000 -c 300000",
            {
                **BACKUP_GROUPS,
                "admin/datastore/ds1/groups": [
                    {**GROUP_100, "ns": ""},
                    {**GROUP_101, "ns": "", "files": [], "last-backup": 0},
                ],
            },
            0,
            "1 last backups checked, the oldest is ds1:vm/100 (1.0 days)\n"
            "No finished backup yet: ds1:ct/101",
            id="backup group without snapshots",
        ),
        pytest.param(
            "--product pbs -m backup-age -w 3600 -c 7200",
            {
                **BACKUP_GROUPS,
                "admin/datastore/ds1/groups": [{**GROUP_100, "ns": "", "files": []}],
            },
            2,
            "1 of 1 last backups are too old:\n"
            "- ds1:vm/100: started 1.0 days ago, not finished (CRITICAL)|",
            id="unfinished first backup for too long",
        ),
        pytest.param(
            "--product pbs -m backup-age -w 200000 -c 300000",
            {
                **BACKUP_GROUPS,
                "admin/datastore/ds1/groups": [{**GROUP_100, "ns": "", "files": []}],
            },
            0,
            "No finished backups\nNo finished backup yet: ds1:vm/100|",
            id="only unfinished backups",
        ),
        pytest.param(
            "--product pbs -m backup-age -w 3600 -c 7200",
            {
                **BACKUP_GROUPS,
                "admin/datastore/ds1/namespace": [{"ns": ""}, {"ns": "slow"}, {"ns": "ns1"}],
            },
            2,
            "- ds1:vm/100: 1.0 days (CRITICAL)\nCould not read: ds1:slow (no response)|",
            id="old backup and namespace with timeout",
        ),
        pytest.param(
            "--product pbs -m backup-age -w 3600 -c 7200",
            {
                **BACKUP_GROUPS,
                "admin/datastore/ds1/namespace": [{"ns": ""}, {"ns": "partial"}, {"ns": "ns1"}],
            },
            2,
            "- ds1:vm/100: 1.0 days (CRITICAL)\nCould not read: ds1:partial (no response)|",
            id="old backup and namespace with partial response",
        ),
        pytest.param(
            "-m vm-status --vmid 100 --expected-vm-status stopped,prelaunch",
            {"cluster/resources": [{**VM, "status": "prelaunch"}]},
            0,
            "VM 'web' is prelaunch on node 'n1'",
            id="one of several expected vm statuses",
        ),
        pytest.param(
            "-m vm-status --vmid 100 --expected-vm-status 'Stopped, Prelaunch'",
            {"cluster/resources": [{**VM, "status": "prelaunch"}]},
            0,
            "VM 'web' is prelaunch on node 'n1'",
            id="expected vm statuses with spaces and capitals",
        ),
        pytest.param(
            "-m vm-status --vmid 100 --expected-vm-status stopped,",
            {"cluster/resources": [{**VM, "status": "prelaunch"}]},
            3,
            "empty status",
            id="empty expected vm status",
        ),
        pytest.param(
            "-m vm-status --vmid 100 --expected-vm-status stopped,paused",
            {"cluster/resources": [{**VM, "status": "prelaunch"}]},
            2,
            "VM 'web' is prelaunch (expected: stopped or paused)",
            id="none of several expected vm statuses",
        ),
        pytest.param(
            "-m zfs-health -n n1",
            {
                "nodes/n1/disks/zfs": [{"name": "tank", "health": "ONLINE"}],
                "nodes/n1/disks/zfs/tank": {
                    "errors": "No known data errors",
                    "status": "Some features are not\nenabled.",
                },
            },
            0,
            "All ZFS pools are healthy\n- tank: Some features are not enabled.",
            id="zfs pool with status text",
        ),
        pytest.param(
            "-m zfs-health -n n1",
            {
                "nodes/n1/disks/zfs": [
                    {"name": "rpool", "health": "ONLINE"},
                    {"name": "tank", "health": "ONLINE"},
                ],
                "nodes/n1/disks/zfs/rpool": {"errors": "No known data errors"},
                "nodes/n1/disks/zfs/tank": {
                    "errors": "3 data errors, use '-v' for a list",
                    "status": "One or more devices has experienced an error",
                },
            },
            1,
            "1 ZFS pools have data errors\n- tank: 3 data errors, use '-v' for a list\n"
            "- tank: One or more devices has experienced an error",
            id="online zfs pool with data errors",
        ),
        pytest.param(
            "-m zfs-health -n n1",
            {
                "nodes/n1/disks/zfs": [{"name": "tank", "health": "ONLINE"}],
                "nodes/n1/disks/zfs/tank": 500,
            },
            3,
            "All ZFS pools are online\nCould not check for data errors: tank",
            id="online zfs pool without details",
        ),
        pytest.param(
            "-m zfs-health -n n1 --name tank",
            {
                "nodes/n1/disks/zfs": [
                    {"name": "rpool", "health": "DEGRADED"},
                    {"name": "tank", "health": "ONLINE"},
                ],
                "nodes/n1/disks/zfs/tank": {"status": "text"},
            },
            3,
            "ZFS pool 'tank' is online\n- tank: text\nCould not check for data errors: tank",
            id="selected zfs pool without information about errors",
        ),
        pytest.param(
            "-m zfs-health -n n1",
            {
                "nodes/n1/disks/zfs": [{"name": "tank", "health": "DEGRADED"}],
                "nodes/n1/disks/zfs/tank": [],
            },
            2,
            "- tank (DEGRADED) is not healthy",
            id="degraded zfs pool with invalid details",
        ),
        pytest.param(
            "-m zfs-health -n n1",
            {
                "nodes/n1/disks/zfs": [{"name": "tank", "health": "DEGRADED"}],
                "nodes/n1/disks/zfs/tank": 403,
            },
            2,
            "- tank (DEGRADED) is not healthy",
            id="degraded zfs pool without access to details",
        ),
        pytest.param(
            "-m zfs-health -n n1",
            {
                "nodes/n1/disks/zfs": [{"name": "tank", "health": "SUSPENDED"}],
                "nodes/n1/disks/zfs/tank": requests.exceptions.ReadTimeout(),
            },
            2,
            "- tank (SUSPENDED) is not healthy",
            id="suspended zfs pool with timeout for details",
        ),
        pytest.param(
            "-m zfs-health -n n1",
            {
                "nodes/n1/disks/zfs": [{"name": "tank", "health": "SUSPENDED"}],
                "nodes/n1/disks/zfs/tank": b'{"data": {',
            },
            2,
            "- tank (SUSPENDED) is not healthy",
            id="suspended zfs pool with incomplete details",
        ),
        pytest.param(
            "-m zfs-health -n n1",
            {
                "nodes/n1/disks/zfs": [{"name": "tank", "health": "SUSPENDED"}],
                "nodes/n1/disks/zfs/tank": b"{}",
            },
            2,
            "- tank (SUSPENDED) is not healthy",
            id="suspended zfs pool with details without data",
        ),
        pytest.param(
            "-m zfs-health -n n1",
            {
                "nodes/n1/disks/zfs": [{"name": "tank", "health": "SUSPENDED"}],
                "nodes/n1/disks/zfs/tank": None,
            },
            2,
            "- tank (SUSPENDED) is not healthy",
            id="suspended zfs pool with empty details",
        ),
        pytest.param(
            "-m zfs-health -n n1 --name tank",
            {
                "nodes/n1/disks/zfs": [
                    {"name": "rpool", "health": "ONLINE"},
                    {"name": "tank", "health": "ONLINE"},
                ],
                "nodes/n1/disks/zfs/tank": {"errors": "No known data errors", "status": "text"},
            },
            0,
            "ZFS pool 'tank' is healthy\n- tank: text",
            id="status text of the selected zfs pool only",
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
    code, output = run(args, api, capsys)

    assert output.startswith(f"{CheckState(exit_code).name} - ")
    assert expected_output in output
    assert code == exit_code


@pytest.mark.parametrize(
    "version, changes, exit_code, expected",
    [
        pytest.param("9.3.1", {}, 0, [], id="all privileges"),
        pytest.param("9.3.1", {"/vms": {}}, 1, ["FAILED VM.Audit on /vms"], id="basic missing"),
        pytest.param("9.3.1", {"/pool": {}}, 0, ["WARNING Pool.Audit on /pool"], id="optional"),
        pytest.param("9.2.30", {}, 0, ["WARNING Sys.Modify on /nodes"], id="old version"),
    ],
)
def test_check_setup_privileges(
    version: str,
    changes: Dict[str, Dict],
    exit_code: int,
    expected: List[str],
    capsys: pytest.CaptureFixture,
) -> None:
    """Check which privileges are reported as missing."""
    api = {
        "version": {"version": version},
        "cluster/resources": NODES,
        "access/permissions": {**PERMISSIONS, **changes},
    }
    code, output = run("--check-setup", api, capsys)

    lines = [" ".join(line.split()) for line in output.splitlines()]
    assert [line for line in lines if line.endswith(" is missing")] == [
        f"{entry} is missing" for entry in expected
    ]
    for entry in expected:
        assert f"--append --privs {entry.split()[1]}\n" in output
    assert "secret" not in output
    assert code == exit_code


@pytest.mark.parametrize(
    "args, api, expected_output",
    [
        pytest.param("", {"version": 401}, "realm", id="failed login"),
        pytest.param(
            "-n n2",
            {
                "version": {"version": "9.3.1"},
                "cluster/resources": NODES,
                "access/permissions": {**PERMISSIONS, "/nodes/n2": {"Sys.Audit": 1}},
            },
            "Available nodes: n1",
            id="unknown node",
        ),
    ],
)
def test_check_setup_failure(
    args: str, api: Dict[str, Any], expected_output: str, capsys: pytest.CaptureFixture
) -> None:
    """Check that problems are explained and result in exit code 1."""
    code, output = run(f"--check-setup {args}", api, capsys)

    assert "FAILED" in output
    assert expected_output in output
    assert "is missing" not in output
    assert code == 1


@pytest.mark.parametrize(
    "args, url, headers, cookies",
    [
        pytest.param(
            "-t id=se=cret",
            "https://host:8006/api2/json/version",
            {"Authorization": "PVEAPIToken=user@pam!id=se=cret"},
            {},
            id="pve token",
        ),
        pytest.param(
            "--product pbs -t id=se=cret",
            "https://host:8007/api2/json/version",
            {"Authorization": "PBSAPIToken=user@pam!id:se=cret"},
            {},
            id="pbs token",
        ),
        pytest.param(
            "-p secret",
            "https://host:8006/api2/json/version",
            {},
            {"PVEAuthCookie": "ticket"},
            id="pve password",
        ),
        pytest.param(
            "--product pbs --api-port 443 -p secret",
            "https://host:443/api2/json/version",
            {},
            {"PBSAuthCookie": "ticket"},
            id="pbs password and custom port",
        ),
    ],
)
def test_login(args: str, url: str, headers: Dict[str, str], cookies: Dict[str, str]) -> None:
    """Check port and credentials, which differ between the products."""
    argv = ["check_pve.py", "-e", "host", "-u", "user@pam", "-m", "version", *shlex.split(args)]
    login = MagicMock(ok=True, json=lambda: {"data": {"ticket": "ticket"}})
    result = MagicMock(ok=True, json=lambda: {"data": {"version": "4.1", "repoid": "abc"}})
    with patch.object(sys, "argv", argv), patch("check_pve.requests.post", return_value=login):
        with patch("check_pve.requests.get", return_value=result) as get, pytest.raises(SystemExit):
            main()

    assert get.call_args.args == (url,)
    assert get.call_args.kwargs["headers"] == headers
    assert get.call_args.kwargs["cookies"] == cookies


@pytest.mark.parametrize(
    "nodes, message", [(None, "API returned no data"), ([], "No nodes found in cluster")]
)
def test_check_setup_without_nodes(
    nodes: Optional[List], message: str, capsys: pytest.CaptureFixture
) -> None:
    """Check that the setup is not OK if the nodes can not be read."""
    api = {"version": {"version": "9.1"}, "cluster/resources": nodes}
    code, output = run("--check-setup", api, capsys)

    assert f"FAILED   {message}" in output
    assert code == 1


def test_check_setup_pbs(capsys: pytest.CaptureFixture) -> None:
    """Check that only the privileges and commands of the Backup Server are shown."""
    api = {"version": {"version": "4.1"}, "access/permissions": {"/": {"Sys.Audit": True}}}
    code, output = run("--product pbs --check-setup", api, capsys)

    assert "Proxmox Backup Server 4.1" in output
    assert "Datastore.Audit on /datastore is missing" in output
    assert "acl update / Audit --auth-id 'icinga@pve!id'" in output
    assert "pveum" not in output
    assert "Remote.Audit on /remote is missing" in output
    assert "acl update /remote RemoteAudit --auth-id 'icinga@pve!id'" in output
    assert "SDN.Audit" not in output
    assert "secret" not in output
    assert code == 1


@pytest.mark.parametrize("filename", ["command.conf", "pve.json"])
def test_icinga_command_has_all_options(filename: str, capsys: pytest.CaptureFixture) -> None:
    """Check that new options are added to the Icinga command and the Director basket."""
    options = []
    for product in ("pve", "pbs"):
        argv = ["check_pve.py", "--product", product, "--help"]
        with patch.object(sys, "argv", argv), pytest.raises(SystemExit):
            main()
        options += re.findall(r"^  (-.*?)(?:  |$)", capsys.readouterr().out, re.MULTILINE)

    config = (Path(__file__).parent.parent / "icinga2" / filename).read_text()
    missing = [
        option
        for option in options
        if not any(f'"{name}"' in config for name in re.findall(r"(?<!\S)--?[\w-]+", option))
    ]
    assert set(missing) == {"-h, --help", "--version", "--check-setup"}


def test_check_pbs() -> None:
    """Check that the shortcut uses the Backup Server by default."""
    script = Path(__file__).parent.parent / "check_pbs.py"
    result = subprocess.run([str(script), "--help"], capture_output=True, text=True)
    assert result.returncode == 0
    assert "(default: 8007)" in result.stdout


def test_readme_lists_all_modes() -> None:
    """Check that the usage in the README is up to date."""
    readme = (Path(__file__).parent.parent / "README.md").read_text()
    assert readme.count("{" + ",".join(sorted(CHECK_MODES[PVE])) + "}") == 2

    for column, product in ((3, PVE), (4, PBS)):
        rows = [line.split("|") for line in readme.splitlines() if line.count("|") == 5]
        listed = {row[1].strip(" `") for row in rows if row[column].strip() == "✓"}
        assert listed == {mode.name for mode in CHECK_MODES[product].values()}


@pytest.mark.parametrize("mode", ["vm", "vm-status"])
def test_ambiguous_guest(mode: str, capsys: pytest.CaptureFixture) -> None:
    """Require a VMID when two guests share a name."""
    guests = [VM, {**VM, "vmid": 101, "status": "stopped"}]
    code, output = run(f"-m {mode} --name web", {"cluster/resources": guests}, capsys)
    assert code == 3
    assert "--vmid" in output


@pytest.mark.parametrize("mode", ["task-queue", "task-queue -c delta:60", "snapshot-age"])
@pytest.mark.parametrize("node, expected", [("n1", 0), ("typo", 3)])
def test_empty_node(mode: str, node: str, expected: int, capsys: pytest.CaptureFixture) -> None:
    """Allow empty results only for known nodes."""
    api = {
        "cluster/resources": NODES,
        "cluster/tasks": [],
        "nodes/n1/tasks": [],
        "access/permissions": PERMISSIONS,
    }
    code, output = run(f"-m {mode} -n {node}", api, capsys)
    assert code == expected
    if expected:
        assert "Node 'typo' not found" in output


@pytest.mark.parametrize("store, expected", [("ds1", 0), ("typo", 3)])
def test_empty_backup_history(store: str, expected: int, capsys: pytest.CaptureFixture) -> None:
    """Accept empty history only for an existing datastore."""
    api = {"admin/datastore": [{"store": "ds1"}], "nodes/localhost/tasks": []}
    code, output = run(f"--product pbs -m backup --name {store}", api, capsys)
    assert code == expected
    if expected:
        assert "Datastore 'typo' not found" in output


def test_unsupported_interface(capsys: pytest.CaptureFixture) -> None:
    """Expect UNKNOWN for unsupported interface types."""
    api = {"nodes/n1/network": [{"iface": "port", "type": "OVSPort", "active": 0}]}
    code, output = run("-m network-status -n n1 --name port", api, capsys)
    assert code == 3
    assert "OVSPort" in output


@pytest.mark.parametrize(
    "args, message",
    [
        ("-m cpu -n n1 -w abc", "Invalid threshold format: abc"),
        ("-m cpu -n n1 -w 80,90", "Invalid threshold format: 80,90"),
        ("-m cpu -n n1 -w usage:1.2.3", "Invalid threshold format: usage:1.2.3"),
        ("-m cpu -n n1 -c nan", "finite"),
        ("-m cpu -n n1 -w inf", "finite"),
        ("-m cpu -n n1 -c usage:" + "9" * 400, "finite"),
        ("-m vm -w cpu:90,cpu:70", "Duplicate threshold"),
        ("-m vm --name web --vmid 100", "mutually exclusive"),
        ("-m vm_status --name web --vmid 100", "mutually exclusive"),
        ("-m snapshot-age --name web --vmid 100", "mutually exclusive"),
        ("-m backup -w 3600", "only be set with --critical"),
        ("--product pbs -m backup -w 3600", "only be set with --critical"),
    ],
)
def test_invalid_options(args: str, message: str, capsys: pytest.CaptureFixture) -> None:
    """Reject invalid options before contacting the API."""
    code, output = run(args, {}, capsys)
    assert code == 3
    assert message in output


def test_mixed_replication_jobs(capsys: pytest.CaptureFixture) -> None:
    """Keep durations even if another job fails."""
    jobs = [
        {"id": "100-0", "duration": 12},
        {"id": "101-0", "guest": 101, "fail_count": 1, "error": "offline"},
        {"id": "102-0"},
    ]
    code, output = run("-m replication -n n1", {"nodes/n1/replication": jobs}, capsys)
    assert code == 1
    assert "GUEST: 101, FAIL_COUNT: 1, ERROR: offline|duration_100-0=12s" in output


def test_backup_exclusions(capsys: pytest.CaptureFixture) -> None:
    """Combine explicit VMID exclusions with pool membership."""
    api = {
        "cluster/resources": NODES,
        "nodes/n1/tasks": [],
        "cluster/backup-info/not-backed-up": [{"vmid": i} for i in (104, 101, 102, 103)],
        "pools": [{"members": [{"vmid": 102}]}],
    }
    code, output = run("-m backup --ignore-vmid 101 --ignore-pools lab", api, capsys)
    assert code == 1
    assert output.rstrip().endswith("backup schedule: 103, 104")


def test_storage_without_capacity(capsys: pytest.CaptureFixture) -> None:
    """Omit usage when capacity is unknown."""
    api = {"nodes/n1/storage": [{"storage": "iscsi", "active": 1, "total": 0}]}
    code, output = run("-m storage -n n1 --name iscsi", api, capsys)
    assert code == 0
    assert "is available" in output
    assert "|" not in output


@pytest.mark.parametrize("selector", ["", "--vmid 100"])
def test_qemu_without_disk_usage(selector: str, capsys: pytest.CaptureFixture) -> None:
    """Skip disk metrics for QEMU guests."""
    vm = {key: value for key, value in VM.items() if key not in ("disk", "maxdisk")}
    code, output = run(f"-m vm {selector}", {"cluster/resources": [vm]}, capsys)
    assert code == 0
    assert "memory" in output
    assert "disk" not in output


@pytest.mark.parametrize("used, expected", [(0, 0), (GIB, 3)])
def test_zero_swap(used: int, expected: int, capsys: pytest.CaptureFixture) -> None:
    """Reject nonzero usage when swap is disabled."""
    api = {"nodes/n1/status": {"swap": {"used": used, "total": 0}}}
    code, output = run("-m swap -n n1", api, capsys)
    assert code == expected
    assert "1024.0%" not in output


@pytest.mark.parametrize("endpoint", ["namespace", "groups"])
@pytest.mark.parametrize("flag, expected", [("-w", 1), ("-c", 2)])
def test_backup_age_after_timeout(
    endpoint: str, flag: str, expected: int, capsys: pytest.CaptureFixture
) -> None:
    """A slow datastore must not hide stale backups elsewhere."""
    api = {
        **BACKUP_GROUPS,
        "admin/datastore": [{"store": "ds2"}, {"store": "ds1"}],
        "admin/datastore/ds2/namespace": [{"ns": ""}],
        f"admin/datastore/ds2/{endpoint}": requests.exceptions.ReadTimeout(),
    }
    code, output = run(f"--product pbs -m backup-age {flag} 3600", api, capsys)
    assert code == expected
    assert "ds1:vm/100" in output
    assert "ds2 (no response)" in output


def test_backup_age_deadline(capsys: pytest.CaptureFixture) -> None:
    """Cap later requests at five seconds and stop when the time runs out."""
    api = {
        **BACKUP_GROUPS,
        "admin/datastore": [{"store": "slow"}, {"store": "ds1"}, {"store": "ds2"}],
        "admin/datastore/slow/namespace": requests.exceptions.ReadTimeout(),
    }
    timeouts = []
    with patch("check_pve.monotonic", side_effect=[0, 0, 30, 43, 46, 46]):
        code, output = run("--product pbs -m backup-age -c 3600", api, capsys, timeouts)
    assert timeouts == [30, 30, 5, 2]
    assert code == 2
    assert "ds1:vm/100" in output
    assert "time limit" in output


def test_subscription_calendar_days(capsys: pytest.CaptureFixture) -> None:
    """A subscription due tomorrow has one day left even after noon."""
    from datetime import datetime

    data = {"status": "active", "productname": "PVE", "nextduedate": "2026-03-01"}
    with patch("check_pve.datetime", wraps=datetime) as clock:
        clock.today.return_value = datetime(2026, 2, 28, 17)
        api = {"nodes/n1/subscription": data}
        code, output = run("-m subscription -n n1 -w 2 -c 1", api, capsys)
    assert code == 1
    assert "expire in 1 day (" in output


@pytest.mark.parametrize("minimum, expected", [("8", 0), ("10", 2)])
def test_version_without_repoid(minimum: str, expected: int, capsys: pytest.CaptureFixture) -> None:
    """Compare versions even when the API omits the revision."""
    code, output = run(f"-m version -V {minimum}", {"version": {"version": "9.0"}}, capsys)
    assert code == expected
    assert "version '9.0' is" in output


@pytest.mark.parametrize(
    "ids, expected, message",
    [
        ([101], 0, "0 backup tasks failed"),
        ([100, 101], 1, "backup schedule: 100"),
        ([102], 3, "Could not locate guests: 102"),
    ],
)
def test_node_backup_schedule(
    ids: List[int], expected: int, message: str, capsys: pytest.CaptureFixture
) -> None:
    """Only unscheduled guests on the selected node should trigger warnings."""
    api = {
        "cluster/resources": [*NODES, VM, guest(101, "db", node="n2")],
        "nodes/n1/tasks": [],
        "cluster/backup-info/not-backed-up": [{"vmid": vmid} for vmid in ids],
    }
    code, output = run("-m backup -n n1", api, capsys)
    assert code == expected
    assert message in output
    assert "101" not in output


@pytest.mark.parametrize(
    "flag, variable", [("-M", "pve_tresholds_mb"), ("--absolute", "pve_thresholds_mb")]
)
def test_icinga_absolute_limits(flag: str, variable: str, capsys: pytest.CaptureFixture) -> None:
    """Both Icinga variable spellings must select the same units."""
    directory = Path(__file__).parent.parent / "icinga2"
    basket = json.loads((directory / "pve.json").read_text())
    command = basket["Command"]["pve"]
    fields = {basket["Datafield"][str(f["datafield_id"])]["varname"] for f in command["fields"]}
    assert variable in fields
    assert command["arguments"][flag]["set_if"] == f"${variable}$"
    config = (directory / "command.conf").read_text()
    assert re.search(rf'"{flag}" = {{\s+set_if = "\${variable}\$"', config)
    code, output = run(f"-m memory -n n1 {flag} -w 3000", HALF_USED_MEMORY, capsys)
    assert code == 1
    assert "4096.0 MiB" in output


def backup_api(job: Dict, planned: int, *tasks: Dict) -> Dict[str, Any]:
    """Get a cluster of two nodes with a backup job and the given tasks."""
    return {
        "cluster/resources": [*NODES, {**NODES[0], "node": "n2"}],
        "cluster/backup-info/not-backed-up": [],
        "cluster/backup": [{"id": "nightly", "schedule": "23:00", **job}],
        "cluster/jobs/schedule-analyze": [{"timestamp": planned}, {"timestamp": NOW + 3600}],
        **{f"nodes/{n}/tasks": [t for t in tasks if t["node"] == n] for n in ("n1", "n2")},
    }


def backup_task(node: str, age: int, status: str = "OK") -> Dict[str, Any]:
    """Get a backup task which started the given seconds ago."""
    return {"node": node, "starttime": NOW - age, "status": status, "id": "", "upid": "UPID"}


@pytest.mark.parametrize(
    "args, job, age, tasks, missed",
    [
        pytest.param("", {"all": 1}, 3600, [], "n1, n2", id="never started"),
        pytest.param("", {"all": 1}, 3600, [backup_task("n1", 3590)], "n2", id="one node"),
        pytest.param("-n n1", {"all": 1}, 3600, [], "n1", id="selected node"),
        pytest.param("", {"all": 1, "node": "n2"}, 3600, [], "n2", id="job of a node"),
        pytest.param("-n n1", {"all": 1, "node": "n2"}, 3600, [], None, id="other node"),
        pytest.param("", {"vmid": "100"}, 3600, [], "any node", id="job of a guest"),
        pytest.param(
            "", {"pool": "lab"}, 3600, [backup_task("n2", 3590)], None, id="started on a node"
        ),
        pytest.param("-n n1", {"vmid": "100"}, 3600, [], None, id="guest may be elsewhere"),
        pytest.param("", {"all": 1, "enabled": 0}, 3600, [], None, id="disabled"),
        pytest.param("", {"all": 1}, 60, [], None, id="about to start"),
        pytest.param("--ignore-no-backup", {"all": 1}, 3600, [], None, id="ignored"),
        pytest.param("-n n1", {"all": 1}, 3600, [backup_task("n1", 7200)], "n1", id="older backup"),
        pytest.param(
            "-n n1", {"all": 1}, 3600, [backup_task("n1", 7200, "RUNNING")], None, id="running"
        ),
    ],
)
def test_missed_backup_jobs(
    args: str,
    job: Dict,
    age: int,
    tasks: List[Dict],
    missed: Optional[str],
    capsys: pytest.CaptureFixture,
) -> None:
    """Warn if no backup started since the planned time."""
    code, output = run(f"-m backup {args}", backup_api(job, NOW - age, *tasks), capsys)
    assert code == (1 if missed else 0)
    assert re.findall(r"job 'nightly' at .{16} on (.+)", output) == ([missed] if missed else [])


def test_missed_run_of_frequent_job(capsys: pytest.CaptureFixture) -> None:
    """The API only returns 100 planned runs at once."""
    api = backup_api({"all": 1}, NOW, backup_task("n1", 25000))
    runs = [{"timestamp": NOW - 86400 + 600 * i} for i in range(1, 300)]
    api["cluster/jobs/schedule-analyze"] = runs
    code, output = run("-m backup -n n1", api, capsys)
    assert code == 1
    assert "No backup since" in output


@pytest.mark.parametrize("job, code", [({"all": 1}, 1), ({"vmid": "100"}, 3)])
def test_missed_backup_and_unreadable_node(
    job: Dict, code: int, capsys: pytest.CaptureFixture
) -> None:
    """A backup could have started on a node which can not be read."""
    api = {**backup_api(job, NOW - 3600), "nodes/n2/tasks": 500}
    result, output = run("-m backup", api, capsys)
    assert result == code
    assert ("No backup since" in output) == (code == 1)


@pytest.mark.parametrize("path", ["cluster/backup", "cluster/jobs/schedule-analyze"])
def test_unreadable_backup_jobs(path: str, capsys: pytest.CaptureFixture) -> None:
    """Keep failed backups if the jobs can not be read."""
    api = {**backup_api({"all": 1}, NOW - 3600), path: 403}
    code, output = run("-m backup", api, capsys)
    assert code == 3
    assert "Could not check for missed backup jobs" in output
    api["nodes/n1/tasks"] = [failed_backup("n1")]
    assert run("-m backup", api, capsys)[0] == 2
