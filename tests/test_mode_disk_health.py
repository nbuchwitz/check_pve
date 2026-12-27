"""Disk exclusions and remaining lifetime."""

from typing import Dict, List, Union
from unittest.mock import patch

import pytest

from check_pve import CheckPVE, CheckState, ProxmoxAPI, parse_args


@pytest.fixture
def disk_check(pve_instance: CheckPVE) -> CheckPVE:
    """Configure a disk-health check with the normal initial check state."""
    pve_instance.options = parse_args(
        ["-e", "endpoint", "-u", "user", "-p", "password", "-m", "disk-health", "-n", "pve"]
    )
    pve_instance.check_result = CheckState.OK
    return pve_instance


@pytest.mark.parametrize(
    "ignored, excluded",
    [
        pytest.param([], False, id="no-exclusions"),
        pytest.param(["sdb"], True, id="device"),
        pytest.param([" SDB "], True, id="normalized-device"),
        pytest.param(["AbC123"], True, id="serial"),
        pytest.param([" abc123 "], True, id="normalized-serial"),
        pytest.param(["unrelated", "ABC123"], True, id="repeated-option"),
        pytest.param(["abc12"], False, id="serial-prefix-does-not-match"),
        pytest.param(["sd"], False, id="device-prefix-does-not-match"),
    ],
)
@pytest.mark.parametrize(
    "health, expected", [("FAILED", CheckState.CRITICAL), ("UNKNOWN", CheckState.WARNING)]
)
def test_ignore_disks(
    disk_check: CheckPVE, ignored: List[str], excluded: bool, health: str, expected: CheckState
) -> None:
    """Exclusions suppress both health warnings and wearout metrics."""
    disk_check.options = parse_args(
        ["-e", "endpoint", "-u", "user", "-p", "password", "-m", "disk-health", "-n", "pve"]
        + [arg for value in ignored for arg in ("--ignore-disk", value)]
    )
    disk = {"devpath": "/dev/sdb", "serial": "AbC123", "health": health, "wearout": 90}

    with patch.object(ProxmoxAPI, "get", return_value=[disk]):
        disk_check.check_disks()

    if excluded:
        assert disk_check.check_result == CheckState.OK
        assert disk_check.check_message == "All disks are healthy"
        assert disk_check.perfdata == []
    else:
        assert disk_check.check_result == expected
        assert "/dev/sdb with serial 'AbC123'" in disk_check.check_message
        assert disk_check.perfdata == ["wearout_sdb=90%;;;0;"]


@pytest.mark.parametrize(
    "serial_fields",
    [
        pytest.param({}, id="missing"),
        pytest.param({"serial": None}, id="null"),
        pytest.param({"serial": ""}, id="empty"),
    ],
)
@pytest.mark.parametrize(
    "health, expected", [("FAILED", CheckState.CRITICAL), ("SMART Disabled", CheckState.WARNING)]
)
def test_missing_serial(
    disk_check: CheckPVE, serial_fields: Dict, health: str, expected: CheckState
) -> None:
    """Disks without serials remain reportable even with an empty exclusion."""
    disk_check.options.ignore_disks = [""]
    disk = {"devpath": "/dev/sdb", "health": health, "wearout": "N/A", **serial_fields}

    with patch.object(ProxmoxAPI, "get", return_value=[disk]):
        disk_check.check_disks()

    assert disk_check.check_result == expected
    assert "/dev/sdb with serial ''" in disk_check.check_message
    assert disk_check.perfdata == []


def test_exclusion_keeps_other_disks_checked(disk_check: CheckPVE) -> None:
    """Serial exclusions follow renamed devices without hiding other failures."""
    disk_check.options.ignore_disks = ["ABC123"]
    disks = [
        {"devpath": "/dev/sdc", "serial": "AbC123", "health": "FAILED", "wearout": 90},
        {"devpath": "/dev/sdb", "serial": "OTHER", "health": "FAILED", "wearout": 80},
    ]

    with patch.object(ProxmoxAPI, "get", return_value=disks):
        disk_check.check_disks()

    assert disk_check.check_result == CheckState.CRITICAL
    assert disk_check.check_message == (
        "1 of 1 disks failed the health test:\n- /dev/sdb with serial 'OTHER'\n"
    )
    assert disk_check.perfdata == ["wearout_sdb=80%;;;0;"]


THRESHOLD_ARGS = "-e endpoint -u user -p password -m disk-health -n pve".split()


@pytest.mark.parametrize(
    "args, wearout, expected",
    [
        pytest.param([], 1, CheckState.OK, id="no-thresholds"),
        pytest.param(["-w", "50", "-c", "30"], 51, CheckState.OK, id="above-warning"),
        pytest.param(["-w", "50", "-c", "30"], 50, CheckState.OK, id="equals-warning"),
        pytest.param(["-w", "50", "-c", "30"], 49, CheckState.WARNING, id="below-warning"),
        pytest.param(["-w", "50", "-c", "30"], 30, CheckState.WARNING, id="equals-critical"),
        pytest.param(["-w", "50", "-c", "30"], 29, CheckState.CRITICAL, id="below-critical"),
        pytest.param(["-w", "50", "-c", "30"], 0, CheckState.CRITICAL, id="worn-out"),
        pytest.param(["-w", "50", "-c", "30"], "29", CheckState.CRITICAL, id="string-value"),
        pytest.param(["-w", "50", "-c", "30"], "N/A", CheckState.OK, id="no-wearout"),
        pytest.param(["-w", "50"], 10, CheckState.WARNING, id="warning-only"),
        pytest.param(["-c", "30"], 29, CheckState.CRITICAL, id="critical-only"),
        pytest.param(["-w", "wearout_sdb:50"], 49, CheckState.WARNING, id="named-disk"),
        pytest.param(["-w", "wearout_sdc:50"], 49, CheckState.OK, id="other-named-disk"),
    ],
)
def test_wearout_thresholds(
    disk_check: CheckPVE, args: List[str], wearout: Union[int, str], expected: CheckState
) -> None:
    """Lower wearout values indicate less remaining life."""
    disk_check.options = parse_args(THRESHOLD_ARGS + args)
    disk = {"devpath": "/dev/sdb", "serial": "ABC123", "health": "PASSED", "wearout": wearout}

    with patch.object(ProxmoxAPI, "get", return_value=[disk]):
        disk_check.check_disks()

    assert disk_check.check_result == expected
    if expected == CheckState.OK:
        assert disk_check.check_message == "All disks are healthy"
    else:
        assert disk_check.check_message == (
            "1 of 1 disks have a low remaining lifetime:\n"
            f"- /dev/sdb with serial 'ABC123': {wearout} %\n"
        )


@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize("health", ["PASSED", "FAILED", "UNKNOWN"])
def test_wearout_critical_is_kept(disk_check: CheckPVE, health: str, reverse: bool) -> None:
    """Disk order must not affect the worst state."""
    disk_check.options = parse_args(THRESHOLD_ARGS + ["-w", "50", "-c", "30"])
    disks = [
        {"devpath": "/dev/sda", "serial": "A", "health": "PASSED", "wearout": 10},
        {"devpath": "/dev/sdb", "serial": "B", "health": health, "wearout": 40},
    ]

    with patch.object(ProxmoxAPI, "get", return_value=disks[::-1] if reverse else disks):
        disk_check.check_disks()

    assert disk_check.check_result == CheckState.CRITICAL
    assert "2 of 2 disks have a low remaining lifetime" in disk_check.check_message
    assert ("/dev/sdb with serial 'B'\n" in disk_check.check_message) == (health != "PASSED")


def test_wearout_perfdata_range(disk_check: CheckPVE) -> None:
    """Without the colon, graphs treat the limits as upper limits."""
    disk_check.options = parse_args(THRESHOLD_ARGS + ["-w", "50", "-c", "30"])
    disk = {"devpath": "/dev/sdb", "serial": "ABC123", "health": "PASSED", "wearout": 90}

    with patch.object(ProxmoxAPI, "get", return_value=[disk]):
        disk_check.check_disks()

    assert disk_check.perfdata == ["wearout_sdb=90%;50.0:;30.0:;0;"]


def test_wearout_critical_must_be_lower(disk_check: CheckPVE) -> None:
    """Reject inverted lifetime limits."""
    with pytest.raises(SystemExit):
        parse_args(THRESHOLD_ARGS + ["-w", "30", "-c", "50"])
