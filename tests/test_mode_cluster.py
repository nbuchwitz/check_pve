"""Cluster membership and quorum."""

from unittest.mock import MagicMock, patch

import pytest
import shlex

from check_pve import CheckPVE, CheckState, ProxmoxAPI, parse_args


def test_arguments() -> None:
    """Allow cluster checks without a node."""
    cli_args = "-e endpoint -u user -p password -m cluster"

    args = parse_args(shlex.split(cli_args))
    assert args.mode == "cluster"


@pytest.mark.parametrize(
    "mock_response, expected_state",
    [
        ([{"type": "cluster", "quorate": 1, "name": "pve-cluster"}], CheckState.OK),
        ([{"type": "cluster", "quorate": 0, "name": "pve-cluster"}], CheckState.CRITICAL),
        ([], CheckState.OK),
    ],
    ids=["healthy cluster", "no quorum", "no cluster config"],
)
@patch.object(ProxmoxAPI, "get")
def test_check_cluster_status(
    mock_request: MagicMock,
    pve_instance: CheckPVE,
    mock_response: list,
    expected_state: CheckState,
) -> None:
    """Test check_cluster_status with different paths."""
    mock_request.return_value = mock_response

    pve_instance.check_cluster_status()

    if not mock_response:
        expected_message = "No cluster configuration found"
    elif expected_state == CheckState.OK:
        expected_message = f"Cluster '{mock_response[0]['name']}' is healthy"
    else:
        expected_message = "Cluster is unhealthy - no quorum"

    assert expected_message in pve_instance.check_message
    assert pve_instance.check_result == expected_state
