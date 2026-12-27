"""Helpers for mocked API responses."""

from unittest.mock import MagicMock

from check_pve import CheckPVE, CheckState


def run_check_test(
    check_function: str,
    pve_instance: CheckPVE,
    mock_request: MagicMock,
    mock_response: dict,
    expected_state: CheckState,
    expected_message: str,
) -> None:
    """Test given check function with a mock response."""
    mock_request.return_value = mock_response

    getattr(pve_instance, check_function)()

    assert expected_message in pve_instance.check_message
    assert pve_instance.check_result == expected_state
