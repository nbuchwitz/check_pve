"""API login and error reporting."""

from pathlib import Path
from unittest.mock import patch

import pytest
import requests

from check_pve import ProxmoxAPI, RequestError


@pytest.mark.parametrize(
    "error, reason",
    [
        (
            requests.exceptions.SSLError("certificate verify failed"),
            "Certificate validation failed",
        ),
        (requests.ConnectionError("certificate verify failed"), "Certificate validation failed"),
        (
            requests.ConnectionError(
                "Failed to establish a new connection: [Errno -2] Name or service not known"
            ),
            "Failed to resolve hostname",
        ),
        (
            requests.ConnectionError(
                "Failed to establish a new connection: [Errno 111] Connection refused"
            ),
            "Connection refused",
        ),
        (requests.ConnectionError("some other error"), "some other error"),
    ],
)
def test_connection_error(api: ProxmoxAPI, error: requests.RequestException, reason: str) -> None:
    """Some requests versions only include the cause in the error text."""
    with patch("check_pve.requests.get", side_effect=error), pytest.raises(RequestError) as caught:
        api.get("version")
    assert caught.value.message == f"Could not connect to PVE API: {reason}"


def test_http_error_contains_reason(api: ProxmoxAPI) -> None:
    """Keep the server's explanation alongside the HTTP status."""
    response = requests.Response()
    response.status_code = 500
    response.reason = "binary not installed: /usr/bin/ceph-mon"

    with patch("check_pve.requests.get", return_value=response), pytest.raises(
        RequestError
    ) as error:
        api.get("version")

    assert error.value.message == (
        "Could not fetch data from API: HTTP error code was 500 "
        "(binary not installed: /usr/bin/ceph-mon)"
    )


def test_password_file(api: ProxmoxAPI, tmp_path: Path) -> None:
    """Keep spaces in the password and drop the line ending."""
    path = tmp_path / "password"
    path.write_bytes(b" secret \r\nignored")
    api.options.api_password_file = str(path)
    with patch("check_pve.requests.post") as post:
        post.return_value.json.return_value = {"data": {"ticket": "ticket"}}
        api.login()
    assert post.call_args.kwargs["data"]["password"] == " secret "
