"""API login and error reporting."""

import sys
from pathlib import Path
from typing import List
from unittest.mock import patch

import pytest
import requests

from check_pve import ProxmoxAPI, RequestError, main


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


def test_token_whitespace(api: ProxmoxAPI) -> None:
    """Remove whitespace around the token."""
    api.options.api_token = " id=secret\n"
    api.login()
    assert api.headers["Authorization"] == "PVEAPIToken=user@pve!id=secret"


def test_invalid_token_is_not_shown(api: ProxmoxAPI) -> None:
    """Reject a line break in the token without showing the secret."""
    api.options.api_token = "id=sec\nret"
    with pytest.raises(RequestError) as error:
        api.login()
    assert error.value.message == "Username or API token contains invalid characters"


@pytest.mark.parametrize("credentials", [["-t", "id=hunter2"], ["-p", "hunter2"]])
def test_unexpected_error_hides_secret(
    credentials: List[str], capsys: pytest.CaptureFixture
) -> None:
    """Remove credentials from unexpected errors."""
    argv = ["check_pve.py", "-e", "host", "-u", "user@pve", "-m", "version", *credentials]
    with patch.object(sys, "argv", argv), patch(
        "check_pve.CheckPVE.run", side_effect=ValueError("bad value hunter2")
    ), pytest.raises(SystemExit) as result:
        main()
    assert result.value.code == 3
    assert capsys.readouterr().out == (
        "UNKNOWN - Unexpected error: ValueError: bad value <redacted>\n"
    )


def test_api_errors_hide_secret(api: ProxmoxAPI) -> None:
    """Remove credentials which a server or proxy repeats in its error."""
    api.options.api_token = "id=hunter2"
    response = requests.Response()
    response.status_code = 400
    response.reason = "Bad token hunter2"
    for result in (response, requests.ConnectionError("Bad token hunter2")):
        with patch("check_pve.requests.get", side_effect=[result]):
            with pytest.raises(RequestError, match="Bad token <redacted>"):
                api.get("version")
