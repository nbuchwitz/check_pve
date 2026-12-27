from pathlib import Path
import requests
from unittest.mock import patch

import pytest

from check_pve import ProxmoxAPI, RequestError


def test_sslerror_is_reported_as_certificate_issue(api):
    with patch(
        "check_pve.requests.get",
        side_effect=requests.exceptions.SSLError("certificate verify failed"),
    ), pytest.raises(RequestError) as error:
        api.get("version")

    assert error.value.message == "Could not connect to PVE API: Certificate validation failed"


def test_connectionerror_with_cert_msg_is_reported_as_certificate_issue(api):
    with patch(
        "check_pve.requests.get",
        side_effect=requests.exceptions.ConnectionError("certificate verify failed"),
    ), pytest.raises(RequestError) as error:
        api.get("version")

    assert error.value.message == "Could not connect to PVE API: Certificate validation failed"


def test_connectionerror_with_dns_msg_is_reported_as_resolve_issue(api):
    with patch(
        "check_pve.requests.get",
        side_effect=requests.exceptions.ConnectionError(
            "Failed to establish a new connection: [Errno -2] Name or service not known"
        ),
    ), pytest.raises(RequestError) as error:
        api.get("version")

    assert error.value.message == "Could not connect to PVE API: Failed to resolve hostname"


def test_refused_connection_is_not_reported_as_resolve_issue(api):
    with patch(
        "check_pve.requests.get",
        side_effect=requests.exceptions.ConnectionError(
            "Failed to establish a new connection: [Errno 111] Connection refused"
        ),
    ), pytest.raises(RequestError) as error:
        api.get("version")

    assert error.value.message == "Could not connect to PVE API: Connection refused"


def test_connectionerror_with_other_msg_falls_back_to_message(api):
    with patch(
        "check_pve.requests.get",
        side_effect=requests.exceptions.ConnectionError("some other error"),
    ), pytest.raises(RequestError) as error:
        api.get("version")

    assert error.value.message == "Could not connect to PVE API: some other error"


def test_http_error_contains_reason(api):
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
