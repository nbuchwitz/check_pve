"""API login and error reporting."""

import sys
from io import BytesIO
from pathlib import Path
from typing import Iterator, List, Optional, Tuple
from unittest.mock import patch

import pytest
import requests

from check_pve import ProxmoxAPI, RequestError, main, parse_args

ARGS = ["-e", "host", "-u", "user@pve", "-t", "id=secret", "-m", "version"]


@pytest.mark.parametrize(
    "error, reason",
    [
        (
            requests.exceptions.SSLError("certificate verify failed"),
            "Certificate validation failed",
        ),
        (requests.ConnectionError("certificate verify failed"), "Certificate validation failed"),
        (
            requests.exceptions.SSLError(
                "(Caused by SSLError(SSLCertVerificationError(1, '[SSL: CERTIFICATE_VERIFY_FAILED] "
                "certificate verify failed: self-signed certificate (_ssl.c:1081)')))"
            ),
            "Certificate validation failed (self-signed certificate)",
        ),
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


@pytest.fixture
def http_api(api: ProxmoxAPI) -> Iterator[Tuple[ProxmoxAPI, List[requests.PreparedRequest]]]:
    """Client which gets a redirect for each request, and the recorded requests."""
    sent = []

    def send(
        adapter: requests.adapters.HTTPAdapter, request: requests.PreparedRequest, **kwargs: object
    ) -> requests.Response:
        sent.append(request)
        response = requests.Response()
        response.status_code = 307
        response.headers["Location"] = "http://user:password@other.example/"
        response.url = request.url
        response.request = request
        response.raw = BytesIO()
        return response

    with patch("requests.adapters.HTTPAdapter.send", send):
        yield api, sent


@pytest.mark.parametrize("password", [None, "secret"])
def test_redirect_is_not_followed(
    http_api: Tuple[ProxmoxAPI, List[requests.PreparedRequest]], password: Optional[str]
) -> None:
    """Do not send credentials to the target of a redirect."""
    api, sent = http_api
    api.options.api_password = password
    with pytest.raises(RequestError, match="API request was redirected to http://other.example. "):
        api.login()
        api.get("version")
    assert [request.url.split("/")[2] for request in sent] == ["mock-endpoint:8006"]


def test_netrc_does_not_replace_token(
    http_api: Tuple[ProxmoxAPI, List[requests.PreparedRequest]],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Ignore credentials for the host in ~/.netrc."""
    netrc = tmp_path / "netrc"
    netrc.write_text("machine mock-endpoint login other password other\n")
    monkeypatch.setenv("NETRC", str(netrc))
    api, sent = http_api
    api.login()
    with pytest.raises(RequestError):
        api.get("version")
    assert sent[0].headers["Authorization"] == "PVEAPIToken=user@pve!id=secret"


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


def test_ca_file() -> None:
    """Verify the certificate with the given CA."""
    path = requests.certs.where()
    api = ProxmoxAPI(parse_args([*ARGS, "--ca-file", path]))
    with patch("check_pve.requests.get") as get:
        api.get("version")
    assert get.call_args.kwargs["verify"] == path


@pytest.mark.parametrize(
    "args, message",
    [
        (["--ca-file", "/missing.pem"], "Could not read CA file '/missing.pem': No such file"),
        (["--ca-file", __file__], "does not contain valid certificates"),
        # requests does not verify the certificate if the path is empty
        (["--ca-file", ""], "Could not read CA file ''"),
        (["--ca-file", "/ca.pem", "-k"], "not allowed with argument --ca-file"),
    ],
)
def test_invalid_ca_file(args: List[str], message: str, capsys: pytest.CaptureFixture) -> None:
    """Never fall back to an unverified connection."""
    with pytest.raises(SystemExit) as result:
        parse_args([*ARGS, *args])
    assert result.value.code == 3
    assert message in capsys.readouterr().out


@pytest.mark.parametrize("password", [None, "secret"])
def test_follow_redirects(api: ProxmoxAPI, password: Optional[str]) -> None:
    """Send the same request with the credentials to the target of a redirect."""
    api.options.follow_redirects = True
    api.options.api_password = password
    sent = []

    def send(
        adapter: requests.adapters.HTTPAdapter, request: requests.PreparedRequest, **kwargs: object
    ) -> requests.Response:
        sent.append(request)
        response = requests.Response()
        response.url = request.url
        response.request = request
        response.raw = BytesIO(b'{"data": {"ticket": "ticket"}}')
        response.status_code = 200
        if "mock-endpoint" in request.url:
            response.status_code = 302
            response.headers["Location"] = request.url.replace("mock-endpoint", "other")
        return response

    with patch("requests.adapters.HTTPAdapter.send", send):
        api.login()
        api.get("tasks", params={"limit": 5})

    assert sent[-1].url == "https://other:8006/api2/json/tasks?limit=5"
    if password:
        assert [request.method for request in sent] == ["POST", "POST", "GET", "GET"]
        assert sent[1].body == sent[0].body
        assert sent[-1].headers["Cookie"] == "PVEAuthCookie=ticket"
    else:
        assert sent[-1].headers["Authorization"] == "PVEAPIToken=user@pve!id=secret"


def test_see_other_does_not_resend_password(api: ProxmoxAPI) -> None:
    """Get the result of the login from the target of a 303 redirect."""
    api.options.follow_redirects = True
    api.options.api_password = "secret"
    redirect = requests.Response()
    redirect.status_code = 303
    redirect.headers["Location"] = "https://other/ticket"
    with patch("check_pve.requests.post", return_value=redirect) as post, patch(
        "check_pve.requests.get"
    ) as get:
        get.return_value.json.return_value = {"data": {"ticket": "ticket"}}
        api.login()
    assert post.call_count == 1
    assert get.call_args.args == ("https://other/ticket",)
    assert "data" not in get.call_args.kwargs


@pytest.mark.parametrize(
    "location, message, count",
    [
        ("http://other/", "API redirects to an address without HTTPS", 1),
        ("/loop", "API request was redirected too often", 6),
    ],
)
def test_rejected_redirects(api: ProxmoxAPI, location: str, message: str, count: int) -> None:
    """Never send credentials without encryption or follow redirects forever."""
    api.options.follow_redirects = True
    response = requests.Response()
    response.status_code = 307
    response.headers["Location"] = location
    with patch("check_pve.requests.get", return_value=response) as get:
        with pytest.raises(RequestError, match=message):
            api.get("version")
    assert get.call_count == count
