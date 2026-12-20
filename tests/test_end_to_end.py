"""End-to-end tests against a fake API."""

import shlex
import sys
from typing import Any, Dict
from unittest.mock import MagicMock, patch

import pytest

from check_pve import main


@pytest.mark.parametrize(
    "args, api, exit_code, expected_output",
    [
        pytest.param(
            "-m cluster",
            {"cluster/status": [{"unexpected": "data"}]},
            3,
            "Unexpected error",
            id="unexpected api data is not a warning",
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
        return MagicMock(ok=True, json=lambda: {"data": data})

    argv = ["check_pve.py", "-e", "pve", "-u", "icinga@pve", "-t", "id=secret", *shlex.split(args)]
    with patch.object(sys, "argv", argv), patch("check_pve.requests.get", fake_get):
        with pytest.raises(SystemExit) as result:
            main()

    assert expected_output in capsys.readouterr().out
    assert result.value.code == exit_code
