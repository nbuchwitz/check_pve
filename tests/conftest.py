"""Shared API and check fixtures."""

from argparse import Namespace

import pytest

from check_pve import CheckPVE, ProxmoxAPI, parse_args


@pytest.fixture
def options() -> Namespace:
    """Options with a mode which needs no other arguments."""
    return parse_args(["-e", "mock-endpoint", "-u", "user@pve", "-t", "id=secret", "-m", "cluster"])


@pytest.fixture
def api(options: Namespace) -> ProxmoxAPI:
    """Client for the API, without login."""
    return ProxmoxAPI(options)


@pytest.fixture
def pve_instance(options: Namespace, api: ProxmoxAPI) -> CheckPVE:
    """Check command, set options to select another mode."""
    return CheckPVE(options, api)
