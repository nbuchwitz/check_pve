#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# ------------------------------------------------------------------------------
# check_pve.py - A check plugin for Proxmox Virtual Environment (PVE).
# Copyright (C) 2018-2026  Nicolai Buchwitz <nb@tipi-net.de>
#
# Version: 2.1.0
#
# ------------------------------------------------------------------------------
# This program is free software; you can redistribute it and/or
# modify it under the terms of the GNU General Public License
# as published by the Free Software Foundation; either version 2
# of the License, or (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program; if not, write to the Free Software
# Foundation, Inc., 59 Temple Place - Suite 330, Boston, MA  02111-1307, USA.
# ------------------------------------------------------------------------------

"""Proxmox VE monitoring check command for various monitoring systems like Icinga and others."""

import math
import os
import re
import ssl
import sys
from collections import Counter
from time import monotonic
from typing import Callable, Dict, Iterable, List, NamedTuple, Optional, Set, Tuple, Union
from urllib.parse import urljoin, urlsplit

try:
    import argparse
    from datetime import datetime, timezone
    from enum import Enum

    import requests
    from packaging import version
    from requests.packages.urllib3.exceptions import InsecureRequestWarning

except ImportError as e:
    print(f"UNKNOWN - Missing python module: {str(e)}")
    sys.exit(3)

VERSION = "2.1.0"

# Timeout for API requests in seconds
CHECK_API_TIMEOUT = 30
BACKUP_AGE_TIMEOUT = 45

REDIRECT_CODES = (301, 302, 303, 307, 308)
MAX_REDIRECTS = 5

# Seconds a backup job may take to start
BACKUP_START_TOLERANCE = 300

# Failed backup tasks for which the log is read
MAX_FAILED_BACKUPS = 10

UNIT_SCALE = {
    "GB": 10**9,
    "MB": 10**6,
    "KB": 10**3,
    "GiB": 2**30,
    "MiB": 2**20,
    "KiB": 2**10,
    "B": 1,
}


class CheckState(Enum):
    """Check return values."""

    OK = 0
    WARNING = 1
    CRITICAL = 2
    UNKNOWN = 3

    def get_severity(self) -> int:
        """Get the order of states, so that UNKNOWN does not hide a problem."""
        return ("OK", "UNKNOWN", "WARNING", "CRITICAL").index(self.name)


def exit_with_state(state: CheckState, message: str, perfdata: Iterable[str] = ()) -> None:
    """Print message and performance data and exit with the code of the state."""
    # Reserve "|" for performance data.
    output = f"{state.name} - {message.replace('|', '/')}"
    if perfdata:
        output += f"|{' '.join(perfdata)}"
    print(output)
    sys.exit(state.value)


class Thresholds(NamedTuple):
    """Limits which apply to a metric."""

    warning: Optional[float] = None
    critical: Optional[float] = None
    lower: bool = False

    def get_state(self, value: float) -> CheckState:
        """Compare a value with the limits."""
        for limit, state in (
            (self.critical, CheckState.CRITICAL),
            (self.warning, CheckState.WARNING),
        ):
            if limit is not None and (value < limit if self.lower else value > limit):
                return state

        return CheckState.OK

    def __str__(self) -> str:
        """Return the limits in the format of the performance data."""
        suffix = ":" if self.lower else ""
        return ";".join(
            "" if limit is None else f"{limit}{suffix}" for limit in (self.warning, self.critical)
        )


NO_THRESHOLDS = Thresholds()


class Metric(NamedTuple):
    """Metric which can have thresholds. Variable parts of the name are in angle brackets."""

    name: str
    lower: bool = False
    # Metric whose thresholds apply if this one has none
    fallback: Optional[str] = None
    named_only: bool = False
    default_warning: Optional[float] = None
    default_critical: Optional[float] = None
    # Use thresholds without a name only with (True) or without (False) -M
    scaled: Optional[bool] = None

    def matches(self, name: str) -> bool:
        """Check if this is the metric with the given name."""
        pattern = re.sub("<.+?>", ".+", self.name.replace("<vmid>", "[1-9][0-9]*"))
        return name == self.name or re.fullmatch(pattern, name) is not None

    def uses_unnamed(self, values_mb: bool) -> bool:
        """Check if thresholds without a name apply to this metric."""
        return not self.named_only and self.scaled in (None, values_mb)


# Use percentages by default and scaled units with -M.
USAGE_METRICS = (Metric("usage", scaled=False), Metric("used", scaled=True))


class RequestError(Exception):
    """Exception for request related errors."""

    def __init__(self, message: str, rc: int = 0) -> None:
        self.message = message
        self.rc = rc

        super().__init__(self.message)


class NoResponseError(RequestError):
    """Exception for requests without a complete response."""


class Product(NamedTuple):
    """Differences between the APIs of the supported products."""

    name: str
    short: str
    port: int
    token_separator: str
    default_node: Optional[str]
    basic_privileges: Tuple[Tuple[str, str], ...]


PVE = Product(
    name="Proxmox VE",
    short="PVE",
    port=8006,
    token_separator="=",
    default_node=None,
    basic_privileges=(
        ("/", "Sys.Audit"),
        ("/storage", "Datastore.Audit"),
        ("/vms", "VM.Audit"),
    ),
)
PBS = Product(
    name="Proxmox Backup Server",
    short="PBS",
    port=8007,
    token_separator=":",
    default_node="localhost",
    basic_privileges=(("/", "Sys.Audit"), ("/datastore", "Datastore.Audit")),
)
PRODUCTS = {"pve": PVE, "pbs": PBS}


class ProxmoxAPI:
    """Client for the API of Proxmox VE and Proxmox Backup Server."""

    def __init__(self, options: argparse.Namespace) -> None:
        self.options = options
        self.product = PRODUCTS[options.product]
        self.headers = {}
        self.cookies = {}

    def login(self) -> None:
        """Log in with the password or use the API token."""
        options = self.options
        if options.api_token_file is not None:
            options.api_token = self._get_file_line(options.api_token_file)
        if options.api_password_file is not None:
            options.api_password = self._get_file_line(options.api_password_file)

        if options.api_password is not None:
            data = {"username": options.api_user, "password": options.api_password}
            ticket = self._request(requests.post, "access/ticket", data=data, timeout=5)["ticket"]
            self.cookies[f"{self.product.short}AuthCookie"] = ticket
        elif options.api_token is not None:
            options.api_token = options.api_token.strip()
            secret = options.api_token.replace("=", self.product.token_separator, 1)
            token = f"{options.api_user}!{secret}"
            # requests shows invalid headers in its error message
            if not token.isprintable():
                raise RequestError("Username or API token contains invalid characters")
            self.headers["Authorization"] = f"{self.product.short}APIToken={token}"

    @staticmethod
    def _get_file_line(filename: str) -> str:
        """Read the first line of a file and return it without the newline."""
        with open(filename) as file:
            return file.readline().rstrip("\r\n")

    def get(
        self, path: str, params: Optional[Dict] = None, timeout: float = CHECK_API_TIMEOUT
    ) -> Union[Dict, List]:
        """Get data from the API.

        Catch RequestError if the check already has other results. After a NoResponseError,
        stop or shorten further requests to stay within the monitoring timeout.
        """
        return self._request(requests.get, path, params=params, timeout=timeout)

    def _request(
        self, send: Callable, path: str, **kwargs: Union[Dict, float, None]
    ) -> Union[Dict, List]:
        url = f"https://{self.options.api_endpoint}:{self.options.api_port}/api2/json/{path}"
        response = self._send(send, url, **kwargs)
        for _ in range(MAX_REDIRECTS):
            if response.status_code not in REDIRECT_CODES or not self.options.follow_redirects:
                break
            url = urljoin(url, response.headers.get("Location", ""))
            if not url.startswith("https://"):
                raise RequestError("API redirects to an address without HTTPS")
            # The new address already contains the parameters
            kwargs.pop("params", None)
            if response.status_code == 303:
                # The result is at the new address, which must not get the password
                send = requests.get
                kwargs.pop("data", None)
            response = self._send(send, url, **kwargs)

        if response.status_code in REDIRECT_CODES:
            if self.options.follow_redirects:
                raise RequestError("API request was redirected too often")
            target = urlsplit(urljoin(url, response.headers.get("Location", "")))
            # Without credentials
            host = _redact(target.netloc.rpartition("@")[2], self.options)
            raise RequestError(
                f"API request was redirected to {target.scheme}://{host}. "
                "Check --api-endpoint and --api-port or use --follow-redirects"
            )

        if response.ok:
            try:
                result = response.json()["data"]
            except (ValueError, KeyError, TypeError) as e:
                raise NoResponseError("API returned an invalid response") from e

            if result is None:
                raise RequestError("API returned no data")
            return result

        message = "Could not fetch data from API: "
        if response.status_code == 401:
            message += "Invalid username, password or API token"
        elif response.status_code == 403:
            message += (
                "Access denied. Please check if API user has sufficient permissions / "
                "the correct role has been assigned."
            )
        else:
            message += f"HTTP error code was {response.status_code}"
            if response.reason:
                message += f" ({_redact(response.reason.strip(), self.options)})"

        raise RequestError(message, response.status_code)

    def _send(
        self, send: Callable, url: str, **kwargs: Union[Dict, float, None]
    ) -> requests.Response:
        """Send a request with the credentials, without following redirects."""
        try:
            return send(
                url,
                verify=self.options.api_ca_file or not self.options.api_insecure,
                # Keep ~/.netrc from replacing the API token
                auth=lambda request: request,
                allow_redirects=False,
                cookies=self.cookies,
                headers=self.headers,
                **kwargs,
            )
        except requests.exceptions.RequestException as e:
            raise NoResponseError(self._get_connection_error(e)) from e

    def _get_connection_error(self, error: requests.exceptions.RequestException) -> str:
        """Get the message for a failed connection."""
        exceptions = requests.exceptions
        if isinstance(error, exceptions.ReadTimeout):
            return f"{self.product.short} API did not respond in time"

        # Some versions of Python and requests only have the reason in the text
        text = str(error).lower()
        reason = str(error)
        if isinstance(error, exceptions.ConnectTimeout):
            reason = "Connection timeout"
        elif isinstance(error, exceptions.ProxyError):
            reason = "Proxy connection failed"
        elif (
            isinstance(error, exceptions.SSLError)
            or "certificate verify failed" in text
            or ("ssl" in text and "certificate" in text)
        ):
            reason = "Certificate validation failed"
            details = re.search(r"certificate verify failed: (.+?)\.? \(_ssl", str(error))
            if details:
                reason += f" ({details.group(1)})"
        elif any(
            part in text
            for part in (
                "name or service not known",
                "name resolution",
                "failed to resolve",
                "gaierror",
            )
        ):
            reason = "Failed to resolve hostname"
        elif "connection refused" in text:
            reason = "Connection refused"

        return f"Could not connect to {self.product.short} API: {_redact(reason, self.options)}"


class Privilege(NamedTuple):
    """Privilege which a check needs in addition to the basic ones."""

    path: str
    names: Tuple[str, ...]
    purpose: str
    before: Optional[str]
    product: Product

    def __str__(self) -> str:
        """Return the sufficient privileges and their path."""
        return f"{' or '.join(self.names)} on {self.path}"


def requires_privilege(
    path: str,
    *names: str,
    purpose: str = "",
    before: Optional[str] = None,
    product: Product = PVE,
) -> Callable:
    """Annotate a check with an additional privilege, of which any of the names is sufficient.

    Use before if only versions of the product older than the given one need it.
    """

    def annotate(check: Callable) -> Callable:
        check.privileges = (
            *getattr(check, "privileges", ()),
            Privilege(path, names, purpose, before, product),
        )
        return check

    return annotate


class CheckMode(NamedTuple):
    """Check mode with the arguments it needs."""

    name: str
    check: Callable
    needs_node: bool
    metrics: Tuple[Metric, ...]

    def get_metric(self, name: str) -> Optional[Metric]:
        """Get the metric with the given name."""
        return next((metric for metric in self.metrics if metric.matches(name)), None)

    def get_thresholds(self, options: argparse.Namespace, name: str) -> Thresholds:
        """Get the thresholds for a metric, including its fallback and those without a name."""
        metric = self.get_metric(name)
        names = [name]
        if metric.fallback:
            names.append(metric.fallback)
        if metric.uses_unnamed(options.values_mb):
            names.append(None)

        warning, critical = (
            next((limits[key] for key in names if key in limits), default)
            for limits, default in (
                (options.threshold_warning, metric.default_warning),
                (options.threshold_critical, metric.default_critical),
            )
        )
        return Thresholds(warning, critical, metric.lower)


CHECK_MODES: Dict[Product, Dict[str, CheckMode]] = {PVE: {}, PBS: {}}


def check_mode(
    name: str,
    *aliases: str,
    products: Tuple[Product, ...] = (PVE,),
    needs_node: bool = True,
    metrics: Tuple[Metric, ...] = (),
) -> Callable:
    """Make a method available as check mode. Aliases are old spellings of the name."""

    def register(check: Callable) -> Callable:
        mode = CheckMode(name, check, needs_node, metrics)
        for product in products:
            CHECK_MODES[product].update({spelling: mode for spelling in (name, *aliases)})
        return check

    return register


class ArgumentParser(argparse.ArgumentParser):
    """Argument parser which reports usage errors as UNKNOWN."""

    def error(self, message: str) -> None:
        """Exit with UNKNOWN instead of 2 (CRITICAL)."""
        exit_with_state(CheckState.UNKNOWN, message)


class CheckPVE:
    """Check command for Proxmox VE and Proxmox Backup Server."""

    def __init__(self, options: argparse.Namespace, api: ProxmoxAPI) -> None:
        self.options = options
        self.api = api
        self.product = api.product
        self.perfdata = []
        self.check_result = CheckState.OK
        self.check_message = ""

    def run(self) -> None:
        """Run the check or the test of the setup and exit."""
        try:
            self.api.login()
            if self.options.check_setup:
                sys.exit(0 if self.check_setup() else 1)

            CHECK_MODES[self.product][self.options.mode].check(self)
        except RequestError as e:
            if self.options.check_setup:
                self._print_setup_error(e.message)
                sys.exit(1)
            exit_with_state(CheckState.UNKNOWN, e.message)

        exit_with_state(self.check_result, self.check_message, self.perfdata)

    def _check_node_status(self, key: str, message: str, metric: str = "usage") -> None:
        """Check a value from the status of the node."""
        data = self.api.get(f"nodes/{self.options.node}/status")
        self._check_usage(data[key], message, metric)

    def _check_usage(self, result: Union[Dict, float], message: str, metric: str = "usage") -> None:
        """Check a fraction, or a dict with used and total bytes."""
        if isinstance(result, dict):
            shown = self._check_used_space(result)[1]
        else:
            usage = round(float(result) * 100, 2)
            self._check_metric(metric, usage)
            shown = f"{usage} %"

        self.check_message = f"{message} {shown}"

    def _check_used_space(
        self, result: Dict, suffix: str = "", label_suffix: str = ""
    ) -> Tuple[CheckState, str]:
        """Check used and total bytes and return the state and the usage as text."""
        total = round(self.scale_value(result["total"]), 2)
        used = round(self.scale_value(result["used"]), 2)
        usage = self.percentage(result["used"], result["total"])
        unit = self.options.unit
        states = (
            self._check_metric(f"usage{suffix}", usage, label=f"usage{label_suffix}"),
            self._check_metric(f"used{suffix}", used, unit, total, label=f"used{label_suffix}"),
        )
        shown = f"{used} {unit}" if self.options.values_mb else f"{usage} %"
        return max(states, key=CheckState.get_severity), shown

    def _set_summary(
        self, kind: str, results: List[Tuple[str, CheckState, str]], counts: str = ""
    ) -> None:
        """Set the message to a list of names with their state and details."""
        problems = sum(state != CheckState.OK for _, state, _ in results)
        if problems:
            self.check_message = f"{problems} of {len(results)} {kind} have problems{counts}:"
        else:
            self.check_message = f"All {len(results)} {kind} are OK{counts}:"

        for name, state, details in results:
            self.check_message += f"\n- {name}: {details}"
            if state != CheckState.OK:
                self.check_message += f" ({state.name})"

    @check_mode(
        "vm",
        needs_node=False,
        metrics=(
            Metric("cpu"),
            Metric("memory"),
            Metric("disk"),
            Metric("cpu_<vmid>", fallback="cpu"),
            Metric("memory_<vmid>", fallback="memory"),
            Metric("disk_<vmid>", fallback="disk"),
        ),
    )
    @requires_privilege("/pool", "Pool.Audit", purpose="with --ignore-pools")
    def check_vm(self) -> None:
        """Check status and resource usage of all guests or a single one."""
        self._check_guests(only_status=False)

    @check_mode("vm-status", "vm_status", needs_node=False)
    @requires_privilege("/pool", "Pool.Audit", purpose="with --ignore-pools")
    def check_vm_status(self) -> None:
        """Check only the status of all guests or a single one."""
        self._check_guests(only_status=True)

    def _check_guests(self, only_status: bool) -> None:
        guests = self._get_guests()
        if self.options.name is None and self.options.vmid is None:
            self._check_all_guests(guests, only_status)
        else:
            self._check_single_guest(guests, only_status)

    def _check_all_guests(self, data: List[Dict], only_status: bool) -> None:
        ignored = set(self.options.ignore_vmids)
        for pool in self.options.ignore_pools:
            ignored.update(self._get_pool_members(pool))

        guests = [
            guest
            for guest in data
            if not guest.get("template")
            and self.options.node in (None, guest["node"])
            and guest["vmid"] not in ignored
        ]
        if not guests:
            self._report_no_guests(data)
            return

        results = []
        statuses = Counter()
        unreachable = set()
        for guest in sorted(guests, key=lambda guest: guest["vmid"]):
            vmid, status = guest["vmid"], guest["status"]
            statuses[status] += 1
            state, details = CheckState.OK, status
            if not self.options.ignore_vm_status:
                try:
                    state, reason = self._check_expected_status(guest, unreachable)
                    details += reason
                except RequestError as e:
                    # Avoid another timeout for each guest.
                    if isinstance(e, NoResponseError):
                        unreachable.update(guest["node"] for guest in guests)
                    elif 595 <= e.rc <= 599:
                        unreachable.add(guest["node"])
                    state = CheckState.UNKNOWN
                    details += ", could not check if it starts at boot"

            if status == "running" and not only_status:
                for usage_state, usage in self._check_guest_usage(guest, f"_{vmid}"):
                    state = max(state, usage_state, key=CheckState.get_severity)
                    details += f", {usage}"

            self.raise_result(state)
            name = f"{guest['name']} ({vmid})" if "name" in guest else str(vmid)
            results.append((name, state, details))

        results.sort(key=lambda result: result[1].get_severity(), reverse=True)
        counts = "".join(f", {count} {status}" for status, count in statuses.most_common())
        self._set_summary("guests", results, counts)

    def _report_no_guests(self, data: List[Dict]) -> None:
        """Set the result if there are no guests to check, which is normal for an empty node."""
        node = self.options.node
        self._validate_node()
        if data or self._has_privilege("/vms", "VM.Audit"):
            self.check_message = "No guests to check" + (f" on node '{node}'" if node else "")
        else:
            self.raise_result(CheckState.UNKNOWN)
            self.check_message = "No guests found (requires the 'VM.Audit' permission)"

    def _check_expected_status(self, guest: Dict, unreachable: Set[str]) -> Tuple[CheckState, str]:
        """Check the status of a guest and return the state with the reason.

        Without --expected-vm-status, guests which start at boot have to be running.
        """
        status = guest["status"]
        expected_states = self.options.expected_vm_status
        if expected_states:
            if status in expected_states:
                return CheckState.OK, ""
            return CheckState.CRITICAL, f", expected {' or '.join(expected_states)}"

        if status == "running":
            return CheckState.OK, ""
        if status == "unknown":
            # The node of the guest is offline
            return CheckState.UNKNOWN, ""
        if guest["node"] in unreachable:
            raise RequestError("Node is not reachable")

        config = self.api.get(f"nodes/{guest['node']}/{guest['type']}/{guest['vmid']}/config")
        if int(config.get("onboot", 0)):
            return CheckState.CRITICAL, ", but starts at boot"
        return CheckState.OK, ""

    def _check_single_guest(self, data: List[Dict], only_status: bool) -> None:
        expected_states = self.options.expected_vm_status or ["running"]
        guests = [guest for guest in data if self._is_guest_selected(guest)]
        if not guests:
            self.check_message = f"VM or LXC '{self.options.name or self.options.vmid}' not found"
            self.raise_result(CheckState.WARNING)
            return

        if len(guests) > 1:
            guests = [guest for guest in guests if not guest.get("template")] or guests
        if len(guests) > 1:
            raise RequestError(
                f"Multiple guests named '{self.options.name}', select one with --vmid"
            )

        vm = guests[0]
        status = vm["status"]
        # Offline nodes may omit guest names.
        name = vm.get("name", self.options.name or self.options.vmid)
        guest = f"{'LXC' if vm['type'] == 'lxc' else 'VM'} '{name}' is {status}"

        if status not in expected_states:
            self.check_message = f"{guest} (expected: {' or '.join(expected_states)})"
            if not self.options.ignore_vm_status:
                self.raise_result(CheckState.CRITICAL)
        elif self.options.node and self.options.node != vm["node"]:
            self.check_message = (
                f"{guest}, but located on node '{vm['node']}' instead of '{self.options.node}'"
            )
            self.raise_result(CheckState.WARNING)
        else:
            self.check_message = f"{guest} on node '{vm['node']}'"

        if status == "running" and not only_status:
            self._check_guest_usage(vm)

    def _check_guest_usage(self, vm: Dict, label_suffix: str = "") -> List[Tuple[CheckState, str]]:
        """Check the usage of a guest and return the state and text of each metric."""
        vmid, unit = vm["vmid"], self.options.unit
        cpu = round(vm["cpu"] * 100, 2)
        state = self._check_metric(f"cpu_{vmid}", cpu, label=f"cpu{label_suffix}")
        results = [(state, f"CPU {cpu} %")]
        metrics = [("memory", vm["mem"], vm.get("maxmem"))]
        # PVE only reports disk usage for containers.
        if vm["type"] == "lxc":
            metrics.append(("disk", vm["disk"], vm.get("maxdisk")))

        for metric, used, total in metrics:
            total = float(total or 0)
            name, label = f"{metric}_{vmid}", f"{metric}{label_suffix}"
            if self.options.values_mb:
                value = self.scale_value(used)
                maximum = self.scale_value(total) if total else ""
                state = self._check_metric(name, value, unit, maximum, label)
                results.append((state, f"{metric} {round(value, 2)} {unit}"))
            elif total:
                value = self.percentage(used, total)
                state = self._check_metric(name, value, label=label)
                results.append((state, f"{metric} {value} %"))

        return results

    def _get_guests(self) -> List[Dict]:
        """Get all virtual machines and containers of the cluster."""
        return self.api.get("cluster/resources", params={"type": "vm"})

    def _is_guest_selected(self, guest: Dict) -> bool:
        """Check if a guest is selected with --name or --vmid, or if none is given."""
        idx = self.options.name or self.options.vmid
        return idx is None or idx in (guest.get("name"), guest.get("vmid"))

    def _get_nodes(self) -> Dict[str, Optional[str]]:
        """Get the names of all nodes of the cluster and their status."""
        resources = self.api.get("cluster/resources", params={"type": "node"})
        return {r["node"]: r.get("status") for r in resources if r["type"] == "node"}

    def _validate_node(self) -> None:
        """Check that the requested node exists."""
        node = self.options.node
        if node and node not in self._get_nodes():
            raise RequestError(f"Node '{node}' not found")

    @check_mode("disk-health", products=(PVE, PBS), metrics=(Metric("wearout_<disk>", lower=True),))
    def check_disks(self) -> None:
        """Check disk health on specific Proxmox VE node.

        Disks can be excluded from the check by device name or serial number.
        Thresholds are lower limits for the remaining SSD lifetime in percent.
        """
        ignore_disks = {entry.strip().lower() for entry in self.options.ignore_disks}

        failed = []
        unknown = []
        worn = []
        checked = 0
        for disk in self.api.get(f"nodes/{self.options.node}/disks/list"):
            name = disk["devpath"].replace("/dev/", "")
            serial = disk.get("serial", "") or ""

            if name.lower() in ignore_disks or (serial and serial.lower() in ignore_disks):
                continue

            checked += 1
            description = f"- {disk['devpath']} with serial '{serial}'"
            # PBS uses lowercase "status" values.
            health = disk.get("health") or disk.get("status", "unknown").upper()
            if health in ("UNKNOWN", "SMART Disabled"):
                self.raise_result(CheckState.WARNING)
                unknown.append(description)

            elif health not in ("PASSED", "OK"):
                self.raise_result(CheckState.CRITICAL)
                failed.append(description)

            if disk.get("wearout") not in (None, "N/A"):
                state = self._check_metric(f"wearout_{name}", disk["wearout"])
                if state != CheckState.OK:
                    worn.append(f"{description}: {disk['wearout']} %")

        for problem, affected in (
            ("failed the health test", failed),
            ("have unknown health status", unknown),
            ("have a low remaining lifetime", worn),
        ):
            if affected:
                self.check_message += f"{len(affected)} of {checked} disks {problem}:\n"
                self.check_message += "".join(f"{line}\n" for line in affected)

        if not (failed or unknown or worn):
            self.check_message = "All disks are healthy"

    @check_mode("replication")
    def check_replication(self) -> None:
        """Check replication status for either all or one specific vm / container."""
        params = {"guest": self.options.vmid} if self.options.vmid else None
        data = self.api.get(f"nodes/{self.options.node}/replication", params=params)

        failed = []
        for job in data:
            if job.get("fail_count", 0) > 0:
                failed.append(
                    f"GUEST: {job['guest']}, FAIL_COUNT: {job['fail_count']}, "
                    f"ERROR: {job.get('error', 'unknown')}"
                )
            elif "duration" in job:
                self.add_perfdata(f"duration_{job['id']}", job["duration"], unit="s")

        if failed:
            self.check_message = f"Failed replication jobs on {self.options.node}: " + "; ".join(
                failed
            )
            self.raise_result(CheckState.WARNING)
        elif not data:
            self.check_message = f"No replication jobs found on {self.options.node}"
            if not self._has_privilege("/vms", "VM.Audit"):
                self.check_message += " (requires the 'VM.Audit' permission)"
                self.raise_result(CheckState.UNKNOWN)
        else:
            self.check_message = f"No failed replication jobs on {self.options.node}"

    @check_mode("services", products=(PVE, PBS))
    def check_services(self) -> None:
        """Check state of core services on Proxmox VE node."""
        data = self.api.get(f"nodes/{self.options.node}/services")

        failed = {}
        for service in data:
            if service["name"] in self.options.ignore_services:
                continue

            if self._is_service_failed(service):
                failed[service["name"]] = service["desc"]

        if failed:
            self.raise_result(CheckState.CRITICAL)
            message = f"{len(failed)} services are not running:\n\n"
            for name, description in failed.items():
                message += f"- {description} ({name}) is not running\n"
            self.check_message = message
        else:
            self.check_message = "All services are running"

    @staticmethod
    def _is_service_failed(service: Dict[str, str]) -> bool:
        if "active-state" not in service:
            # PBS only reports the systemd substate.
            return service["state"] not in ("running", "exited", "success", "reload") and (
                service["state"] == "failed"
                or service.get("unit-state") in ("enabled", "enabled-runtime")
            )

        active_state = service["active-state"]

        # "success" and "exited" are finished oneshot services
        if service["state"] in ("running", "success"):
            return False
        if service["state"] == "exited" and active_state == "active":
            return False

        if active_state in ("reloading", "refreshing"):
            return False
        if active_state in ("active", "failed"):
            return True

        # Enabled, but not started on nodes without a cluster
        if service["name"] == "corosync":
            return False

        return service.get("unit-state") in ("enabled", "enabled-runtime")

    @check_mode("subscription", products=(PVE, PBS), metrics=(Metric("days_left", lower=True),))
    def check_subscription(self) -> None:
        """Check subscription status on Proxmox VE node."""
        data = self.api.get(f"nodes/{self.options.node}/subscription")

        # https://pve.proxmox.com/pve-docs/api-viewer/#/nodes/{node}/subscription
        status = data["status"].lower()
        inactive = {
            "new": (CheckState.WARNING, "Subscription not yet checked"),
            "notfound": (CheckState.WARNING, "No valid subscription found"),
            "suspended": (CheckState.WARNING, "Subscription suspended"),
            "expired": (CheckState.CRITICAL, "Subscription expired"),
            "invalid": (CheckState.CRITICAL, "Subscription invalid"),
        }
        if status != "active":
            unexpected = f"{self.product.short} API returned unexpected status '{data['status']}'"
            state, self.check_message = inactive.get(status, (CheckState.UNKNOWN, unexpected))
            self.raise_result(state)
            return

        product, due_date = data["productname"], data["nextduedate"]
        days_left = (datetime.strptime(due_date, "%Y-%m-%d").date() - datetime.today().date()).days
        state = self.get_thresholds("days_left").get_state(days_left)
        self.raise_result(state)
        if state == CheckState.OK:
            self.check_message = f"{product} is valid until {due_date}"
        else:
            unit = "day" if days_left == 1 else "days"
            self.check_message = f"{product} will expire in {days_left} {unit} ({due_date})"

    @check_mode("updates", products=(PVE, PBS), metrics=(Metric("updates"),))
    @requires_privilege("/nodes", "Sys.Modify", before="9.2.31")
    def check_updates(self) -> None:
        """Check for package updates on Proxmox VE node."""
        updates = self.api.get(f"nodes/{self.options.node}/apt/update")
        count = len(updates)

        if count:
            msg = "{} pending update"
            if count > 1:
                msg += "s"
            self.check_message = msg.format(count)
        else:
            self.check_message = "System up to date"

        if self.options.threshold_warning or self.options.threshold_critical:
            self.raise_result(self.get_thresholds("updates").get_state(count))
        elif count:
            self.raise_result(CheckState.WARNING)

    @check_mode("cluster", needs_node=False)
    def check_cluster_status(self) -> None:
        """Check if cluster is operational."""
        data = self.api.get("cluster/status")

        nodes = {}
        quorate = None
        cluster = ""
        for elem in data:
            if elem["type"] == "cluster":
                quorate = elem["quorate"]
                cluster = elem["name"]
            elif elem["type"] == "node":
                nodes[elem["name"]] = elem["online"]

        if quorate is None:
            self.check_message = "No cluster configuration found"
        elif quorate:
            node_count = len(nodes)
            nodes_online_count = sum(bool(online) for online in nodes.values())

            if node_count > nodes_online_count:
                diff = node_count - nodes_online_count
                self.raise_result(CheckState.WARNING)
                self.check_message = f"Cluster '{cluster}' is healthy, but {diff} node(s) offline"
            else:
                self.check_message = f"Cluster '{cluster}' is healthy"

            self.add_perfdata("nodes_total", node_count, unit="")
            self.add_perfdata("nodes_online", nodes_online_count, unit="")
        else:
            self.raise_result(CheckState.CRITICAL)
            self.check_message = "Cluster is unhealthy - no quorum"

    @check_mode("qdevice", needs_node=False)
    def check_qdevice(self) -> None:
        """Check if the node of the API endpoint is connected to the QDevice."""
        data = self.api.get("cluster/config/qdevice")

        if not data:
            self.raise_result(CheckState.CRITICAL)
            self.check_message = "QDevice is not set up or its service is not running"
            return

        state = data.get("State", "unknown")
        host = data.get("QNetd host", "unknown")
        if state == "Connected":
            self.check_message = f"QDevice is connected to {host}"
        else:
            self.raise_result(CheckState.CRITICAL)
            self.check_message = f"QDevice is not connected to {host} (state: {state})"

    def _get_zfs_pools(self) -> List[Dict]:
        """Get all ZFS pools of the node, or only the one given with --name."""
        pools = self.api.get(f"nodes/{self.options.node}/disks/zfs")
        return [pool for pool in pools if self.options.name in (None, pool["name"])]

    @check_mode("zfs-fragmentation", products=(PVE, PBS), metrics=(Metric("fragmentation_<pool>"),))
    def check_zfs_fragmentation(self) -> None:
        """Check all or one specific ZFS pool for fragmentation."""
        name = self.options.name
        above = []
        pools = self._get_zfs_pools()
        if name is not None and not pools:
            self.raise_result(CheckState.UNKNOWN)
            self.check_message = f"Could not fetch fragmentation of ZFS pool '{name}'"
            return

        for pool in pools:
            metric = f"fragmentation_{pool['name']}"
            label = metric if name is None else "fragmentation"
            state = self._check_metric(metric, pool["frag"], label=label)
            if state != CheckState.OK:
                above.append((state, pool))

        if name is not None:
            self.check_message = f"Fragmentation of ZFS pool '{name}' is "
            self.check_message += f"above thresholds: {above[0][1]['frag']} %" if above else "OK"
        elif above:
            above.sort(key=lambda entry: entry[0].get_severity(), reverse=True)
            self.check_message = (
                f"{len(above)} of {len(pools)} ZFS pools are above fragmentation thresholds:\n"
            )
            self.check_message += "\n".join(
                f"- {pool['name']} ({pool['frag']} %) is {state.name}" for state, pool in above
            )
        else:
            self.check_message = "Fragmentation of all ZFS pools is OK"

    @check_mode("zfs-health", products=(PVE, PBS))
    def check_zfs_health(self) -> None:
        """Check all or one specific ZFS pool for health."""
        name = self.options.name
        pools = self._get_zfs_pools()
        if name is not None and not pools:
            self.raise_result(CheckState.UNKNOWN)
            self.check_message = f"Could not fetch health of ZFS pool '{name}'"
            return

        details = self._get_zfs_details([pool["name"] for pool in pools])
        unhealthy = [pool for pool in pools if pool["health"].lower() != "online"]
        unread = [pool["name"] for pool in pools if not details.get(pool["name"], {}).get("errors")]
        errors = {
            pool: data["errors"]
            for pool, data in details.items()
            if data["errors"] not in ("", "No known data errors")
        }
        if unhealthy:
            self.raise_result(CheckState.CRITICAL)
            self.check_message = f"{len(unhealthy)} ZFS pools are not healthy:\n\n"
            self.check_message += "\n".join(
                f"- {pool['name']} ({pool['health']}) is not healthy" for pool in unhealthy
            )
        elif errors:
            self.check_message = f"{len(errors)} ZFS pools have data errors"
        elif unread:
            self.check_message = (
                f"ZFS pool '{name}' is online" if name else "All ZFS pools are online"
            )
        elif name is not None:
            self.check_message = f"ZFS pool '{name}' is healthy"
        else:
            self.check_message = "All ZFS pools are healthy"

        if errors:
            self.raise_result(CheckState.WARNING)
        for pool, data in details.items():
            for text in (errors.get(pool), data["status"]):
                if text:
                    self.check_message += f"\n- {pool}: {text}"

        if unread:
            self.raise_result(CheckState.UNKNOWN)
            self.check_message += f"\nCould not check for data errors: {', '.join(unread)}"

    def _get_zfs_details(self, pools: List[str]) -> Dict[str, Dict[str, str]]:
        """Get the texts about errors and the status of all pools which can be read."""
        details = {}
        # Suspended pools may not respond.
        deadline = datetime.now().timestamp() + 20
        for name in pools:
            if datetime.now().timestamp() > deadline:
                break

            try:
                data = self.api.get(f"nodes/{self.options.node}/disks/zfs/{name}", timeout=10)
            except NoResponseError:
                break
            except RequestError:
                continue

            if isinstance(data, dict):
                details[name] = {
                    key: " ".join(str(data.get(key) or "").split()) for key in ("errors", "status")
                }

        return details

    @check_mode("ceph-health", needs_node=False)
    def check_ceph_health(self) -> None:
        """Check health of CEPH cluster."""
        data = self.api.get("cluster/ceph/status")
        ceph_health = data.get("health", {})

        if "status" not in ceph_health:
            self.raise_result(CheckState.UNKNOWN)
            self.check_message = (
                "Could not fetch Ceph status from API. "
                "Check the output of 'pvesh get cluster/ceph' on your node"
            )
            return

        state, text = {
            "HEALTH_OK": (CheckState.OK, "healthy"),
            "HEALTH_WARN": (CheckState.WARNING, "in warning state"),
            "HEALTH_ERR": (CheckState.CRITICAL, "in critical state"),
        }.get(ceph_health["status"], (CheckState.UNKNOWN, "in unknown state"))
        self.raise_result(state)
        self.check_message = f"Ceph Cluster is {text}"

        for check in ceph_health.get("checks", {}).values():
            message = check.get("summary", {}).get("message")
            if message:
                self.check_message += f"\n- {message}"

    def _get_bridge_hint(self, ifaces: List[Dict]) -> str:
        # The API omits bridges without permission
        if any(iface.get("type") in ("bridge", "OVSBridge") for iface in ifaces):
            return ""
        try:
            if self._has_privilege("/sdn/zones/localnetwork", "SDN.Audit", "SDN.Use"):
                return ""
        except RequestError:
            return "\nCould not check the 'SDN.Audit' permission, which is needed for bridges"

        return "\nBridges can not be checked without the 'SDN.Audit' permission"

    @staticmethod
    def _get_bond_members(iface: Dict) -> List[str]:
        return (iface.get("slaves") or iface.get("ovs_bonds") or "").split()

    @check_mode("network-status")
    @requires_privilege(
        "/sdn/zones/localnetwork", "SDN.Audit", "SDN.Use", purpose="to check bridges"
    )
    def check_network_status(self) -> None:
        """Check network interface status and bond health."""
        name = self.options.name
        data = self.api.get(f"nodes/{self.options.node}/network")

        if not data:
            self.raise_result(CheckState.UNKNOWN)
            self.check_message = "Could not fetch network interface data from API"
            return

        # Check bond members via the bond.
        bond_members = set()
        used_ports = set()
        for iface in data:
            bond_members.update(self._get_bond_members(iface))
            for key in ("bridge_ports", "ovs_ports"):
                used_ports.update((iface.get(key) or "").split())

        active = {iface.get("iface") for iface in data if iface.get("active")}
        down = []
        degraded = []
        found = name is None
        for iface in data:
            iface_name = iface.get("iface", "")
            iface_type = iface.get("type", "")
            if iface_name in self.options.ignore_interfaces or name not in (None, iface_name):
                continue

            found = True
            if iface_type in ("bond", "OVSBond"):
                members = self._get_bond_members(iface)
                active_members = [member for member in members if member in active]
                if len(active_members) < len(members):
                    degraded.append(self._describe_degraded_bond(iface, active_members))

                # The API never reports an Open vSwitch bond as active
                is_down = iface_type == "bond" and iface_name not in active
                if is_down or (members and not active_members):
                    down.append(iface_name)

            elif iface_type in ("bridge", "OVSBridge", "vlan", "eth", "unknown"):
                is_unused = (
                    iface_type in ("eth", "unknown")
                    and not iface.get("autostart", 0)
                    and iface.get("method", "manual") == "manual"
                    and iface_name not in used_ports
                )
                is_expected_down = name is None and (iface_name in bond_members or is_unused)
                if iface_name not in active and not is_expected_down:
                    down.append(iface_name)

            elif name:
                raise RequestError(f"Unsupported interface type '{iface_type}' for '{name}'")

        if not found:
            self.raise_result(CheckState.UNKNOWN)
            self.check_message = (
                f"Network interface '{name}' not found on node '{self.options.node}'"
                f"{self._get_bridge_hint(data)}"
            )
            return

        if degraded or down:
            self.raise_result(CheckState.CRITICAL if down else CheckState.WARNING)
            self.check_message = "\n".join(
                degraded + [f"Interface '{iface}' is down" for iface in down]
            )
        else:
            if name:
                self.check_message = f"Network interface '{name}' is healthy"
            else:
                self.check_message = (
                    f"All network interfaces on node '{self.options.node}' are healthy"
                )

        if name is None:
            self.check_message += self._get_bridge_hint(data)

    def _describe_degraded_bond(self, bond: Dict, active_members: List[str]) -> str:
        members = self._get_bond_members(bond)
        message = (
            f"Bond '{bond['iface']}' degraded: {len(active_members)}/{len(members)} "
            f"members active (mode: {bond.get('bond_mode', '')})"
        )
        primary = bond.get("bond-primary")
        if primary:
            status = "active" if primary in active_members else "inactive"
            message += f", primary: {primary} ({status})"

        return message

    @staticmethod
    def _is_task_failed(status: str) -> bool:
        # Tasks finished with warnings have the status "WARNINGS: <count>"
        return status != "OK" and not status.startswith("WARNINGS")

    @check_mode(
        "task-queue",
        needs_node=False,
        metrics=(
            Metric("running", fallback="running_tasks"),
            Metric("running_tasks"),
            Metric("failed_tasks"),
            Metric("delta", named_only=True),
        ),
    )
    def check_task_queue(self) -> None:
        """Check cluster task queue for running and failed tasks."""
        delta = self.get_thresholds("delta").critical
        unreadable = []
        if delta is not None:
            tasks, unreadable = self._get_task_history(delta, source="all")
        else:
            tasks = self.api.get("cluster/tasks")
            if self.options.node is not None:
                tasks = [t for t in tasks if t.get("node") == self.options.node]
                if not tasks:
                    self._validate_node()

        # cluster/tasks omits the status of running tasks.
        task_types = Counter()
        failed_count = 0
        for task in tasks:
            status = task.get("status", "RUNNING")
            if status == "RUNNING":
                task_types[task.get("type", "unknown")] += 1
            elif self._is_task_failed(status):
                failed_count += 1

        running_count = sum(task_types.values())
        scope = f"Node '{self.options.node}'" if self.options.node else "Cluster"
        self.check_message = f"{scope}: {running_count} tasks running"
        if task_types:
            details = ", ".join(f"{count} {kind}" for kind, count in sorted(task_types.items()))
            self.check_message += f" ({details})"
        if failed_count:
            self.check_message += f", {failed_count} tasks failed"
        if delta is not None:
            self.check_message += f" within the last {delta}s"

        running = self.get_thresholds("running")
        failed = self.get_thresholds("failed_tasks")
        if failed.warning is None and failed.critical is None:
            failed = failed._replace(warning=0)

        for name, count, thresholds in (
            ("running_tasks", running_count, running),
            ("failed_tasks", failed_count, failed),
        ):
            self.raise_result(thresholds.get_state(count))
            self.add_perfdata(name, count, unit="", thresholds=thresholds)

        self._report_unreadable_tasks(unreadable)

    @check_mode(
        "certificate",
        needs_node=False,
        metrics=(Metric("days_left", lower=True, default_warning=30, default_critical=7),),
    )
    def check_certificate(self) -> None:
        """Check SSL certificate expiration for cluster nodes."""
        nodes = list(self._get_nodes())
        if not nodes:
            self.raise_result(CheckState.UNKNOWN)
            self.check_message = "Could not fetch cluster resources from API"
            return

        if self.options.node is not None:
            if self.options.node not in nodes:
                self.raise_result(CheckState.UNKNOWN)
                self.check_message = f"Node '{self.options.node}' not found"
                return
            nodes = [self.options.node]

        thresholds = self.get_thresholds("days_left")

        expired = []
        expiring = []
        days_left = []
        unreadable = []
        for index, node in enumerate(nodes):
            try:
                cert = self._get_node_certificate(node)
            except NoResponseError:
                unreadable += nodes[index:]
                break
            except RequestError:
                cert = None

            if not cert or not cert.get("notafter"):
                unreadable.append(node)
                continue

            expiry = datetime.fromtimestamp(cert["notafter"], tz=timezone.utc)
            days = (expiry - datetime.now(timezone.utc)).days
            days_left.append(days)
            name = f"{node}/{cert['filename']}"
            state = thresholds.get_state(days)
            if days < 0:
                state = CheckState.CRITICAL
                expired.append(name)
            elif state != CheckState.OK:
                expiring.append((days, name))
            self.raise_result(state)

        messages = []
        if expired:
            messages.append(f"{len(expired)} certificate(s) expired: {', '.join(expired)}")
        if expiring:
            details = ", ".join(f"{cert} expires in {days} days" for days, cert in sorted(expiring))
            messages.append(f"{len(expiring)} certificate(s) expiring soon: {details}")

        if messages:
            self.check_message = "\n".join(messages)
        elif unreadable:
            self.raise_result(CheckState.UNKNOWN)
        elif self.options.node:
            self.check_message = f"Certificate on node '{self.options.node}' is valid"
        else:
            self.check_message = f"All certificates on {len(nodes)} node(s) are valid"

        if unreadable:
            message = f"Could not fetch certificate of node(s): {', '.join(unreadable)}"
            self.check_message = "\n".join(filter(None, [self.check_message, message]))

        if days_left:
            self.add_perfdata("days_left", min(days_left), unit="", thresholds=thresholds)

    def _get_node_certificate(self, node: str) -> Optional[Dict]:
        """Get the certificate used by the API of a node."""
        certs = self.api.get(f"nodes/{node}/certificates/info")
        by_name = {cert.get("filename"): cert for cert in certs}
        # A custom certificate is used instead of the default one
        return by_name.get("pveproxy-ssl.pem") or by_name.get("pve-ssl.pem")

    @check_mode(
        "storage",
        metrics=(
            *USAGE_METRICS,
            Metric("usage_<storage>", fallback="usage", scaled=False),
            Metric("used_<storage>", fallback="used", scaled=True),
        ),
    )
    def check_storage(self) -> None:
        """Check availability and usage of all storages of a node or a single one."""
        data = self.api.get(f"nodes/{self.options.node}/storage")
        selected = self.options.name
        results = []
        for storage in data:
            name = storage["storage"]
            if selected and name != selected:
                continue
            if not selected and (
                name in self.options.ignore_storages or not storage.get("enabled", 1)
            ):
                continue

            if not storage.get("active", 1):
                state, details = CheckState.CRITICAL, "inactive"
            elif not storage.get("total"):
                state, details = CheckState.OK, "available"
            else:
                suffix = f"_{name}"
                state, usage = self._check_used_space(storage, suffix, "" if selected else suffix)
                if selected:
                    self.check_message = f"Usage of storage '{name}' is {usage}"
                    return
                details = f"{usage} used"

            self.raise_result(state)
            if selected:
                self.check_message = f"Storage '{name}' is {details} on node '{self.options.node}'"
                return
            results.append((name, state, details))

        if selected:
            self.raise_result(CheckState.CRITICAL)
            self.check_message = f"Storage '{selected}' doesn't exist on node '{self.options.node}'"
            return
        if results:
            self._set_summary("storages", results)
            return

        self.raise_result(CheckState.UNKNOWN)
        if data:
            self.check_message = (
                f"All storages on node '{self.options.node}' are disabled or ignored"
            )
        else:
            self.check_message = (
                f"No storages found on node '{self.options.node}'. "
                "Check if the API user has the 'Datastore.Audit' privilege"
            )

    def _has_privilege(self, path: str, *privileges: str) -> bool:
        """Check if the API user has at least one of the privileges on the given path."""
        permissions = self.api.get("access/permissions", params={"path": path})
        return any((permissions.get(path) or {}).get(p) is not None for p in privileges)

    @staticmethod
    def _print_setup_step(status: str, message: str, details: str = "") -> None:
        """Print the result of a setup step, with colors if stdout is a terminal."""
        label = f"{status:<8}"
        if sys.stdout.isatty() and "NO_COLOR" not in os.environ:
            color = {"OK": 32, "WARNING": 33}.get(status, 31)
            label = f"\033[{color}m{label}\033[0m"

        print(f"{label} {message}")
        if details:
            print(f"{'':<8} {details}")

    def _print_setup_error(self, message: str) -> None:
        """Print an error with a hint."""
        hints = {
            "Failed to resolve": "Check --api-endpoint and the DNS server",
            "Connection": "Check --api-endpoint, --api-port and the firewall",
            "Certificate": "Check the CA (--ca-file) and the names in the certificate",
            "Invalid username": "The username needs a realm (e.g. monitoring@"
            f"{self.product.short.lower()}) and the token "
            "the format TOKEN_ID=TOKEN_SECRET",
        }
        hint = next((hint for text, hint in hints.items() if text in message), "")
        self._print_setup_step("FAILED", message, hint)

    def check_setup(self) -> bool:
        """Test connection, login, nodes and privileges and return False if anything failed."""
        product_version = self.api.get("version")["version"]
        self._print_setup_step("OK", f"Connected to {self.options.api_endpoint}")
        if self.options.api_insecure:
            self._print_setup_step("WARNING", "Certificate is not verified (--insecure)")
        else:
            self._print_setup_step("OK", "Certificate is valid")
        self._print_setup_step("OK", f"Logged in as {self.options.api_user}")
        self._print_setup_step("OK", f"{self.product.name} {product_version}")

        nodes_ok = self.product is not PVE or self._check_setup_nodes()
        privileges_ok = self._check_privileges(product_version)
        return nodes_ok and privileges_ok

    def _check_setup_nodes(self) -> bool:
        """Print the nodes of the cluster and return False if the given one is not available."""
        nodes = self._get_nodes()
        if not nodes:
            raise RequestError("No nodes found in cluster")

        node_ok = not self.options.node or nodes.get(self.options.node) == "online"
        available = ", ".join(sorted(nodes))
        if node_ok:
            self._print_setup_step("OK", f"Nodes: {available}")
        else:
            self._print_setup_step(
                "FAILED",
                f"Node '{self.options.node}' is {nodes.get(self.options.node, 'unknown')}",
                f"Available nodes: {available}",
            )

        return node_ok

    def _check_privileges(self, product_version: str) -> bool:
        """Print basic and optional privileges and return False if a basic one is missing."""
        missing_basic = []
        missing_optional = []

        print("\nBasic privileges:")
        for path, name in self.product.basic_privileges:
            if self._has_privilege(path, name):
                self._print_setup_step("OK", f"{name} on {path}")
            else:
                self._print_setup_step("FAILED", f"{name} on {path} is missing")
                missing_basic.append(name)

        optional = {}
        for mode in dict.fromkeys(CHECK_MODES[self.product].values()):
            for privilege in getattr(mode.check, "privileges", ()):
                if privilege.product is self.product:
                    optional.setdefault(privilege, []).append(mode.name)

        if optional:
            print("\nOptional privileges:")
            for privilege, modes in optional.items():
                if privilege.before and version.parse(product_version) >= version.parse(
                    privilege.before
                ):
                    continue

                usage = f"only needed for {', '.join(modes)} {privilege.purpose}".rstrip()
                if self._has_privilege(privilege.path, *privilege.names):
                    self._print_setup_step("OK", str(privilege), usage)
                else:
                    self._print_setup_step("WARNING", f"{privilege} is missing", usage)
                    missing_optional.append(privilege.names[0])

        if missing_basic or missing_optional:
            if self.product is PBS:
                self._print_pbs_commands(missing_basic, missing_optional)
            else:
                self._print_pve_commands(missing_basic, missing_optional)

        return not missing_basic

    def _get_token_user(self) -> Optional[str]:
        """Get the full name of the API token, without the secret."""
        if not self.options.api_token:
            return None
        return f"{self.options.api_user}!{re.split('[=:]', self.options.api_token)[0]}"

    def _print_pbs_commands(self, missing_basic: List[str], missing_optional: List[str]) -> None:
        roles = ["/ Audit"] if missing_basic else []
        if "Remote.Audit" in missing_optional:
            roles.append("/remote RemoteAudit")

        print("\nTo add privileges, run as root on the Backup Server:")
        for role in roles:
            for auth_id in filter(None, (self.options.api_user, self._get_token_user())):
                print(f"  proxmox-backup-manager acl update {role} --auth-id '{auth_id}'")

    def _print_pve_commands(self, missing_basic: List[str], missing_optional: List[str]) -> None:
        assignee = f"--users '{self.options.api_user}'"
        token_user = self._get_token_user()
        if token_user:
            assignee += f" --tokens '{token_user}'"

        print("\nTo add privileges, run as root on a node (find <role> with 'pveum acl list'):")
        for names in filter(None, (missing_basic, missing_optional)):
            print(f"  pveum role modify <role> --append --privs {','.join(names)}")
        print("If the role is not assigned to / yet:")
        print(f"  pveum acl modify / --roles <role> {assignee}")

    @check_mode(
        "datastore",
        products=(PBS,),
        metrics=(
            Metric("usage"),
            Metric("usage_<datastore>", fallback="usage"),
            Metric("days_left", lower=True, named_only=True),
            Metric("days_left_<datastore>", lower=True, fallback="days_left", named_only=True),
        ),
    )
    def check_datastore(self) -> None:
        """Check availability and usage of datastores."""
        name = self.options.name
        maintenance = {
            store["store"]: store.get("maintenance") for store in self.api.get("admin/datastore")
        }
        data = self.api.get("status/datastore-usage")
        stores = [store for store in data if self._is_store_selected(store["store"])]
        if not stores:
            self.raise_result(CheckState.UNKNOWN)
            if data and not name:
                self.check_message = "All datastores are ignored"
                return

            self.check_message = f"Datastore '{name}' not found" if name else "No datastores found"
            self.check_message += ". Check if the API user has the 'Datastore.Audit' privilege"
            return

        results = []
        for store in stores:
            state, details = self._check_single_datastore(store, maintenance.get(store["store"]))
            self.raise_result(state)
            results.append((store["store"], state, details))

        if len(results) > 1:
            self._set_summary("datastores", results)
            return

        store, state, details = results[0]
        self.check_message = f"Datastore '{store}': {details}"
        if state != CheckState.OK:
            self.check_message += f" ({state.name})"

    def _check_single_datastore(
        self, store: Dict, maintenance: Optional[str]
    ) -> Tuple[CheckState, str]:
        name = store["store"]
        state = CheckState.OK
        details = []

        if maintenance:
            # Format: [type=]<type>[,message=<text>]
            mode = maintenance.split(",")[0].replace("type=", "")
            state = CheckState.WARNING
            details.append(f"in maintenance mode '{mode}'")
        elif store.get("mount-status") == "notmounted":
            return CheckState.CRITICAL, "not mounted"
        elif store.get("error"):
            return CheckState.CRITICAL, store["error"]

        if not store.get("total"):
            if state == CheckState.OK:
                return CheckState.UNKNOWN, "no usage data, 'Datastore.Audit' privilege is missing"
            return state, ", ".join(details) or "available"

        # Exclude reserved space, as the web UI does.
        usage = self.percentage(store["used"], store["used"] + store["avail"])
        if store.get("backend-type") == "s3":
            # Usage and estimate only refer to the local cache
            details.append(f"local cache {usage} % used")
            self.add_perfdata("cache_usage" if self.options.name else f"cache_usage_{name}", usage)
            return state, ", ".join(details)

        details.append(f"{usage} % used")
        values = {"usage": usage}

        # Dates in the past mean that the usage does not grow
        seconds_left = (store.get("estimated-full-date") or 0) - datetime.now().timestamp()
        if seconds_left > 0:
            values["days_left"] = int(seconds_left / 86400)
            details.append(f"estimated to be full in {values['days_left']} days")

        for metric, value in values.items():
            thresholds = self.get_thresholds(f"{metric}_{name}")
            relevant = thresholds._replace(critical=None) if maintenance else thresholds
            state = max(state, relevant.get_state(value), key=CheckState.get_severity)
            self.add_perfdata(
                metric if self.options.name else f"{metric}_{name}",
                value,
                unit="%" if metric == "usage" else "",
                thresholds=thresholds,
            )

        return state, ", ".join(details)

    def _is_store_selected(self, store: str) -> bool:
        """Check if a datastore is selected with --name and not ignored."""
        return self.options.name in (None, store) and store not in self.options.ignore_datastores

    @check_mode("jobs", products=(PBS,))
    @requires_privilege("/remote", "Remote.Audit", purpose="to check sync jobs", product=PBS)
    def check_jobs(self) -> None:
        """Check the last run of all jobs."""
        count = 0
        failed = []
        unreadable = []
        for job_type, path, params in (
            ("Garbage collection", "gc", {}),
            ("Prune", "prune", {}),
            ("Verify", "verify", {}),
            ("Sync", "sync", {"sync-direction": "all"}),
        ):
            try:
                jobs = self.api.get(f"admin/{path}", params=params)
            except NoResponseError:
                unreadable.append(f"{job_type} (no response, remaining jobs skipped)")
                break
            except RequestError:
                unreadable.append(job_type)
                continue

            for job in jobs:
                if not self._is_store_selected(job["store"]):
                    continue

                count += 1
                # Missing if the job is running or never ran
                state = job.get("last-run-state") or "OK"
                if self._is_task_failed(state):
                    name = f"{job['store']}, {job['id']}" if "id" in job else job["store"]
                    failed.append(f"- {job_type} ({name}): {state}")
                    # Interrupted, e.g. by a reboot
                    self.raise_result(
                        CheckState.WARNING if state == "unknown" else CheckState.CRITICAL
                    )

        if not count and not unreadable:
            self.raise_result(CheckState.UNKNOWN)
            self.check_message = (
                "No jobs found. Check if the API user has the 'Datastore.Audit' privilege"
            )
            return

        if failed:
            self.check_message = f"The last run of {len(failed)} of {count} jobs failed:\n"
            self.check_message += "\n".join(failed)
        else:
            self.check_message = f"No failed jobs, {count} checked"
        if unreadable:
            self.raise_result(CheckState.UNKNOWN)
            self.check_message += f"\nCould not read: {', '.join(unreadable)}"
        self.add_perfdata("failed_jobs", len(failed), unit="", max_value=count)

    @check_mode("backup", products=(PBS,), metrics=(Metric("delta"),))
    def check_pbs_backup(self) -> None:
        """Check for failed backup tasks."""
        delta = self._get_backup_time_frame()
        tasks = self.api.get(
            f"nodes/{self.options.node}/tasks",
            params={
                "since": int(datetime.now().timestamp() - delta),
                "typefilter": "backup",
                "limit": 0,
            },
        )

        success = 0
        failed = []
        for task in tasks:
            # The filter also matches tape backups. Running tasks have no status.
            if task["worker_type"] != "backup" or not task.get("status"):
                continue

            # Format: <datastore>:<type>/<id>
            name = task.get("worker_id") or ""
            if not self._is_store_selected(name.split(":")[0]):
                continue

            if self._is_task_failed(task["status"]):
                failed.append(f"- {name}: {task['status']}")
            else:
                success += 1

        if self.options.name and not success and not failed:
            stores = self.api.get("admin/datastore")
            if not any(store["store"] == self.options.name for store in stores):
                raise RequestError(f"Datastore '{self.options.name}' not found")

        self.check_message = (
            f"{success} backup tasks successful, {len(failed)} backup tasks failed "
            f"within the last {delta}s"
        )
        if failed:
            self.raise_result(CheckState.CRITICAL)
            self.check_message += "\n" + "\n".join(failed)

    def _get_backup_ages(self) -> Tuple[Dict[str, int], List[str], List[str]]:
        """Return ages in seconds, unfinished backups and unreadable locations."""
        now = datetime.now().timestamp()
        ages = {}
        unfinished = []
        unreadable = []
        deadline = monotonic() + BACKUP_AGE_TIMEOUT
        timeout = CHECK_API_TIMEOUT

        def read(path: str, location: str, params: Optional[Dict] = None) -> Optional[List]:
            nonlocal timeout
            remaining = deadline - monotonic()
            if remaining <= 0:
                unreadable.append(f"{location} (time limit)")
                return None
            try:
                return self.api.get(path, params=params, timeout=min(timeout, remaining))
            except NoResponseError:
                timeout = 5
                unreadable.append(f"{location} (no response)")
                return None
            except RequestError:
                unreadable.append(location)
            return []

        for datastore in self.api.get("admin/datastore"):
            store = datastore["store"]
            if not self._is_store_selected(store):
                continue

            path = f"admin/datastore/{store}"
            for namespace in read(f"{path}/namespace", store) or []:
                ns = namespace["ns"]
                prefix = f"{store}:{ns}/" if ns else f"{store}:"
                groups = read(f"{path}/groups", prefix.rstrip(":/"), {"ns": ns})
                if groups is None:
                    break
                for group in groups:
                    name = f"{group['backup-type']}/{group['backup-id']}"
                    if name in self.options.ignore_groups:
                        continue
                    # The first snapshot may still be in progress.
                    if "index.json.blob" not in group["files"]:
                        unfinished.append(prefix + name)
                    # Empty groups report last-backup as 0.
                    if group["last-backup"]:
                        ages[prefix + name] = max(0, int(now - group["last-backup"]))

        return ages, unfinished, unreadable

    @check_mode("backup-age", products=(PBS,), metrics=(Metric("age"),))
    def check_backup_age(self) -> None:
        """Check age of the last backup of each guest or host."""
        ages, unfinished, unreadable = self._get_backup_ages()
        thresholds = self.get_thresholds("age")
        finished = {name: age for name, age in ages.items() if name not in unfinished}
        outdated = []
        for name, age in sorted(ages.items(), key=lambda item: item[1], reverse=True):
            state = thresholds.get_state(age)
            if state == CheckState.OK:
                break
            if name in unfinished:
                unfinished.remove(name)
                outdated.append(
                    f"- {name}: started {age / 86400:.1f} days ago, not finished ({state.name})"
                )
            else:
                outdated.append(f"- {name}: {age / 86400:.1f} days ({state.name})")
            self.raise_result(state)

        if outdated:
            self.check_message = f"{len(outdated)} of {len(ages)} last backups are too old:\n"
            self.check_message += "\n".join(outdated)
        elif finished:
            oldest = max(finished, key=finished.get)
            self.check_message = (
                f"{len(finished)} last backups checked, the oldest is {oldest} "
                f"({finished[oldest] / 86400:.1f} days)"
            )
        elif unfinished:
            self.check_message = "No finished backups"
        elif unreadable:
            self.check_message = "No backups could be checked"
        else:
            self.raise_result(CheckState.UNKNOWN)
            self.check_message = (
                "No backups found. Check if the API user has the 'Datastore.Audit' privilege"
            )

        if unfinished:
            self.check_message += f"\nNo finished backup yet: {', '.join(unfinished)}"

        if unreadable:
            self.raise_result(CheckState.UNKNOWN)
            self.check_message += f"\nCould not read: {', '.join(unreadable)}"

        if ages:
            self.add_perfdata("oldest_backup", max(ages.values()), unit="s", thresholds=thresholds)

    @check_mode("version", products=(PVE, PBS), needs_node=False)
    def check_version(self) -> None:
        """Check version of the product."""
        data = self.api.get("version")

        if not data or "version" not in data or not data.get("version"):
            self.raise_result(CheckState.UNKNOWN)
            self.check_message = f"Unable to determine {self.product.short} version"
            return

        current = data["version"]
        revision = f" ({data['repoid']})" if data.get("repoid") else ""
        minimum = self.options.min_version
        if minimum and version.parse(minimum) > version.parse(current):
            self.raise_result(CheckState.CRITICAL)
            self.check_message = (
                f"Current {self.product.short} version '{current}'{revision} "
                f"is lower than the min. required version '{minimum}'"
            )
        else:
            self.check_message = (
                f"Your {self.product.short} instance version '{current}'{revision} is up to date"
            )

    def _get_pool_members(self, pool: str) -> List[int]:
        """Get the IDs of the guests in a pool."""
        try:
            try:
                pools = self.api.get("pools", params={"poolid": pool})
                if not pools:
                    raise RequestError("Pool not found")
                data = pools[0]
            except NoResponseError:
                raise
            except RequestError:
                # Proxmox VE < 8.1
                data = self.api.get(f"pools/{pool}")
        except RequestError as e:
            raise RequestError(
                f"Unable to fetch members of pool '{pool}'. "
                "Check if the name is correct and the role has the 'Pool.Audit' permission"
            ) from e

        # Pools can also contain storages
        return [member["vmid"] for member in data.get("members", []) if "vmid" in member]

    def _get_task_history(self, delta: float, **params: str) -> Tuple[List, List]:
        """Get tasks started within the given time and the nodes which could not be read.

        cluster/tasks only contains the last 25 tasks of each node.
        """
        status = self._get_nodes()
        if self.options.node and self.options.node not in status:
            raise RequestError(f"Node '{self.options.node}' not found")
        nodes = [self.options.node] if self.options.node else list(status)
        if not nodes:
            raise RequestError("No nodes found in cluster")

        since = int(datetime.now(timezone.utc).timestamp() - delta)
        tasks = []
        unreadable = []
        for index, node in enumerate(nodes):
            if status.get(node) == "offline":
                unreadable.append(node)
                continue

            try:
                tasks += self.api.get(
                    f"nodes/{node}/tasks",
                    # The default limit is 50
                    params={"since": since, "limit": 1000000, **params},
                )
            except NoResponseError:
                unreadable += nodes[index:]
                break
            except RequestError:
                unreadable.append(node)

        return tasks, unreadable

    def _get_backup_time_frame(self) -> float:
        delta = self.get_thresholds("delta").critical
        return 86400.0 if delta is None else delta

    def _report_unreadable_tasks(self, nodes: List[str]) -> None:
        if nodes:
            self.raise_result(CheckState.UNKNOWN)
            self.check_message += f"\nCould not fetch tasks of node(s): {', '.join(nodes)}"

    @check_mode("backup", needs_node=False, metrics=(Metric("delta"),))
    @requires_privilege("/pool", "Pool.Audit", purpose="with --ignore-pools")
    def check_vzdump_backup(self) -> None:
        """Check for failed vzdump backup jobs."""
        delta = self._get_backup_time_frame()
        started, unreadable = self._get_task_history(delta, typefilter="vzdump", source="all")

        tasks = [t for t in started if t.get("status", "RUNNING") != "RUNNING"]
        failed = [t for t in tasks if self._is_task_failed(t["status"])]
        self.check_message = (
            f"{len(tasks) - len(failed)} backup tasks successful, {len(failed)} backup tasks "
            f"failed within the last {delta}s"
        )
        if failed:
            self.raise_result(CheckState.CRITICAL)
            self._list_failed_backups(failed)
        self._report_unreadable_tasks(unreadable)

        if self.options.ignore_no_backup:
            return

        try:
            uncovered = self._unscheduled_guests()
        except RequestError as e:
            self.raise_result(CheckState.UNKNOWN)
            self.check_message += f"\nCould not check for guests without backup: {e.message}"
            if isinstance(e, NoResponseError):
                return
            uncovered = set()

        if uncovered:
            self.raise_result(CheckState.WARNING)
            self.check_message += (
                "\nThere are unignored guests not covered by any backup schedule: "
                + ", ".join(map(str, sorted(uncovered)))
            )

        try:
            self._check_missed_backups(delta, started, unreadable)
        except RequestError as e:
            self.raise_result(CheckState.UNKNOWN)
            self.check_message += f"\nCould not check for missed backup jobs: {e.message}"

    def _check_missed_backups(self, delta: float, tasks: List[Dict], unreadable: List[str]) -> None:
        """Report jobs without any backup task since their last planned run.

        Tasks do not contain the job which started them, so each backup counts for all jobs.
        """
        nodes = [self.options.node] if self.options.node else sorted(self._get_nodes())
        nodes = [node for node in nodes if node not in unreadable]
        for job in self.api.get("cluster/backup"):
            if not int(job.get("enabled", 1)) or not job.get("schedule"):
                continue

            if job.get("all"):
                expected = [node for node in nodes if job.get("node") in (None, node)]
            else:
                # Only nodes with guests of the job start a task
                expected = [] if self.options.node or unreadable else ["any node"]
            planned = self._get_last_planned_run(job["schedule"], delta) if expected else None
            if planned is None:
                continue

            # The scheduler does not start a job again while it is running
            active = {
                task["node"]
                for task in tasks
                if task["starttime"] >= planned or task.get("status", "RUNNING") == "RUNNING"
            }
            missed = [node for node in expected if node not in active]
            if missed and (job.get("all") or not active):
                self.raise_result(CheckState.WARNING)
                time = datetime.fromtimestamp(planned).strftime("%Y-%m-%d %H:%M")
                self.check_message += (
                    f"\nNo backup since the planned run of job '{job['id']}' at {time} "
                    f"on {', '.join(missed)}"
                )

    def _get_last_planned_run(self, schedule: str, delta: float) -> Optional[int]:
        """Get the time of the last run within the time frame which should have started by now."""
        now = int(datetime.now().timestamp())
        start = int(now - delta)
        planned = None
        while True:
            events = self.api.get(
                "cluster/jobs/schedule-analyze",
                # The API does not return more than 100 events
                params={"schedule": schedule, "starttime": start, "iterations": 100},
            )
            times = [event["timestamp"] for event in events]
            due = [time for time in times if time <= now - BACKUP_START_TOLERANCE]
            if due:
                planned = start = due[-1]
            if len(due) < 100:
                return planned

    def _unscheduled_guests(self) -> Set[int]:
        """Find guests without a schedule after applying exclusions and the node filter."""
        guests = self.api.get("cluster/backup-info/not-backed-up")
        uncovered = {guest["vmid"] for guest in guests} - set(self.options.ignore_vmids)
        if not uncovered:
            return uncovered

        for pool in self.options.ignore_pools:
            try:
                uncovered.difference_update(self._get_pool_members(pool))
            except RequestError as e:
                self.check_message += f"\n{e.message}"

        if uncovered and self.options.node:
            # The schedule API omits node names.
            locations = {vm["vmid"]: vm["node"] for vm in self._get_guests()}

            missing = uncovered - locations.keys()
            if missing:
                self.raise_result(CheckState.UNKNOWN)
                self.check_message += "\nCould not locate guests: " + ", ".join(
                    map(str, sorted(missing))
                )
            uncovered = {vmid for vmid in uncovered if locations.get(vmid) == self.options.node}

        return uncovered

    def _list_failed_backups(self, tasks: List[Dict]) -> None:
        """Add the reasons of failed backup tasks to the message, the latest first."""
        tasks = sorted(tasks, key=lambda task: task["starttime"], reverse=True)
        api_available = True
        for task in tasks[:MAX_FAILED_BACKUPS]:
            log = []
            if api_available:
                try:
                    log = self.api.get(
                        f"nodes/{task['node']}/tasks/{task['upid']}/log",
                        # The default limit is 50
                        params={"limit": 1000000},
                        # The log is optional. Limit the wait.
                        timeout=5,
                    )
                except NoResponseError:
                    api_available = False
                except RequestError:
                    pass

            # A task can contain the backups of several guests
            errors = [
                match.groups()
                for line in log
                if (match := re.match(r"ERROR: Backup of VM (\d+) failed - (.*)", line["t"]))
            ]
            # A hook can fail independently of individual backups.
            if not errors or task["status"] != "job errors":
                errors.append((task.get("id") if not errors else None, task["status"]))

            started = datetime.fromtimestamp(task["starttime"]).strftime("%Y-%m-%d %H:%M")
            for vmid, reason in errors:
                guest = f"Guest {vmid} on" if vmid else "Job on"
                self.check_message += f"\n- {guest} node '{task['node']}' at {started}: {reason}"

        if len(tasks) > MAX_FAILED_BACKUPS:
            self.check_message += f"\n- {len(tasks) - MAX_FAILED_BACKUPS} older failed tasks"

    @check_mode(
        "snapshot-age", needs_node=False, metrics=(Metric("snapshot_age_<guest>_<snapshot>"),)
    )
    def check_snapshot_age(self) -> None:
        """Check age of snapshots."""
        idx = self.options.name or self.options.vmid
        guests = self._get_guests()

        # The API omits guests without permission
        if not guests and not self._has_privilege("/vms", "VM.Audit"):
            self.raise_result(CheckState.UNKNOWN)
            self.check_message = "No VM or LXC found. The 'VM.Audit' permission is missing"
            return

        outdated = []
        unreadable = []
        unreachable_nodes = set()
        snapshots_exist = False
        found = False
        for vm in guests:
            vm_id, vm_name, node = vm["vmid"], vm.get("name"), vm["node"]
            if not self._is_guest_selected(vm) or self.options.node not in (None, node):
                continue

            found = True
            if node in unreachable_nodes:
                continue

            try:
                snapshots = self.api.get(f"nodes/{node}/{vm['type']}/{vm_id}/snapshot")
            except NoResponseError:
                unreadable.append(f"{vm_id} (no response, remaining guests skipped)")
                break
            except RequestError as e:
                # PVE returns 595 to 599 for unreachable nodes.
                if e.rc >= 595:
                    unreachable_nodes.add(node)
                    unreadable.append(f"all guests on node '{node}'")
                else:
                    unreadable.append(str(vm_id))
                continue

            for snapshot in snapshots:
                name = snapshot["name"]
                if name == "current":
                    continue

                if snapshot.get("snaptime") is None:
                    unreadable.append(f"{vm_id} (no time for '{name}')")
                    continue

                snapshots_exist = True
                metric = f"snapshot_age_{vm_name}_{name}"
                age = int(datetime.now(timezone.utc).timestamp()) - snapshot["snaptime"]
                state = self.get_thresholds(metric).get_state(age)
                self.raise_result(state)
                if state != CheckState.OK:
                    taken = datetime.fromtimestamp(snapshot["snaptime"])
                    outdated.append(
                        (state, f"{vm_id} ({vm_name}): snapshot '{name}' taken on {taken}")
                    )

        if not found:
            self._validate_node()
        if idx and not found:
            self.raise_result(CheckState.UNKNOWN)
            self.check_message = f"VM or LXC '{idx}' not found"
            return

        guest = f" of '{idx}'" if idx else ""
        if outdated:
            outdated.sort(key=lambda entry: entry[0].get_severity(), reverse=True)
            self.check_message = f"Age of snapshots{guest} is above thresholds"
            for state, details in outdated:
                self.check_message += f"\n{details} is {state.name}"
        elif snapshots_exist:
            self.check_message = f"Age of snapshots{guest} is OK"
        elif unreadable:
            self.check_message = f"No snapshots{guest} found"
        else:
            self.check_message = f"No snapshots{guest} exist"

        if unreadable:
            self.raise_result(CheckState.UNKNOWN)
            self.check_message += f"\nCould not read snapshots of: {', '.join(unreadable)}"

    @check_mode("memory", products=(PVE, PBS), metrics=USAGE_METRICS)
    def check_memory(self) -> None:
        """Check memory usage of Proxmox VE node."""
        self._check_node_status("memory", "Memory usage is")

    @check_mode("swap", products=(PVE, PBS), metrics=USAGE_METRICS)
    def check_swap(self) -> None:
        """Check swap usage of Proxmox VE node."""
        self._check_node_status("swap", "Swap usage is")

    @check_mode("cpu", products=(PVE, PBS), metrics=(Metric("usage"),))
    def check_cpu(self) -> None:
        """Check cpu usage of Proxmox VE node."""
        self._check_node_status("cpu", "CPU usage is")

    @check_mode("io-wait", "io_wait", products=(PVE, PBS), metrics=(Metric("wait"),))
    def check_io_wait(self) -> None:
        """Check io wait of Proxmox VE node."""
        self._check_node_status("wait", "IO wait is", metric="wait")

    def get_thresholds(self, name: str) -> Thresholds:
        """Get the thresholds of the current mode for a metric."""
        mode = CHECK_MODES[self.product][self.options.mode]
        return mode.get_thresholds(self.options, name)

    def _check_metric(
        self,
        name: str,
        value: float,
        unit: str = "%",
        max_value: Union[float, str] = "",
        label: Optional[str] = None,
    ) -> CheckState:
        """Compare the value with the thresholds and add it to the performance data."""
        thresholds = self.get_thresholds(name)
        self.add_perfdata(label or name, value, unit, thresholds, max_value)
        state = thresholds.get_state(float(value))
        self.raise_result(state)
        return state

    def raise_result(self, state: CheckState) -> None:
        """Set the result, unless it already is a more severe one."""
        self.check_result = max(self.check_result, state, key=CheckState.get_severity)

    def scale_value(self, value: Union[int, float]) -> float:
        """Scale value according to unit."""
        return float(value) / UNIT_SCALE[self.options.unit]

    @staticmethod
    def percentage(used: float, total: float) -> float:
        """Calculate usage as a percentage. Disabled swap counts as 0%."""
        used, total = float(used), float(total)
        if not total:
            if used:
                raise RequestError("Cannot calculate usage with zero capacity")
            return 0.0
        return round(100 * used / total, 2)

    def add_perfdata(
        self,
        name: str,
        value: float,
        unit: str = "%",
        thresholds: Thresholds = NO_THRESHOLDS,
        max_value: Union[float, str] = "",
    ) -> None:
        """Add metric to the performance data."""
        self.perfdata.append(f"{name}={value}{unit};{thresholds};0;{max_value}")


def _finite_limit(value: str, item: Optional[str] = None) -> float:
    try:
        limit = float(value)
    except ValueError as e:
        raise argparse.ArgumentTypeError(f"Invalid threshold format: {item or value}") from e
    if not math.isfinite(limit):
        raise argparse.ArgumentTypeError(f"Threshold must be finite: {value}")
    return limit


def threshold_type(arg: str) -> Dict[Optional[str], float]:
    """Get the limits by metric name, which is None for a value without a name."""
    if ":" not in arg:
        return {None: _finite_limit(arg)}

    thresholds = {}
    for item in arg.split(","):
        match = re.fullmatch(r"([\w.-]+):([0-9.]+)", item.strip())
        if not match:
            raise argparse.ArgumentTypeError(f"Invalid threshold format: {item}")
        name, raw = match.groups()
        if name in thresholds:
            raise argparse.ArgumentTypeError(f"Duplicate threshold: {name}")
        thresholds[name] = _finite_limit(raw, item)

    return thresholds


def name_type(value: str) -> str:
    """Reject an empty name, e.g. from an unset variable of the monitoring system."""
    if not value.strip():
        raise argparse.ArgumentTypeError("must not be empty")

    return value


def vm_status_type(value: str) -> List[str]:
    """Get the list of statuses from the comma separated option value."""
    statuses = [status.strip().lower() for status in value.split(",")]
    if "" in statuses:
        raise argparse.ArgumentTypeError(f"empty status in '{value}'")

    return statuses


def _add_pve_options(check_opts: "argparse._ArgumentGroup") -> None:
    """Add the options which only apply to modes of Proxmox VE."""
    check_opts.add_argument(
        "--vmid", dest="vmid", type=int, help="ID of virtual machine or container"
    )

    check_opts.add_argument(
        "--expected-vm-status",
        metavar="STATUS",
        type=vm_status_type,
        help="Expected VM status, e.g. running (default), stopped, paused or prelaunch. "
        "Separate several accepted ones with a comma",
    )

    check_opts.add_argument(
        "--ignore-vmid",
        dest="ignore_vmids",
        metavar="VMID",
        action="append",
        help="Ignore VM with vmid in checks",
        default=[],
        type=int,
    )

    check_opts.add_argument(
        "--ignore-vm-status",
        dest="ignore_vm_status",
        action="store_true",
        help="Ignore VM status in checks",
        default=False,
    )

    check_opts.add_argument(
        "--ignore-pools",
        dest="ignore_pools",
        action="append",
        metavar="NAME",
        help="Ignore VMs and containers in pool(s) NAME in checks",
        default=[],
    )

    check_opts.add_argument(
        "--ignore-no-backup",
        dest="ignore_no_backup",
        action="store_true",
        help="Ignore guests without backup schedule and missed backup jobs",
        default=False,
    )

    check_opts.add_argument(
        "--ignore-storage",
        dest="ignore_storages",
        action="append",
        metavar="NAME",
        help="Ignore storage NAME if all storages are checked",
        default=[],
    )
    check_opts.add_argument(
        "--ignore-interface",
        dest="ignore_interfaces",
        action="append",
        metavar="NAME",
        help="Ignore network interface NAME in network status check",
        default=[],
    )


def _validate_options(p: ArgumentParser, options: argparse.Namespace) -> None:
    """Exit with an error if options are missing or do not fit to the mode."""
    missing = []
    if not options.api_endpoint:
        missing.append("--api-endpoint")
    if not options.api_user:
        missing.append("--username")
    if not (
        options.api_password
        or options.api_password_file
        or options.api_token
        or options.api_token_file
    ):
        missing.append("--password, --password-file, --api-token or --api-token-file")
    if not options.mode and not options.check_setup:
        missing.append("--mode")

    if missing:
        p.error(f"The following arguments are required: {', '.join(missing)}")

    if options.api_ca_file is not None:
        try:
            ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(options.api_ca_file)
        except ssl.SSLError:
            p.error(f"CA file '{options.api_ca_file}' does not contain valid certificates")
        except OSError as e:
            p.error(f"Could not read CA file '{options.api_ca_file}': {e.strerror}")

    if options.check_setup:
        return

    mode = CHECK_MODES[PRODUCTS[options.product]][options.mode]
    if mode.needs_node and not options.node:
        p.error(f"--mode {options.mode} requires node name (--node)")

    ignored = []
    if mode.name == "storage":
        ignored = options.ignore_storages
    elif options.product == "pbs" and mode.name in ("datastore", "jobs", "backup", "backup-age"):
        ignored = options.ignore_datastores
    if (
        mode.name in ("vm", "vm-status", "snapshot-age")
        and options.name
        and options.vmid is not None
    ):
        p.error("--name and --vmid are mutually exclusive")
    if mode.name in ("vm", "vm-status") and options.vmid in options.ignore_vmids:
        p.error(f"Guest {options.vmid} can not be selected with --vmid and ignored")
    if options.name in ignored:
        p.error(f"'{options.name}' can not be selected with --name and ignored")

    named = {**options.threshold_warning, **options.threshold_critical}
    named.pop(None, None)
    for name in named:
        if not mode.get_metric(name):
            available = ", ".join(metric.name for metric in mode.metrics) or "none"
            p.error(f"--mode {options.mode} has no threshold '{name}' (available: {available})")
    if "delta" in options.threshold_warning or (
        mode.name == "backup" and options.threshold_warning
    ):
        p.error("The time frame (delta) can only be set with --critical")

    for name in (*named, *(metric.name for metric in mode.metrics)):
        warning, critical, lower = mode.get_thresholds(options, name)
        if warning is None or critical is None:
            continue
        if warning < critical if lower else warning > critical:
            expected = "lower" if lower else "greater"
            p.error(
                f"Critical value must be {expected} than warning value "
                f"(warning: {warning}, critical: {critical})"
            )


def parse_args(
    argv: Optional[List[str]] = None, default_product: str = "pve"
) -> argparse.Namespace:
    """Parse and validate the arguments of the command line."""
    # The product decides which modes and options are available
    product_parser = ArgumentParser(add_help=False)
    product_parser.add_argument("--product", default=default_product)
    product_args = product_parser.parse_known_args(argv)[0]
    product = PRODUCTS.get(product_args.product, PVE)
    short = product.short
    modes = CHECK_MODES[product]

    p = ArgumentParser(description=f"Check command for {product.name} via API")

    p.add_argument(
        "--version", help="Show version of check command", action="store_true", default=False
    )

    p.add_argument(
        "--product",
        choices=PRODUCTS,
        default=default_product,
        help="Proxmox VE (pve) or Proxmox Backup Server (pbs). The available modes and options "
        "depend on it, see --product pbs --help (default: %(default)s)",
    )

    api_opts = p.add_argument_group("API Options")

    api_opts.add_argument(
        "-e",
        "-H",
        "--api-endpoint",
        help=f"{short} api endpoint hostname or IP address (no additional data like paths)",
    )
    api_opts.add_argument(
        "--api-port",
        default=product.port,
        help=f"{short} api endpoint port (default: {product.port})",
    )

    api_opts.add_argument(
        "-u",
        "--username",
        dest="api_user",
        help=f"{short} api user (e.g. icinga2@{short.lower()} or icinga2@pam, depending on "
        "which backend you have chosen in proxmox)",
    )

    group = api_opts.add_mutually_exclusive_group()
    group.add_argument(
        "-p",
        "--password",
        dest="api_password",
        help=f"{short} API user password (deprecated, use -P)",
    )
    group.add_argument(
        "-P",
        "--password-file",
        dest="api_password_file",
        help=f"{short} API user password in a file",
    )
    group.add_argument(
        "-t",
        "--api-token",
        dest="api_token",
        help=f"{short} API token (format: TOKEN_ID=TOKEN_SECRET, deprecated, use -T)",
    )
    group.add_argument(
        "-T",
        "--api-token-file",
        dest="api_token_file",
        help=f"{short} API token contained in a file (format: TOKEN_ID=TOKEN_SECRET)",
    )

    tls_group = api_opts.add_mutually_exclusive_group()
    tls_group.add_argument(
        "--ca-file",
        dest="api_ca_file",
        metavar="FILE",
        help="Verify the HTTPS certificate with the CA certificates in this PEM file",
    )
    tls_group.add_argument(
        "-k",
        "--insecure",
        dest="api_insecure",
        action="store_true",
        default=False,
        help="Don't verify HTTPS certificate",
    )

    api_opts.add_argument(
        "--follow-redirects",
        dest="follow_redirects",
        action="store_true",
        default=False,
        help="Follow redirects of the API to other HTTPS addresses. "
        "They also receive the credentials",
    )

    check_opts = p.add_argument_group("Check Options")

    check_opts.add_argument(
        "-m",
        "--mode",
        choices=sorted(modes),
        help="Mode to use.",
    )

    check_opts.add_argument(
        "--check-setup",
        dest="check_setup",
        action="store_true",
        default=False,
        help="Test connection, login and privileges of the API user and exit",
    )

    if product.default_node:
        node_help = f"default: {product.default_node}"
    else:
        optional_node = sorted({m.name for m in modes.values() if not m.needs_node})
        node_help = f"optional for {', '.join(optional_node)}"
    check_opts.add_argument(
        "-n",
        "--node",
        dest="node",
        type=name_type,
        default=product.default_node,
        help=f"Node to check ({node_help})",
    )

    check_opts.add_argument(
        "--name",
        dest="name",
        type=name_type,
        help=(
            "Name of datastore or ZFS pool"
            if product is PBS
            else "Name of storage, vm, or container"
        ),
    )

    if product is PVE:
        _add_pve_options(check_opts)
    else:
        check_opts.add_argument(
            "--ignore-datastore",
            dest="ignore_datastores",
            action="append",
            metavar="NAME",
            help="Ignore datastore NAME and its jobs and backups in checks",
            default=[],
        )
        check_opts.add_argument(
            "--ignore-group",
            dest="ignore_groups",
            action="append",
            metavar="GROUP",
            help="Ignore backup group GROUP (e.g. vm/100) in backup age check",
            default=[],
        )

    check_opts.add_argument(
        "--ignore-service",
        dest="ignore_services",
        action="append",
        metavar="NAME",
        help="Ignore service NAME in checks",
        default=[],
    )

    check_opts.add_argument(
        "--ignore-disk",
        dest="ignore_disks",
        action="append",
        metavar="DISK",
        help="Ignore disk DISK in health check. Accepts either the device "
        "name (e.g. 'sdb') or the disk's serial number; matching is "
        "case-insensitive. Can be given multiple times.",
        default=[],
    )

    check_opts.add_argument(
        "-w",
        "--warning",
        dest="threshold_warning",
        type=threshold_type,
        default={},
        help="Warning threshold for check value. " "Multiple thresholds with name:value,name:value",
    )
    check_opts.add_argument(
        "-c",
        "--critical",
        dest="threshold_critical",
        type=threshold_type,
        default={},
        help=(
            "Critical threshold for check value. " "Multiple thresholds with name:value,name:value"
        ),
    )
    check_opts.add_argument(
        "-M",
        "--absolute",
        dest="values_mb",
        action="store_true",
        default=False,
        help=(
            "Values are shown in the unit which is set with --unit (if available). "
            "Thresholds are also treated in this unit"
        ),
    )
    check_opts.add_argument(
        "-V",
        "--min-version",
        dest="min_version",
        type=str,
        help=f"The minimum {short} version to check for. Any version lower than this will "
        "return CRITICAL.",
    )

    check_opts.add_argument(
        "--unit",
        choices=UNIT_SCALE,
        default="MiB",
        help="Unit which is used for performance data and other values",
    )

    options = p.parse_args(argv)

    if options.version:
        print(f"check_pve version {VERSION}")
        sys.exit(0)

    _validate_options(p, options)
    return options


def _redact(text: str, options: Optional[argparse.Namespace]) -> str:
    """Remove the password and the token secret from a text."""
    if options is None:
        return text

    token_secret = (options.api_token or "").partition("=")[2]
    for secret in (options.api_password, options.api_token, token_secret):
        if secret:
            text = text.replace(secret, "<redacted>")
    return text


def main(default_product: str = "pve") -> None:
    """Run the check and report unexpected errors as UNKNOWN."""
    options = None
    try:
        options = parse_args(default_product=default_product)
        if options.api_insecure:
            requests.packages.urllib3.disable_warnings(category=InsecureRequestWarning)

        CheckPVE(options, ProxmoxAPI(options)).run()
    except Exception as e:
        message = _redact(f"{type(e).__name__}: {e}", options)
        exit_with_state(CheckState.UNKNOWN, f"Unexpected error: {message}")


if __name__ == "__main__":
    main()
