#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# ------------------------------------------------------------------------------
# check_pve.py - A check plugin for Proxmox Virtual Environment (PVE).
# Copyright (C) 2018-2026  Nicolai Buchwitz <nb@tipi-net.de>
#
# Version: 2.0.0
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

import os
import re
import sys
from typing import Callable, Dict, List, NamedTuple, Optional, Tuple, Union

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

# Timeout for API requests in seconds
CHECK_API_TIMEOUT = 30


def compare_thresholds(
    threshold_warning: Dict, threshold_critical: Dict, comparator: Callable
) -> bool:
    """Perform sanity checks on thresholds parameters (used for argparse validation)."""
    ok = True
    keys = set(list(threshold_warning.keys()) + list(threshold_critical.keys()))
    for key in keys:
        if (key in threshold_warning and key in threshold_critical) or (
            None in threshold_warning and None in threshold_critical
        ):
            ok = ok and comparator(threshold_warning[key], threshold_critical[key])
        elif key in threshold_warning and None in threshold_critical:
            ok = ok and comparator(threshold_warning[key], threshold_critical[None])
        elif key in threshold_critical and None in threshold_warning:
            ok = ok and comparator(threshold_warning[None], threshold_critical[key])

    return ok


class CheckState(Enum):
    """Check return values."""

    OK = 0
    WARNING = 1
    CRITICAL = 2
    UNKNOWN = 3


class CheckThreshold:
    """Threshold representation used by the check command."""

    def __init__(self, value: float) -> None:
        self.value = value

    def __eq__(self, other: "CheckThreshold") -> bool:
        """Threshold is equal to given one."""
        return self.value == other.value

    def __lt__(self, other: "CheckThreshold") -> bool:
        """Threshold is lower to given one."""
        return self.value < other.value

    def __le__(self, other: "CheckThreshold") -> bool:
        """Threshold is lower or equal to given one."""
        return self.value <= other.value

    def __gt__(self, other: "CheckThreshold") -> bool:
        """Threshold is greater than given one."""
        return self.value > other.value

    def __ge__(self, other: "CheckThreshold") -> bool:
        """Threshold is greater or equal than given one."""
        return self.value >= other.value

    def check(self, value: float, lower: bool = False) -> bool:
        """Check threshold value as upper or lower boundary for given value."""
        if lower:
            return value < self.value

        return value > self.value

    @staticmethod
    def threshold_type(arg: str) -> Dict[str, "CheckThreshold"]:
        """Convert string argument(s) to threshold dict."""
        thresholds = {}

        try:
            thresholds[None] = CheckThreshold(float(arg))
        except ValueError:
            for t in arg.split(","):
                m = re.fullmatch(r"([\w.-]+):([0-9.]+)", t.strip())

                if m:
                    thresholds[m.group(1)] = CheckThreshold(float(m.group(2)))
                else:
                    raise argparse.ArgumentTypeError(f"Invalid threshold format: {t}")  # noqa: B904

        return thresholds


class RequestError(Exception):
    """Exception for request related errors."""

    def __init__(self, message: str, rc: int) -> None:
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
    needs_name: bool
    needs_guest: bool
    lower_limits: bool
    lower_metrics: Tuple[str, ...]

    def is_lower_limit(self, metric: Optional[str]) -> bool:
        """Check if thresholds of the metric are lower limits."""
        return self.lower_limits or (metric or "").startswith(self.lower_metrics)


# All spellings of the check modes for each product
CHECK_MODES: Dict[Product, Dict[str, CheckMode]] = {PVE: {}, PBS: {}}


def check_mode(
    name: str,
    *aliases: str,
    products: Tuple[Product, ...] = (PVE,),
    needs_node: bool = True,
    needs_name: bool = False,
    needs_guest: bool = False,
    lower_limits: bool = False,
    lower_metrics: Tuple[str, ...] = (),
) -> Callable:
    """Make a method available as check mode. Aliases are old spellings of the name.

    Thresholds are lower limits for all metrics with lower_limits, or only for those starting
    with one of lower_metrics.
    """

    def register(check: Callable) -> Callable:
        mode = CheckMode(
            name, check, needs_node, needs_name, needs_guest, lower_limits, lower_metrics
        )
        for product in products:
            CHECK_MODES[product].update({spelling: mode for spelling in (name, *aliases)})
        return check

    return register


class ArgumentParser(argparse.ArgumentParser):
    """Argument parser which reports usage errors as UNKNOWN."""

    def error(self, message: str) -> None:
        """Exit with UNKNOWN instead of 2 (CRITICAL)."""
        CheckPVE.output(CheckState.UNKNOWN, message)


class CheckPVE:
    """Check command for Proxmox VE and Proxmox Backup Server."""

    # Changed by check_pbs.py
    default_product = "pve"
    product = PVE
    VERSION = "2.0.0"
    API_URL = "https://{hostname}:{port}/api2/json/{command}"
    UNIT_SCALE = {
        "GB": 10**9,
        "MB": 10**6,
        "KB": 10**3,
        "GiB": 2**30,
        "MiB": 2**20,
        "KiB": 2**10,
        "B": 1,
    }

    def check_output(self) -> None:
        """Print check command output with perfdata and return code."""
        message = self.check_message
        if self.perfdata:
            message += self.get_perfdata()

        self.output(self.check_result, message)

    @staticmethod
    def output(rc: CheckState, message: str) -> None:
        """Print message to stdout and exit with given return code."""
        prefix = rc.name
        print(f"{prefix} - {message}")
        sys.exit(rc.value)

    def get_url(self, command: str) -> str:
        """Get API url for specific command."""
        return self.API_URL.format(
            hostname=self.options.api_endpoint, command=command, port=self.options.api_port
        )

    def get_file_line(self, filename: str) -> str:
        """Read the first line of a file and return it without the newline."""
        return open(filename, "r").readline().strip()

    def request(self, url: str, method: str = "get", **kwargs: Dict) -> Union[Dict, None]:
        """Execute request against the API and return json data."""
        response = None
        try:
            if method == "post":
                response = requests.post(
                    url,
                    verify=not self.options.api_insecure,
                    data=kwargs.get("data", None),
                    timeout=5,
                )
            elif method == "get":
                try:
                    response = requests.get(
                        url,
                        verify=not self.options.api_insecure,
                        cookies=self.__cookies,
                        headers=self.__headers,
                        params=kwargs.get("params", None),
                        timeout=kwargs.get("timeout", CHECK_API_TIMEOUT),
                    )
                except requests.exceptions.RequestException as e:
                    if kwargs.get("raise_no_response", False):
                        raise NoResponseError(str(e), 0) from e
                    raise
            else:
                self.output(CheckState.CRITICAL, f"Unsupport request method: {method}")
        except requests.exceptions.ConnectTimeout:
            self.output(
                CheckState.UNKNOWN,
                f"Could not connect to {self.product.short} API: Connection timeout",
            )
            return None
        except requests.exceptions.ReadTimeout:
            self.output(CheckState.UNKNOWN, f"{self.product.short} API did not respond in time")
            return None
        except requests.exceptions.SSLError:
            self.output(
                CheckState.UNKNOWN,
                f"Could not connect to {self.product.short} API: Certificate validation failed",
            )
            return None
        except requests.exceptions.ProxyError:
            self.output(
                CheckState.UNKNOWN,
                f"Could not connect to {self.product.short} API: Proxy connection failed",
            )
            return None
        except requests.exceptions.ConnectionError as e:
            # Older Python / requests combinations may wrap SSL certificate
            # validation failures in ConnectionError instead of SSLError; inspect
            # the exception text to determine the real reason.
            msg = str(e).lower()
            if "certificate verify failed" in msg or "ssl" in msg and "certificate" in msg:
                self.output(
                    CheckState.UNKNOWN,
                    f"Could not connect to {self.product.short} API: Certificate validation failed",
                )
            elif (
                "name or service not known" in msg
                or "name resolution" in msg
                or "failed to resolve" in msg
                or "gaierror" in msg
            ):
                self.output(
                    CheckState.UNKNOWN,
                    f"Could not connect to {self.product.short} API: Failed to resolve hostname",
                )
            elif "connection refused" in msg:
                self.output(
                    CheckState.UNKNOWN,
                    f"Could not connect to {self.product.short} API: Connection refused",
                )
            else:
                # Fallback to showing the underlying exception message for clarity
                self.output(
                    CheckState.UNKNOWN, f"Could not connect to {self.product.short} API: {str(e)}"
                )
            return None

        if response.ok:
            try:
                return response.json()["data"]
            except (ValueError, KeyError, TypeError) as e:
                if kwargs.get("raise_no_response", False):
                    raise NoResponseError(str(e), 0) from e
                raise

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
                message += f" ({response.reason.strip()})"

        if kwargs.get("raise_error", False):
            raise RequestError(message, response.status_code)

        self.output(CheckState.UNKNOWN, message)

    def get_ticket(self) -> str:
        """Perform login and fetch ticket for further API calls."""
        url = self.get_url("access/ticket")
        data = {"username": self.options.api_user, "password": self.options.api_password}
        result = self.request(url, "post", data=data)

        return result["ticket"]

    def check_api_value(self, url: StopIteration, message: str, **kwargs: Dict) -> None:
        """Perform simple threshold based check command."""
        result = self.request(url)

        if "key" in kwargs:
            result = result[kwargs.get("key")]

        if isinstance(result, (dict,)):
            values = {
                "usage": self.get_value(result["used"], result["total"]),
                "used": self.get_value(result["used"]),
            }
            perfdata_args = {
                "used": {"max": self.get_value(result["total"]), "unit": self.options.unit}
            }
        else:
            values = {kwargs.get("perfkey", "usage"): round(float(result) * 100, 2)}
            perfdata_args = {}

        # Units differ, so unnamed thresholds only apply to the metric in the message
        if self.options.values_mb and "used" in values:
            primary = "used"
            message += f" {values[primary]} {self.options.unit}"
        else:
            primary = next(iter(values))
            message += f" {values[primary]} %"

        is_warning = False
        is_critical = False
        for metric, value in values.items():
            warning = self.threshold_warning(metric, use_default=metric == primary)
            critical = self.threshold_critical(metric, use_default=metric == primary)
            is_warning = is_warning or (warning is not None and warning.check(value))
            is_critical = is_critical or (critical is not None and critical.check(value))

            self.add_perfdata(
                metric, value, warning=warning, critical=critical, **perfdata_args.get(metric, {})
            )

        self.check_message = message
        if is_critical:
            self.check_result = CheckState.CRITICAL
        elif is_warning:
            self.check_result = CheckState.WARNING
        else:
            self.check_result = CheckState.OK

    @check_mode("vm", needs_node=False, needs_guest=True)
    def check_vm(self) -> None:
        """Check status and resource usage of virtual machine by vmid or name."""
        self._check_guest()

    @check_mode("vm-status", "vm_status", needs_node=False, needs_guest=True)
    def check_vm_status(self) -> None:
        """Check only the status of virtual machine by vmid or name."""
        self._check_guest(only_status=True)

    def _check_guest(self, only_status: bool = False) -> None:
        idx = self.options.name or self.options.vmid
        expected_states = self.options.expected_vm_status or ["running"]
        url = self.get_url(
            "cluster/resources",
        )
        data = self.request(url, params={"type": "vm"})

        found = False
        for vm in data:
            if idx in (vm.get("name", None), vm.get("vmid", None)):
                # Missing if there is no status data, e.g. on an offline node
                vm_name = vm.get("name", idx)
                status_result = CheckState.OK

                # Check if VM (default) or LXC
                vm_type = "VM"
                if vm["type"] == "lxc":
                    vm_type = "LXC"

                if vm["status"] not in expected_states:
                    self.check_message = (
                        f"{vm_type} '{vm_name}' is {vm['status']} "
                        f"(expected: {' or '.join(expected_states)})"
                    )
                    if not self.options.ignore_vm_status:
                        status_result = CheckState.CRITICAL
                else:
                    if self.options.node and self.options.node != vm["node"]:
                        self.check_message = (
                            f"{vm_type} '{vm_name}' is {vm['status']}, "
                            f"but located on node '{vm['node']}' instead of '{self.options.node}'"
                        )
                        status_result = CheckState.WARNING
                    else:
                        self.check_message = (
                            f"{vm_type} '{vm_name}' is {vm['status']} on node '{vm['node']}'"
                        )

                self.check_result = status_result

                if vm["status"] == "running" and not only_status:
                    cpu = round(vm["cpu"] * 100, 2)
                    self.add_perfdata("cpu", cpu)

                    if self.options.values_mb:
                        memory = self.scale_value(vm["mem"])
                        self.add_perfdata(
                            "memory",
                            memory,
                            unit=self.options.unit,
                            max=self.scale_value(vm["maxmem"]),
                        )
                        disk = self.scale_value(vm["disk"])
                        self.add_perfdata(
                            "disk",
                            disk,
                            unit=self.options.unit,
                            max=self.scale_value(vm["maxdisk"]),
                        )

                    else:
                        memory = self.get_value(vm["mem"], vm["maxmem"])
                        self.add_perfdata("memory", memory)
                        disk = self.get_value(vm["disk"], vm["maxdisk"])
                        self.add_perfdata("disk", disk)

                    self.check_thresholds(
                        {"cpu": cpu, "memory": memory, "disk": disk}, message=self.check_message
                    )
                    # Thresholds must not hide a wrong status or node
                    self.check_result = max(
                        status_result, self.check_result, key=lambda state: state.value
                    )

                found = True
                break

        if not found:
            self.check_message = f"VM or LXC '{idx}' not found"
            self.check_result = CheckState.WARNING

    @check_mode("disk-health", products=(PVE, PBS), lower_limits=True)
    def check_disks(self) -> None:
        """Check disk health on specific Proxmox VE node.

        Disks can be excluded from the check by device name or serial number.
        Thresholds are lower limits for the remaining SSD lifetime in percent.
        """
        url = self.get_url(f"nodes/{self.options.node}/disks")

        ignore_disks = {entry.strip().lower() for entry in self.options.ignore_disks}

        failed = []
        unknown = []
        worn = []
        disks = self.request(url + "/list")
        for disk in disks:
            name = disk["devpath"].replace("/dev/", "")
            serial = disk.get("serial", "") or ""

            if name.lower() in ignore_disks or (serial and serial.lower() in ignore_disks):
                continue

            # The Backup Server uses "status" with lowercase values
            health = disk.get("health") or disk.get("status", "unknown").upper()
            if health in ("UNKNOWN", "SMART Disabled"):
                if self.check_result != CheckState.CRITICAL:
                    self.check_result = CheckState.WARNING
                unknown.append({"serial": serial, "device": disk["devpath"]})

            elif health not in ("PASSED", "OK"):
                self.check_result = CheckState.CRITICAL
                failed.append({"serial": serial, "device": disk["devpath"]})

            if disk.get("wearout") not in (None, "N/A"):
                metric = f"wearout_{name}"
                self.add_perfdata(metric, disk["wearout"], lower=True)

                state = self._get_wearout_state(metric, float(disk["wearout"]))
                if state != CheckState.OK:
                    worn.append(
                        {"serial": serial, "device": disk["devpath"], "wearout": disk["wearout"]}
                    )
                    if self.check_result != CheckState.CRITICAL:
                        self.check_result = state

        if failed:
            self.check_message = f"{len(failed)} of {len(disks)} disks failed the health test:\n"
            for disk in failed:
                self.check_message += f"- {disk['device']} with serial '{disk['serial']}'\n"

        if unknown:
            self.check_message += (
                f"{len(unknown)} of {len(disks)} disks have unknown health status:\n"
            )
            for disk in unknown:
                self.check_message += f"- {disk['device']} with serial '{disk['serial']}'\n"

        if worn:
            self.check_message += (
                f"{len(worn)} of {len(disks)} disks have a low remaining lifetime:\n"
            )
            for disk in worn:
                self.check_message += (
                    f"- {disk['device']} with serial '{disk['serial']}': {disk['wearout']} %\n"
                )

        if not failed and not unknown and not worn:
            self.check_message = "All disks are healthy"

    def _get_wearout_state(self, metric: str, value: float) -> CheckState:
        critical = self.threshold_critical(metric)
        if critical is not None and critical.check(value, lower=True):
            return CheckState.CRITICAL

        warning = self.threshold_warning(metric)
        if warning is not None and warning.check(value, lower=True):
            return CheckState.WARNING

        return CheckState.OK

    @check_mode("replication")
    def check_replication(self) -> None:
        """Check replication status for either all or one specific vm / container."""
        url = self.get_url(f"nodes/{self.options.node}/replication")

        if self.options.vmid:
            data = self.request(url, params={"guest": self.options.vmid})
        else:
            data = self.request(url)

        failed_jobs = []  # format: [{guest: str, fail_count: int, error: str}]
        performance_data = []

        for job in data:
            fail_count = job.get("fail_count", 0)
            if fail_count > 0:
                failed_jobs.append(
                    {
                        "guest": job["guest"],
                        "fail_count": fail_count,
                        "error": job.get("error", "unknown"),
                    }
                )
            elif "duration" in job:
                # Jobs which never ran have no duration
                performance_data.append({"id": job["id"], "duration": job["duration"]})

        if len(failed_jobs) > 0:
            message = f"Failed replication jobs on {self.options.node}: "
            for job in failed_jobs:
                message = (
                    message
                    + "GUEST: {j[guest]}, FAIL_COUNT: {j[fail_count]}, ERROR: {j[error]} ; ".format(
                        j=job
                    )
                )
            self.check_message = message
            self.check_result = CheckState.WARNING
        elif not data:
            self.check_message = f"No replication jobs found on {self.options.node}"
            self.check_result = CheckState.OK
            if not self._has_privilege("/vms", "VM.Audit"):
                self.check_message += " (requires the 'VM.Audit' permission)"
                self.check_result = CheckState.UNKNOWN
        else:
            self.check_message = f"No failed replication jobs on {self.options.node}"
            self.check_result = CheckState.OK

        if len(performance_data) > 0:
            for metric in performance_data:
                self.add_perfdata("duration_" + metric["id"], metric["duration"], unit="s")

    @check_mode("services", products=(PVE, PBS))
    def check_services(self) -> None:
        """Check state of core services on Proxmox VE node."""
        url = self.get_url(f"nodes/{self.options.node}/services")
        data = self.request(url)

        failed = {}
        for service in data:
            if service["name"] in self.options.ignore_services:
                continue

            if self._is_service_failed(service):
                failed[service["name"]] = service["desc"]

        if failed:
            self.check_result = CheckState.CRITICAL
            message = f"{len(failed)} services are not running:\n\n"
            for name, description in failed.items():
                message += f"- {description} ({name}) is not running\n"
            self.check_message = message
        else:
            self.check_message = "All services are running"

    @staticmethod
    def _is_service_failed(service: Dict[str, str]) -> bool:
        if "active-state" not in service:
            # The Backup Server only provides the systemd sub state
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

    @check_mode("subscription", products=(PVE, PBS), lower_limits=True)
    def check_subscription(self) -> None:
        """Check subscription status on Proxmox VE node."""
        url = self.get_url(f"nodes/{self.options.node}/subscription")
        data = self.request(url)

        # 'status' is an enum, values are documented in Proxmox's API viewer:
        # https://pve.proxmox.com/pve-docs/api-viewer/#/nodes/{node}/subscription
        if data["status"].lower() == "new":
            self.check_result = CheckState.WARNING
            self.check_message = "Subscription not yet checked"
        elif data["status"].lower() == "notfound":
            self.check_result = CheckState.WARNING
            self.check_message = "No valid subscription found"
        elif data["status"].lower() == "suspended":
            self.check_result = CheckState.WARNING
            self.check_message = "Subscription suspended"
        elif data["status"].lower() == "expired":
            self.check_result = CheckState.CRITICAL
            self.check_message = "Subscription expired"
        elif data["status"].lower() == "invalid":
            self.check_result = CheckState.CRITICAL
            self.check_message = "Subscription invalid"
        elif data["status"].lower() == "active":
            subscription_due_date = data["nextduedate"]
            subscription_product_name = data["productname"]

            date_expire = datetime.strptime(subscription_due_date, "%Y-%m-%d")
            date_today = datetime.today()
            delta = (date_expire - date_today).days

            message = f"{subscription_product_name} is valid until {subscription_due_date}"
            message_warning_critical = (
                f"{subscription_product_name} will expire in {delta} days ({subscription_due_date})"
            )

            self.check_thresholds(
                delta,
                message,
                messageWarning=message_warning_critical,
                messageCritical=message_warning_critical,
                lowerValue=True,
            )
        else:
            self.check_result = CheckState.UNKNOWN
            self.check_message = (
                f"{self.product.short} API returned unexpected status '{data['status']}'"
            )

    @check_mode("updates", products=(PVE, PBS))
    @requires_privilege("/nodes", "Sys.Modify", before="9.2.31")
    def check_updates(self) -> None:
        """Check for package updates on Proxmox VE node."""
        url = self.get_url(f"nodes/{self.options.node}/apt/update")
        count = len(self.request(url))

        if count:
            self.check_result = CheckState.WARNING
            msg = "{} pending update"
            if count > 1:
                msg += "s"
            self.check_message = msg.format(count)
        else:
            self.check_message = "System up to date"

        if self.options.threshold_warning or self.options.threshold_critical:
            self.check_thresholds({"updates": count}, self.check_message)

    @check_mode("cluster", needs_node=False)
    def check_cluster_status(self) -> None:
        """Check if cluster is operational."""
        url = self.get_url("cluster/status")
        data = self.request(url)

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
            nodes_online_count = len({k: v for k, v in nodes.items() if v})

            if node_count > nodes_online_count:
                diff = node_count - nodes_online_count
                self.check_result = CheckState.WARNING
                self.check_message = f"Cluster '{cluster}' is healthy, but {diff} node(s) offline"
            else:
                # Healthy cluster
                self.check_result = CheckState.OK
                self.check_message = f"Cluster '{cluster}' is healthy"

            self.add_perfdata("nodes_total", node_count, unit="")
            self.add_perfdata("nodes_online", nodes_online_count, unit="")
        else:
            self.check_result = CheckState.CRITICAL
            self.check_message = "Cluster is unhealthy - no quorum"

    @check_mode("qdevice", needs_node=False)
    def check_qdevice(self) -> None:
        """Check if the node of the API endpoint is connected to the QDevice."""
        data = self.request(self.get_url("cluster/config/qdevice"))

        if not data:
            self.check_result = CheckState.CRITICAL
            self.check_message = "QDevice is not set up or its service is not running"
            return

        state = data.get("State", "unknown")
        host = data.get("QNetd host", "unknown")
        if state == "Connected":
            self.check_result = CheckState.OK
            self.check_message = f"QDevice is connected to {host}"
        else:
            self.check_result = CheckState.CRITICAL
            self.check_message = f"QDevice is not connected to {host} (state: {state})"

    @check_mode("zfs-fragmentation", products=(PVE, PBS))
    def check_zfs_fragmentation(self) -> None:
        """Check all or one specific ZFS pool for fragmentation."""
        name = self.options.name
        url = self.get_url(f"nodes/{self.options.node}/disks/zfs")
        data = self.request(url)

        warnings = []
        critical = []
        found = name is None
        for pool in data:
            found = found or name == pool["name"]
            if (name is not None and name == pool["name"]) or name is None:
                key = "fragmentation"
                if name is None:
                    key += f"_{pool['name']}"

                threshold_name = f"fragmentation_{pool['name']}"
                threshold_warning = self.threshold_warning(threshold_name)
                threshold_critical = self.threshold_critical(threshold_name)
                self.add_perfdata(
                    key, pool["frag"], warning=threshold_warning, critical=threshold_critical
                )

                if threshold_critical is not None and pool["frag"] > float(
                    threshold_critical.value
                ):
                    critical.append(pool)
                elif threshold_warning is not None and pool["frag"] > float(
                    threshold_warning.value
                ):
                    warnings.append(pool)

        if not found:
            self.check_result = CheckState.UNKNOWN
            self.check_message = f"Could not fetch fragmentation of ZFS pool '{name}'"
        else:
            if warnings or critical:
                value = None
                if critical:
                    self.check_result = CheckState.CRITICAL
                    if name is not None:
                        value = critical[0]["frag"]
                else:
                    self.check_result = CheckState.WARNING
                    if name is not None:
                        value = warnings[0]["frag"]

                if name is not None:
                    self.check_message = (
                        f"Fragmentation of ZFS pool '{name}' is above thresholds: {value} %"
                    )
                else:
                    pool_above = len(warnings) + len(critical)
                    message = (
                        f"{pool_above} of {len(data)} ZFS pools are above fragmentation "
                        "thresholds:\n\n"
                    )
                    message += "\n".join(
                        [f"- {pool['name']} ({pool['frag']} %) is CRITICAL\n" for pool in critical]
                    )
                    message += "\n".join(
                        [f"- {pool['name']} ({pool['frag']} %) is WARNING\n" for pool in warnings]
                    )
                    self.check_message = message
            else:
                self.check_result = CheckState.OK
                if name is not None:
                    self.check_message = f"Fragmentation of ZFS pool '{name}' is OK"
                else:
                    self.check_message = "Fragmentation of all ZFS pools is OK"

    @check_mode("zfs-health", products=(PVE, PBS))
    def check_zfs_health(self) -> None:
        """Check all or one specific ZFS pool for health."""
        name = self.options.name
        url = self.get_url(f"nodes/{self.options.node}/disks/zfs")
        data = self.request(url)

        selected = []
        unhealthy = []
        found = name is None
        healthy_conditions = ["online"]
        for pool in data:
            found = found or name == pool["name"]
            if (name is not None and name == pool["name"]) or name is None:
                selected.append(pool["name"])
                if pool["health"].lower() not in healthy_conditions:
                    unhealthy.append(pool)

        if not found:
            self.check_result = CheckState.UNKNOWN
            self.check_message = f"Could not fetch health of ZFS pool '{name}'"
        else:
            if unhealthy:
                self.check_result = CheckState.CRITICAL
                message = f"{len(unhealthy)} ZFS pools are not healthy:\n\n"
                message += "\n".join(
                    [f"- {pool['name']} ({pool['health']}) is not healthy" for pool in unhealthy]
                )
                self.check_message = message
            else:
                self.check_result = CheckState.OK
                if name is not None:
                    self.check_message = f"ZFS pool '{name}' is healthy"
                else:
                    self.check_message = "All ZFS pools are healthy"

            self._add_zfs_status(selected)

    def _add_zfs_status(self, pools: List[str]) -> None:
        """Add the status texts of the pools, e.g. about available upgrades, to the message."""
        # Do not delay the result for too long, as the texts are only informational
        deadline = datetime.now().timestamp() + 10
        for name in pools:
            if datetime.now().timestamp() > deadline:
                return

            url = self.get_url(f"nodes/{self.options.node}/disks/zfs/{name}")
            try:
                data = self.request(url, raise_error=True, raise_no_response=True, timeout=5)
            except NoResponseError:
                return
            except RequestError:
                continue

            if isinstance(data, dict) and data.get("status"):
                self.check_message += f"\n- {name}: {' '.join(str(data['status']).split())}"

    @check_mode("ceph-health", needs_node=False)
    def check_ceph_health(self) -> None:
        """Check health of CEPH cluster."""
        url = self.get_url("cluster/ceph/status")
        data = self.request(url)
        ceph_health = data.get("health", {})

        if "status" not in ceph_health:
            self.check_result = CheckState.UNKNOWN
            self.check_message = (
                "Could not fetch Ceph status from API. "
                "Check the output of 'pvesh get cluster/ceph' on your node"
            )
            return

        if ceph_health["status"] == "HEALTH_OK":
            self.check_result = CheckState.OK
            self.check_message = "Ceph Cluster is healthy"
        elif ceph_health["status"] == "HEALTH_WARN":
            self.check_result = CheckState.WARNING
            self.check_message = "Ceph Cluster is in warning state"
        elif ceph_health["status"] == "HEALTH_ERR":
            self.check_result = CheckState.CRITICAL
            self.check_message = "Ceph Cluster is in critical state"
        else:
            self.check_result = CheckState.UNKNOWN
            self.check_message = "Ceph Cluster is in unknown state"

        for check in ceph_health.get("checks", {}).values():
            message = check.get("summary", {}).get("message")
            if message:
                self.check_message += f"\n- {message}"

    def _get_bridge_hint(self, ifaces: List[Dict]) -> str:
        # The API omits bridges without permission
        if any(iface.get("type") in ("bridge", "OVSBridge") for iface in ifaces):
            return ""
        if self._has_privilege("/sdn/zones/localnetwork", "SDN.Audit", "SDN.Use"):
            return ""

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
        url = self.get_url(f"nodes/{self.options.node}/network")
        data = self.request(url)

        if not data:
            self.check_result = CheckState.UNKNOWN
            self.check_message = "Could not fetch network interface data from API"
            return

        # Interfaces used by a bond are covered by the state of the bond
        bond_members = set()
        used_ports = set()
        for iface in data:
            bond_members.update(self._get_bond_members(iface))
            for key in ("bridge_ports", "ovs_ports"):
                used_ports.update((iface.get(key) or "").split())

        interfaces_down = []
        bonds_degraded = []
        found = name is None

        for iface in data:
            iface_name = iface.get("iface", "")
            iface_type = iface.get("type", "")

            # Skip ignored interfaces
            if iface_name in self.options.ignore_interfaces:
                continue

            # Check if this is the interface we're looking for (if name specified)
            if name is not None:
                if iface_name == name:
                    found = True
                else:
                    # Skip if we're looking for a specific interface and this isn't it
                    continue

            # Check if interface is active
            is_active = iface.get("active", 0)

            # Check bond status
            if iface_type in ("bond", "OVSBond"):
                bond_mode = iface.get("bond_mode", "")
                slaves = self._get_bond_members(iface)
                bond_primary = iface.get("bond-primary", "")

                # Count active slaves by checking if interfaces exist in data
                active_slaves = []
                for slave in slaves:
                    slave_data = next((i for i in data if i.get("iface") == slave), None)
                    if slave_data and slave_data.get("active", 0):
                        active_slaves.append(slave)

                # Bond is degraded if not all slaves are active
                if len(active_slaves) < len(slaves) and len(slaves) > 0:
                    bonds_degraded.append(
                        {
                            "name": iface_name,
                            "mode": bond_mode,
                            "expected": len(slaves),
                            "active": len(active_slaves),
                            "slaves": slaves,
                            "active_slaves": active_slaves,
                            "primary": bond_primary,
                        }
                    )

                # The API never reports an Open vSwitch bond as active
                is_down = iface_type == "bond" and not is_active
                if is_down or (slaves and not active_slaves):
                    interfaces_down.append(
                        {"name": iface_name, "type": iface_type, "reason": "Bond is down"}
                    )

            # Check if bridge/vlan/regular interface is down
            elif iface_type in ("bridge", "OVSBridge", "vlan", "eth", "unknown") and not is_active:
                is_unused = (
                    iface_type in ("eth", "unknown")
                    and not iface.get("autostart", 0)
                    and iface.get("method", "manual") == "manual"
                    and iface_name not in used_ports
                )
                if name is not None or not (iface_name in bond_members or is_unused):
                    interfaces_down.append(
                        {"name": iface_name, "type": iface_type, "reason": "Interface is down"}
                    )

        if name and not found:
            self.check_result = CheckState.UNKNOWN
            self.check_message = (
                f"Network interface '{name}' not found on node '{self.options.node}'"
                f"{self._get_bridge_hint(data)}"
            )
            return

        # Determine check result
        if bonds_degraded or interfaces_down:
            if interfaces_down:
                self.check_result = CheckState.CRITICAL
            else:
                self.check_result = CheckState.WARNING

            messages = []
            if bonds_degraded:
                for bond in bonds_degraded:
                    msg = (
                        f"Bond '{bond['name']}' degraded: {bond['active']}/{bond['expected']} "
                        f"members active (mode: {bond['mode']})"
                    )
                    # Add primary member info for active-backup mode
                    if bond.get("primary"):
                        primary_active = bond["primary"] in bond["active_slaves"]
                        primary_status = "active" if primary_active else "inactive"
                        msg += f", primary: {bond['primary']} ({primary_status})"
                    messages.append(msg)
            if interfaces_down:
                for iface in interfaces_down:
                    messages.append(f"Interface '{iface['name']}' is down")

            self.check_message = "\n".join(messages)
        else:
            self.check_result = CheckState.OK
            if name:
                self.check_message = f"Network interface '{name}' is healthy"
            else:
                self.check_message = (
                    f"All network interfaces on node '{self.options.node}' are healthy"
                )

        if name is None:
            self.check_message += self._get_bridge_hint(data)

    @staticmethod
    def _is_task_failed(status: str) -> bool:
        # Tasks finished with warnings have the status "WARNINGS: <count>"
        return status != "OK" and not status.startswith("WARNINGS")

    @check_mode("task-queue", needs_node=False)
    def check_task_queue(self) -> None:
        """Check cluster task queue for running and failed tasks."""
        delta = self.threshold_critical("delta", use_default=False)
        unreadable = []
        if delta is not None:
            tasks, unreadable = self._get_task_history(delta, source="all")
        else:
            tasks = self.request(self.get_url("cluster/tasks"))
            if self.options.node is not None:
                tasks = [t for t in tasks if t.get("node") == self.options.node]

        # Running tasks have no status in cluster/tasks and "RUNNING" in the task history
        running_tasks = [t for t in tasks if t.get("status", "RUNNING") == "RUNNING"]
        completed_tasks = [t for t in tasks if t.get("status", "RUNNING") != "RUNNING"]
        failed_tasks = [t for t in completed_tasks if self._is_task_failed(t["status"])]

        # Count tasks by type
        task_types = {}
        for task in running_tasks:
            task_type = task.get("type", "unknown")
            task_types[task_type] = task_types.get(task_type, 0) + 1

        running_count = len(running_tasks)
        failed_count = len(failed_tasks)

        # Build message
        messages = []
        if self.options.node:
            messages.append(f"Node '{self.options.node}':")
        else:
            messages.append("Cluster:")

        messages.append(f"{running_count} tasks running")

        if task_types:
            type_details = ", ".join(
                [f"{count} {ttype}" for ttype, count in sorted(task_types.items())]
            )
            messages.append(f"({type_details})")

        if failed_count > 0:
            messages.append(f", {failed_count} tasks failed")

        self.check_message = " ".join(messages)

        # Add time window info if specified
        if delta is not None:
            self.check_message += f" within the last {delta.value}s"

        # "running" is the short form of "running_tasks"
        running_warning = self.threshold_warning("running", use_default=False)
        running_critical = self.threshold_critical("running", use_default=False)
        if running_warning is None:
            running_warning = self.threshold_warning("running_tasks")
        if running_critical is None:
            running_critical = self.threshold_critical("running_tasks")

        failed_warning = self.threshold_warning("failed_tasks")
        failed_critical = self.threshold_critical("failed_tasks")
        if failed_warning is None and failed_critical is None:
            failed_warning = CheckThreshold(0)

        self.check_result = CheckState.OK
        for name, count, warning, critical in (
            ("running_tasks", running_count, running_warning, running_critical),
            ("failed_tasks", failed_count, failed_warning, failed_critical),
        ):
            if critical is not None and critical.check(count):
                self.check_result = CheckState.CRITICAL
            elif warning is not None and warning.check(count):
                if self.check_result != CheckState.CRITICAL:
                    self.check_result = CheckState.WARNING

            self.add_perfdata(name, count, unit="", warning=warning, critical=critical)

        self._report_unreadable_tasks(unreadable)

    @check_mode("certificate", needs_node=False, lower_limits=True)
    def check_certificate(self) -> None:
        """Check SSL certificate expiration for cluster nodes."""
        url = self.get_url("cluster/resources")
        resources = self.request(url)

        if not resources:
            self.check_result = CheckState.UNKNOWN
            self.check_message = "Could not fetch cluster resources from API"
            return

        # Filter to get only nodes
        nodes = [r for r in resources if r.get("type") == "node"]

        # Filter by specific node if specified
        if self.options.node is not None:
            nodes = [n for n in nodes if n.get("node") == self.options.node]

        if not nodes:
            self.check_result = CheckState.UNKNOWN
            if self.options.node:
                self.check_message = f"Node '{self.options.node}' not found"
            else:
                self.check_message = "No nodes found in cluster"
            return

        # Get certificate info for each node
        expiring_soon = []
        expired = []
        cert_info = []
        unreadable = []

        # Get thresholds (default: warning=30 days, critical=7 days)
        warning_days = self.threshold_warning(None)
        critical_days = self.threshold_critical(None)

        if warning_days is None:
            warning_days = CheckThreshold(30)
        if critical_days is None:
            critical_days = CheckThreshold(7)

        for node in nodes:
            node_name = node.get("node")
            cert_url = self.get_url(f"nodes/{node_name}/certificates/info")

            try:
                cert_data = self.request(cert_url, raise_error=True) or []
            except RequestError:
                cert_data = []

            # Process certificates - check pveproxy-ssl.pem if present, otherwise pve-ssl.pem
            # pveproxy-ssl.pem is used if custom certificate is configured
            cert_to_check = None

            for cert in cert_data:
                filename = cert.get("filename", "unknown")
                if filename == "pveproxy-ssl.pem":
                    cert_to_check = cert
                    break
                elif filename == "pve-ssl.pem":
                    cert_to_check = cert

            if not cert_to_check or not cert_to_check.get("notafter"):
                unreadable.append(node_name)
                continue

            filename = cert_to_check["filename"]
            notafter = cert_to_check["notafter"]

            # Calculate days until expiration
            expiry_date = datetime.fromtimestamp(notafter, tz=timezone.utc)
            now = datetime.now(timezone.utc)
            days_left = (expiry_date - now).days

            cert_info.append(
                {
                    "node": node_name,
                    "filename": filename,
                    "days_left": days_left,
                    "expiry_date": expiry_date,
                }
            )

            # Check against thresholds
            if days_left < 0:
                expired.append(f"{node_name}/{filename}")
            elif critical_days.check(days_left, lower=True):
                expiring_soon.append((node_name, filename, days_left, "CRITICAL"))
            elif warning_days.check(days_left, lower=True):
                expiring_soon.append((node_name, filename, days_left, "WARNING"))

        # Determine check result
        if expired:
            self.check_result = CheckState.CRITICAL
            self.check_message = f"{len(expired)} certificate(s) expired: {', '.join(expired)}"
        elif expiring_soon:
            critical_certs = [c for c in expiring_soon if c[3] == "CRITICAL"]
            warning_certs = [c for c in expiring_soon if c[3] == "WARNING"]

            if critical_certs:
                self.check_result = CheckState.CRITICAL
                messages = []
                for node_name, filename, days, _ in critical_certs:
                    messages.append(f"{node_name}/{filename} expires in {days} days")
                self.check_message = (
                    f"{len(critical_certs)} certificate(s) expiring soon: {', '.join(messages)}"
                )
            else:
                self.check_result = CheckState.WARNING
                messages = []
                for node_name, filename, days, _ in warning_certs:
                    messages.append(f"{node_name}/{filename} expires in {days} days")
                self.check_message = (
                    f"{len(warning_certs)} certificate(s) expiring soon: {', '.join(messages)}"
                )
        elif unreadable:
            self.check_result = CheckState.UNKNOWN
        else:
            self.check_result = CheckState.OK
            if self.options.node:
                self.check_message = f"Certificate on node '{self.options.node}' is valid"
            else:
                self.check_message = f"All certificates on {len(nodes)} node(s) are valid"

        if unreadable:
            message = f"Could not fetch certificate of node(s): {', '.join(unreadable)}"
            self.check_message = "\n".join(filter(None, [self.check_message, message]))

        # Add performance data for minimum days left (no unit, just number of days)
        if cert_info:
            min_days = min(c["days_left"] for c in cert_info)
            self.add_perfdata(
                "days_left",
                min_days,
                unit="",
                warning=warning_days,
                critical=critical_days,
                lower=True,
            )

    @check_mode("storage", needs_name=True)
    def check_storage(self) -> None:
        """Check if storage exists and return usage."""
        name = self.options.name
        url = self.get_url(f"nodes/{self.options.node}/storage")
        data = self.request(url)

        storage = next((s for s in data if s["storage"] == name), None)
        if storage is None:
            self.check_result = CheckState.CRITICAL
            self.check_message = f"Storage '{name}' doesn't exist on node '{self.options.node}'"
            return

        if not storage.get("active", 1):
            self.check_result = CheckState.CRITICAL
            self.check_message = f"Storage '{name}' is inactive on node '{self.options.node}'"
            return

        url = self.get_url(f"nodes/{self.options.node}/storage/{name}/status")
        self.check_api_value(url, f"Usage of storage '{name}' is")

    def _has_privilege(self, path: str, *privileges: str) -> bool:
        """Check if the API user has at least one of the privileges on the given path."""
        permissions = self.request(self.get_url("access/permissions"), params={"path": path})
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

    def _setup_failed(self, _: CheckState, message: str) -> None:
        """Print a failed setup step with a hint and exit with 1."""
        hints = {
            "Failed to resolve": "Check --api-endpoint and the DNS server",
            "Connection": "Check --api-endpoint, --api-port and the firewall",
            "Certificate": "Trust the CA of the certificate or use --insecure",
            "Invalid username": "The username needs a realm (e.g. monitoring@"
            f"{self.product.short.lower()}) and the token "
            "the format TOKEN_ID=TOKEN_SECRET",
        }
        hint = next((hint for text, hint in hints.items() if text in message), "")
        self._print_setup_step("FAILED", message, hint)
        sys.exit(1)

    def check_setup(self) -> None:
        """Test connection, login, nodes and privileges and exit with 1 if anything failed."""
        product_version = self.request(self.get_url("version"))["version"]
        self._print_setup_step("OK", f"Connected to {self.options.api_endpoint}")
        if self.options.api_insecure:
            self._print_setup_step("WARNING", "Certificate is not verified (--insecure)")
        else:
            self._print_setup_step("OK", "Certificate is valid")
        self._print_setup_step("OK", f"Logged in as {self.options.api_user}")
        self._print_setup_step("OK", f"{self.product.name} {product_version}")

        nodes_ok = self.product is not PVE or self._check_setup_nodes()
        privileges_ok = self._check_privileges(product_version)
        sys.exit(0 if nodes_ok and privileges_ok else 1)

    def _check_setup_nodes(self) -> bool:
        """Print the nodes of the cluster and return False if the given one is not available."""
        resources = self.request(self.get_url("cluster/resources"), params={"type": "node"})
        nodes = {r["node"]: r.get("status") for r in resources if r["type"] == "node"}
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

        optional = [
            (mode, privilege)
            for mode in dict.fromkeys(CHECK_MODES[self.product].values())
            for privilege in getattr(mode.check, "privileges", ())
            if privilege.product is self.product
        ]
        if optional:
            print("\nOptional privileges:")
            for mode, privilege in optional:
                if privilege.before and version.parse(product_version) >= version.parse(
                    privilege.before
                ):
                    continue

                usage = f"only needed for {mode.name} {privilege.purpose}".rstrip()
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

    @check_mode("datastore", products=(PBS,), lower_metrics=("days_left",))
    def check_datastore(self) -> None:
        """Check availability and usage of datastores."""
        name = self.options.name
        maintenance = {
            store["store"]: store.get("maintenance")
            for store in self.request(self.get_url("admin/datastore"))
        }
        stores = [
            store
            for store in self.request(self.get_url("status/datastore-usage"))
            if self._is_store_selected(store["store"])
        ]
        if not stores:
            self.check_result = CheckState.UNKNOWN
            self.check_message = f"Datastore '{name}' not found" if name else "No datastores found"
            self.check_message += ". Check if the API user has the 'Datastore.Audit' privilege"
            return

        problems = 0
        lines = []
        for store in stores:
            state, details = self._check_single_datastore(store, maintenance.get(store["store"]))
            if state != CheckState.OK:
                problems += 1
                details += f" ({state.name})"
            lines.append((store["store"], details))
            self.check_result = max(self.check_result, state, key=self._get_severity)

        if len(lines) == 1:
            self.check_message = "Datastore '{}': {}".format(*lines[0])
            return

        if problems:
            self.check_message = f"{problems} of {len(stores)} datastores have problems:\n"
        else:
            self.check_message = f"All {len(stores)} datastores are OK:\n"
        self.check_message += "\n".join(f"- {store}: {details}" for store, details in lines)

    @staticmethod
    def _get_severity(state: CheckState) -> int:
        """Get the order of states, so that UNKNOWN does not hide a problem."""
        return (CheckState.OK, CheckState.UNKNOWN, CheckState.WARNING, CheckState.CRITICAL).index(
            state
        )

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

        # Same calculation as in the web interface, without space reserved for root
        usage = self.get_value(store["used"], store["used"] + store["avail"])
        if store.get("backend-type") == "s3":
            # Usage and estimate only refer to the local cache
            details.append(f"local cache {usage} % used")
            self.add_perfdata(
                "cache_usage" if self.options.name else f"cache_usage_{name}",
                usage,
                warning=None,
                critical=None,
            )
            return state, ", ".join(details)

        details.append(f"{usage} % used")
        values = {"usage": usage}

        # Dates in the past mean that the usage does not grow
        seconds_left = (store.get("estimated-full-date") or 0) - datetime.now().timestamp()
        if seconds_left > 0:
            values["days_left"] = int(seconds_left / 86400)
            details.append(f"estimated to be full in {values['days_left']} days")

        for metric, value in values.items():
            lower = metric == "days_left"
            warning, critical = (
                get(f"{metric}_{name}", use_default=False) or get(metric, use_default=not lower)
                for get in (self.threshold_warning, self.threshold_critical)
            )
            if critical is not None and critical.check(value, lower) and not maintenance:
                state = CheckState.CRITICAL
            elif warning is not None and warning.check(value, lower):
                state = max(state, CheckState.WARNING, key=self._get_severity)

            self.add_perfdata(
                metric if self.options.name else f"{metric}_{name}",
                value,
                unit="" if lower else "%",
                lower=lower,
                warning=warning,
                critical=critical,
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
        for job_type, path, params in (
            ("Garbage collection", "gc", {}),
            ("Prune", "prune", {}),
            ("Verify", "verify", {}),
            ("Sync", "sync", {"sync-direction": "all"}),
        ):
            for job in self.request(self.get_url(f"admin/{path}"), params=params):
                if not self._is_store_selected(job["store"]):
                    continue

                count += 1
                # Missing if the job is running or never ran
                state = job.get("last-run-state") or "OK"
                if self._is_task_failed(state):
                    name = f"{job['store']}, {job['id']}" if "id" in job else job["store"]
                    failed.append(f"- {job_type} ({name}): {state}")
                    # Interrupted, e.g. by a reboot
                    if state != "unknown":
                        self.check_result = CheckState.CRITICAL
                    elif self.check_result == CheckState.OK:
                        self.check_result = CheckState.WARNING

        if not count:
            self.check_result = CheckState.UNKNOWN
            self.check_message = (
                "No jobs found. Check if the API user has the 'Datastore.Audit' privilege"
            )
            return

        if failed:
            self.check_message = f"The last run of {len(failed)} of {count} jobs failed:\n"
            self.check_message += "\n".join(failed)
        else:
            self.check_message = f"No failed jobs, {count} checked"
        self.add_perfdata("failed_jobs", len(failed), unit="", max=count)

    @check_mode("backup", products=(PBS,))
    def check_pbs_backup(self) -> None:
        """Check for failed backup tasks."""
        delta = self.threshold_critical("delta") or CheckThreshold(86400.0)
        tasks = self.request(
            self.get_url(f"nodes/{self.options.node}/tasks"),
            params={
                "since": int(datetime.now().timestamp() - delta.value),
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

        self.check_message = (
            f"{success} backup tasks successful, {len(failed)} backup tasks failed "
            f"within the last {delta.value}s"
        )
        if failed:
            self.check_result = CheckState.CRITICAL
            self.check_message += "\n" + "\n".join(failed)

    @check_mode("backup-age", products=(PBS,))
    def check_backup_age(self) -> None:
        """Check age of the last backup of each guest or host."""
        now = datetime.now().timestamp()
        ages = {}
        unfinished = []
        unreadable = []
        for datastore in self.request(self.get_url("admin/datastore")):
            store = datastore["store"]
            if not self._is_store_selected(store):
                continue

            url = self.get_url(f"admin/datastore/{store}")
            try:
                data = self.request(f"{url}/namespace", raise_error=True, raise_no_response=True)
                namespaces = [namespace["ns"] for namespace in data]
            except RequestError:
                unreadable.append(store)
                continue

            for ns in namespaces:
                prefix = f"{store}:{ns}/" if ns else f"{store}:"
                try:
                    groups = self.request(
                        f"{url}/groups", params={"ns": ns}, raise_error=True, raise_no_response=True
                    )
                except NoResponseError:
                    # More timeouts could exceed the time limit of the monitoring system
                    unreadable.append(
                        f"{prefix.rstrip(':/')} (no response, rest of the datastore skipped)"
                    )
                    break
                except RequestError:
                    unreadable.append(prefix.rstrip(":/"))
                    continue

                for group in groups:
                    name = f"{group['backup-type']}/{group['backup-id']}"
                    if name not in self.options.ignore_groups:
                        # The only snapshot of a group can be unfinished
                        if "index.json.blob" not in group["files"]:
                            unfinished.append(prefix + name)
                        # 0 if the group has no snapshots
                        if group["last-backup"]:
                            ages[prefix + name] = max(0, int(now - group["last-backup"]))

        warning = self.threshold_warning("age")
        critical = self.threshold_critical("age")
        finished = {name: age for name, age in ages.items() if name not in unfinished}
        outdated = []
        for name, age in sorted(ages.items(), key=lambda item: item[1], reverse=True):
            if critical is not None and critical.check(age):
                state = CheckState.CRITICAL
            elif warning is not None and warning.check(age):
                state = CheckState.WARNING
            else:
                break
            if name in unfinished:
                unfinished.remove(name)
                outdated.append(
                    f"- {name}: started {age / 86400:.1f} days ago, not finished ({state.name})"
                )
            else:
                outdated.append(f"- {name}: {age / 86400:.1f} days ({state.name})")
            self.check_result = max(self.check_result, state, key=self._get_severity)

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
            self.check_result = CheckState.UNKNOWN
            self.check_message = (
                "No backups found. Check if the API user has the 'Datastore.Audit' privilege"
            )

        if unfinished:
            self.check_message += f"\nNo finished backup yet: {', '.join(unfinished)}"

        if unreadable:
            self.check_result = max(self.check_result, CheckState.UNKNOWN, key=self._get_severity)
            self.check_message += f"\nCould not read: {', '.join(unreadable)}"

        if ages:
            self.add_perfdata(
                "oldest_backup", max(ages.values()), unit="s", warning=warning, critical=critical
            )

    @check_mode("version", products=(PVE, PBS), needs_node=False)
    def check_version(self) -> None:
        """Check version of the product."""
        url = self.get_url("version")
        data = self.request(url)

        # Handle empty or malformed responses gracefully
        if not data or "version" not in data or not data.get("version"):
            self.check_result = CheckState.UNKNOWN
            self.check_message = f"Unable to determine {self.product.short} version"
            return

        if self.options.min_version and version.parse(self.options.min_version) > version.parse(
            data["version"]
        ):
            self.check_result = CheckState.CRITICAL
            self.check_message = (
                f"Current {self.product.short} version '{data['version']}' "
                f"({data['repoid']}) is lower than the min. "
                f"required version '{self.options.min_version}'"
            )
        else:
            self.check_result = CheckState.OK
            self.check_message = (
                f"Your {self.product.short} instance version '{data['version']}' "
                f"({data['repoid']}) is up to date"
            )

    def _get_pool_members(self, pool: str) -> List[int]:
        """Get a list of vmids, which are members of a given resource pool.

        NOTE: The request needs the Pool.Audit permission!
        """
        members = []

        try:
            try:
                url = self.get_url("pools")
                data = self.request(url, params={"poolid": pool}, raise_error=True)[0]
            except RequestError:
                # Proxmox VE < 8.1
                data = self.request(self.get_url(f"pools/{pool}"), raise_error=True)

            for member in data.get("members", []):
                # Pools can also contain storages
                if "vmid" in member:
                    members.append(member["vmid"])
        except RequestError:
            self.check_message += (
                f"\nUnable to fetch members of pool '{pool}'. "
                "Check if the name is correct and the role has the 'Pool.Audit' permission"
            )

        return members

    def _get_task_history(self, delta: CheckThreshold, **params: str) -> Tuple[List, List]:
        """Get tasks started within the given time and the nodes which could not be read.

        cluster/tasks only contains the last 25 tasks of each node.
        """
        resources = self.request(self.get_url("cluster/resources"), params={"type": "node"})
        status = {r["node"]: r.get("status") for r in resources if r["type"] == "node"}
        nodes = [self.options.node] if self.options.node else list(status)
        if not nodes:
            self.output(CheckState.UNKNOWN, "No nodes found in cluster")

        since = int(datetime.now(timezone.utc).timestamp() - delta.value)
        tasks = []
        unreadable = []
        for node in nodes:
            if status.get(node) == "offline":
                unreadable.append(node)
                continue

            try:
                tasks += self.request(
                    self.get_url(f"nodes/{node}/tasks"),
                    # The default limit is 50
                    params={"since": since, "limit": 1000000, **params},
                    raise_error=True,
                )
            except RequestError:
                unreadable.append(node)

        return tasks, unreadable

    def _report_unreadable_tasks(self, nodes: List[str]) -> None:
        if nodes:
            if self.check_result == CheckState.OK:
                self.check_result = CheckState.UNKNOWN
            self.check_message += f"\nCould not fetch tasks of node(s): {', '.join(nodes)}"

    @check_mode("backup", needs_node=False)
    @requires_privilege("/pool", "Pool.Audit", purpose="with --ignore-pools")
    def check_vzdump_backup(self) -> None:
        """Check for failed vzdump backup jobs."""
        delta = self.threshold_critical("delta") or CheckThreshold(86400.0)
        tasks, unreadable = self._get_task_history(delta, typefilter="vzdump")

        # absent status = job still running
        tasks = [t for t in tasks if "status" in t]
        failed = len([t for t in tasks if self._is_task_failed(t["status"])])
        success = len(tasks) - failed
        self.check_message = f"{success} backup tasks successful, {failed} backup tasks failed"

        if failed > 0:
            self.check_result = CheckState.CRITICAL
        else:
            self.check_result = CheckState.OK
        self.check_message += f" within the last {delta.value}s"
        self._report_unreadable_tasks(unreadable)

        if not self.options.ignore_no_backup:
            nbu_url = self.get_url("cluster/backup-info/not-backed-up")
            not_backed_up = self.request(nbu_url)

            if len(not_backed_up) > 0:
                guest_ids = []

                for guest in not_backed_up:
                    guest_ids.append(guest["vmid"])

                ignored_vmids = []
                for pool in self.options.ignore_pools:
                    # ignore vms based on their membership of a certain pool
                    ignored_vmids += self._get_pool_members(pool)

                if self.options.ignore_vmids:
                    # ignore vms based on their id
                    ignored_vmids = ignored_vmids + self.options.ignore_vmids

                remaining_not_backed_up = sorted(list(set(guest_ids) - set(ignored_vmids)))
                if len(remaining_not_backed_up) > 0:
                    if self.check_result != CheckState.CRITICAL:
                        self.check_result = CheckState.WARNING
                    self.check_message += (
                        "\nThere are unignored guests not covered by any backup schedule: "
                        + ", ".join(map(str, remaining_not_backed_up))
                    )

    @check_mode("snapshot-age", needs_node=False)
    def check_snapshot_age(self) -> None:
        """Check age of snapshots."""
        idx = self.options.name or self.options.vmid
        url = self.get_url(
            "cluster/resources",
        )
        data = self.request(url, params={"type": "vm"})

        # The API omits guests without permission
        if not data and not self._has_privilege("/vms", "VM.Audit"):
            self.check_result = CheckState.UNKNOWN
            self.check_message = "No VM or LXC found. The 'VM.Audit' permission is missing"
            return

        warnings = []
        criticals = []
        snapshots_exist = False
        found = False
        for vm in data:
            vm_type = "qemu"
            if vm["type"] == "lxc":
                vm_type = "lxc"
            vm_name = vm.get("name", None)
            vm_id = vm.get("vmid", None)

            if idx and idx not in (vm_name, vm_id):
                continue

            if not self.options.node:
                node_name = vm.get("node", None)
            else:
                node_name = self.options.node
            if node_name != vm.get("node", None):
                continue

            found = True
            url = self.get_url(f"nodes/{node_name}/{vm_type}/{vm_id}/snapshot")
            data = self.request(url)

            for snapshot in data:
                snapshot_name = snapshot.get("name", None)

                if snapshot_name == "current":
                    continue
                snapshots_exist = True

                threshold_name = f"snapshot_age_{vm_name}_{snapshot_name}"
                threshold_warning = self.threshold_warning(threshold_name)
                threshold_critical = self.threshold_critical(threshold_name)

                snapshot_time = snapshot.get("snaptime", None)
                snapshot_age = int(datetime.now(timezone.utc).timestamp()) - snapshot_time

                if threshold_critical is not None and snapshot_age > int(threshold_critical.value):
                    criticals.append([vm_id, vm_name, snapshot_name, snapshot_time])
                elif threshold_warning is not None and snapshot_age > int(threshold_warning.value):
                    warnings.append([vm_id, vm_name, snapshot_name, snapshot_time])

        if idx and not found:
            self.check_result = CheckState.UNKNOWN
            self.check_message = f"VM or LXC '{idx}' not found"
        elif not snapshots_exist:
            self.check_result = CheckState.OK
            if idx:
                self.check_message = f"No snapshots of '{idx}' exist"
            else:
                self.check_message = "No snapshots exist"
        else:
            if idx:
                self.check_message = f"Age of snapshots of '{idx}' is "
            else:
                self.check_message = "Age of snapshots is "
            if criticals or warnings:
                if criticals:
                    self.check_result = CheckState.CRITICAL
                else:
                    self.check_result = CheckState.WARNING
                self.check_message += "above thresholds"
                for snapshot in criticals:
                    snap_time = datetime.fromtimestamp(snapshot[3]).strftime("%Y-%m-%d %H:%M:%S")
                    self.check_message += (
                        f"\n{snapshot[0]} ({snapshot[1]}): snapshot "
                        + f"'{snapshot[2]}' taken on {snap_time} is CRITICAL"
                    )
                for snapshot in warnings:
                    snap_time = datetime.fromtimestamp(snapshot[3]).strftime("%Y-%m-%d %H:%M:%S")
                    self.check_message += (
                        f"\n{snapshot[0]} ({snapshot[1]}): snapshot "
                        + f"'{snapshot[2]}' taken on {snap_time} is WARNING"
                    )
            else:
                self.check_result = CheckState.OK
                self.check_message += "OK"

    @check_mode("memory", products=(PVE, PBS))
    def check_memory(self) -> None:
        """Check memory usage of Proxmox VE node."""
        url = self.get_url(f"nodes/{self.options.node}/status")
        self.check_api_value(url, "Memory usage is", key="memory")

    @check_mode("swap", products=(PVE, PBS))
    def check_swap(self) -> None:
        """Check swap usage of Proxmox VE node."""
        url = self.get_url(f"nodes/{self.options.node}/status")
        self.check_api_value(url, "Swap usage is", key="swap")

    @check_mode("cpu", products=(PVE, PBS))
    def check_cpu(self) -> None:
        """Check cpu usage of Proxmox VE node."""
        url = self.get_url(f"nodes/{self.options.node}/status")
        self.check_api_value(url, "CPU usage is", key="cpu")

    @check_mode("io-wait", "io_wait", products=(PVE, PBS))
    def check_io_wait(self) -> None:
        """Check io wait of Proxmox VE node."""
        url = self.get_url(f"nodes/{self.options.node}/status")
        self.check_api_value(url, "IO wait is", key="wait", perfkey="wait")

    def check_thresholds(
        self,
        values: Union[Dict[str, Union[int, float]], Union[int, float]],
        message: str,
        **kwargs: Dict,
    ) -> None:
        """Check numeric value against threshold for given metric name."""
        is_warning = False
        is_critical = False

        if not isinstance(values, dict):
            values = {None: values}

        for metric, value in values.items():
            value_warning = self.threshold_warning(metric)
            if value_warning is not None:
                is_warning = is_warning or value_warning.check(
                    value, kwargs.get("lowerValue", False)
                )

            value_critical = self.threshold_critical(metric)
            if value_critical is not None:
                is_critical = is_critical or value_critical.check(
                    value, kwargs.get("lowerValue", False)
                )

        if is_critical:
            self.check_result = CheckState.CRITICAL
            self.check_message = kwargs.get("messageCritical", message)
        elif is_warning:
            self.check_result = CheckState.WARNING
            self.check_message = kwargs.get("messageWarning", message)
        else:
            self.check_result = CheckState.OK
            self.check_message = message

    def scale_value(self, value: Union[int, float]) -> float:
        """Scale value according to unit."""
        if self.options.unit in self.UNIT_SCALE:
            return value / self.UNIT_SCALE[self.options.unit]

        raise ValueError("wrong unit")

    def threshold_warning(
        self, name: Optional[str], use_default: bool = True
    ) -> Optional[CheckThreshold]:
        """Get warning threshold for metric name (empty if none)."""
        default = self.options.threshold_warning.get(None) if use_default else None
        return self.options.threshold_warning.get(name, default)

    def threshold_critical(
        self, name: Optional[str], use_default: bool = True
    ) -> Optional[CheckThreshold]:
        """Get critical threshold for metric name (empty if none)."""
        default = self.options.threshold_critical.get(None) if use_default else None
        return self.options.threshold_critical.get(name, default)

    def get_value(
        self, value: Union[int, float], total: Optional[Union[int, float]] = None
    ) -> float:
        """Get value scaled or as percentage."""
        value = float(value)

        if total:
            value /= float(total) / 100
        else:
            value = self.scale_value(value)

        return round(value, 2)

    def add_perfdata(self, name: str, value: Union[int, float], **kwargs: Dict) -> None:
        """Add metric to perfdata output. Use lower=True if thresholds are lower limits.

        Thresholds are looked up by name, unless given as warning and critical.
        """
        unit = kwargs.get("unit", "%")
        suffix = ":" if kwargs.get("lower", False) else ""

        perfdata = f"{name}={value}{unit}"

        threshold_warning = kwargs.get("warning", self.threshold_warning(name))
        threshold_critical = kwargs.get("critical", self.threshold_critical(name))

        perfdata += ";"
        if threshold_warning:
            perfdata += str(threshold_warning.value) + suffix

        perfdata += ";"
        if threshold_critical:
            perfdata += str(threshold_critical.value) + suffix

        perfdata += ";" + str(kwargs.get("min", 0))
        perfdata += ";" + str(kwargs.get("max", ""))

        self.perfdata.append(perfdata)

    def get_perfdata(self) -> str:
        """Get perfdata string."""
        perfdata = ""

        if self.perfdata:
            perfdata = "|"
            perfdata += " ".join(self.perfdata)

        return perfdata

    def check(self) -> None:
        """Execute the real check command."""
        if self.options.check_setup:
            self.check_setup()

        self.check_result = CheckState.OK

        CHECK_MODES[self.product][self.options.mode].check(self)

        self.check_output()

    def parse_args(self, argv: Optional[List[str]] = None) -> argparse.Namespace:
        """Parse CLI arguments.

        Accept an optional argv list for testing convenience and return the parsed
        options namespace.
        """
        # The product decides which modes and options are available
        product_parser = ArgumentParser(add_help=False)
        product_parser.add_argument("--product", default=self.default_product)
        product_args = product_parser.parse_known_args(argv)[0]
        self.product = PRODUCTS.get(product_args.product, PVE)
        short = self.product.short
        modes = CHECK_MODES[self.product]

        p = ArgumentParser(description=f"Check command for {self.product.name} via API")

        p.add_argument(
            "--version", help="Show version of check command", action="store_true", default=False
        )

        p.add_argument(
            "--product",
            choices=PRODUCTS,
            default=self.default_product,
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
            default=self.product.port,
            help=f"{short} api endpoint port (default: {self.product.port})",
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
            "-p", "--password", dest="api_password", help=f"{short} API user password"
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
            help=f"{short} API token (format: TOKEN_ID=TOKEN_SECRET)",
        )
        group.add_argument(
            "-T",
            "--api-token-file",
            dest="api_token_file",
            help=f"{short} API token contained in a file (format: TOKEN_ID=TOKEN_SECRET)",
        )

        api_opts.add_argument(
            "-k",
            "--insecure",
            dest="api_insecure",
            action="store_true",
            default=False,
            help="Don't verify HTTPS certificate",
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

        if self.product.default_node:
            node_help = f"default: {self.product.default_node}"
        else:
            optional_node = sorted({m.name for m in modes.values() if not m.needs_node})
            node_help = f"optional for {', '.join(optional_node)}"
        check_opts.add_argument(
            "-n",
            "--node",
            dest="node",
            default=self.product.default_node,
            help=f"Node to check ({node_help})",
        )

        check_opts.add_argument(
            "--name",
            dest="name",
            help=(
                "Name of datastore or ZFS pool"
                if self.product is PBS
                else "Name of storage, vm, or container"
            ),
        )

        if self.product is PVE:
            self._add_pve_options(check_opts)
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
            type=CheckThreshold.threshold_type,
            default={},
            help="Warning threshold for check value. "
            "Multiple thresholds with name:value,name:value",
        )
        check_opts.add_argument(
            "-c",
            "--critical",
            dest="threshold_critical",
            type=CheckThreshold.threshold_type,
            default={},
            help=(
                "Critical threshold for check value. "
                "Multiple thresholds with name:value,name:value"
            ),
        )
        check_opts.add_argument(
            "-M",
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
            choices=self.UNIT_SCALE.keys(),
            default="MiB",
            help="Unit which is used for performance data and other values",
        )

        options = p.parse_args(argv)

        if options.version:
            print(f"check_pve version {self.VERSION}")
            sys.exit(0)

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
            missing.append("--password, --api-password-file, --api-token or --api-token-file")
        if not options.mode and not options.check_setup:
            missing.append("--mode")

        if missing:
            p.error(f"The following arguments are required: {', '.join(missing)}")

        if options.check_setup:
            self.options = options
            return options

        mode = modes[options.mode]
        if mode.needs_node and not options.node:
            p.error(f"--mode {options.mode} requires node name (--node)")

        if mode.needs_guest and not (options.name or options.vmid):
            p.error(f"--mode {options.mode} requires either vm name (--name) or id (--vmid)")

        if mode.needs_name and not options.name:
            p.error(f"--mode {options.mode} requires storage name (--name)")

        for lower, comparator, expected in (
            (False, lambda w, c: w <= c, "greater"),
            (True, lambda w, c: w >= c, "lower"),
        ):
            warning, critical = (
                {k: v for k, v in thresholds.items() if mode.is_lower_limit(k) == lower}
                for thresholds in (options.threshold_warning, options.threshold_critical)
            )
            if not compare_thresholds(warning, critical, comparator):
                p.error(f"Critical value must be {expected} than warning value")

        self.options = options
        return options

    @staticmethod
    def vm_status_type(value: str) -> List[str]:
        """Get the list of statuses from the comma separated option value."""
        statuses = [status.strip().lower() for status in value.split(",")]
        if "" in statuses:
            raise argparse.ArgumentTypeError(f"empty status in '{value}'")

        return statuses

    @staticmethod
    def _add_pve_options(check_opts: "argparse._ArgumentGroup") -> None:
        """Add the options which only apply to modes of Proxmox VE."""
        check_opts.add_argument(
            "--vmid", dest="vmid", type=int, help="ID of virtual machine or container"
        )

        check_opts.add_argument(
            "--expected-vm-status",
            metavar="STATUS",
            type=CheckPVE.vm_status_type,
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
            help="Ignore not backed up VMs in backup check",
            default=False,
        )

        check_opts.add_argument(
            "--ignore-interface",
            dest="ignore_interfaces",
            action="append",
            metavar="NAME",
            help="Ignore network interface NAME in network status check",
            default=[],
        )

    def __init__(self) -> None:
        self.options = {}
        self.ticket = None
        self.perfdata = []
        self.check_result = CheckState.UNKNOWN
        self.check_message = ""

        self.__headers = {}
        self.__cookies = {}

        self.parse_args()

        if self.options.check_setup:
            self.output = self._setup_failed

        if self.options.api_insecure:
            # disable urllib3 warning about insecure requests
            requests.packages.urllib3.disable_warnings(category=InsecureRequestWarning)

        if self.options.api_token_file is not None:
            self.options.api_token = self.get_file_line(self.options.api_token_file)
        if self.options.api_password_file is not None:
            self.options.api_password = self.get_file_line(self.options.api_password_file)
        if self.options.api_password is not None:
            self.__cookies[f"{self.product.short}AuthCookie"] = self.get_ticket()
        elif self.options.api_token is not None:
            secret = self.options.api_token.replace("=", self.product.token_separator, 1)
            token = f"{self.options.api_user}!{secret}"
            self.__headers["Authorization"] = f"{self.product.short}APIToken={token}"


def main() -> None:
    """Run the check and report unexpected errors as UNKNOWN."""
    try:
        CheckPVE().check()
    except Exception as e:
        CheckPVE.output(CheckState.UNKNOWN, f"Unexpected error: {type(e).__name__}: {e}")


if __name__ == "__main__":
    main()
