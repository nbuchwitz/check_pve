# check_pve
Icinga check command for Proxmox VE and Proxmox Backup Server via API

![Linter](https://github.com/nbuchwitz/check_pve/actions/workflows/lint.yml/badge.svg)
![Tests](https://github.com/nbuchwitz/check_pve/actions/workflows/test.yml/badge.svg)

[![Python 3.9 CI support](https://img.shields.io/badge/Python-3.9-blue?logo=python)](https://github.com/nbuchwitz/check_pve/actions/workflows/test.yml)
[![Python 3.10 CI support](https://img.shields.io/badge/Python-3.10-blue?logo=python)](https://github.com/nbuchwitz/check_pve/actions/workflows/test.yml)
[![Python 3.11 CI support](https://img.shields.io/badge/Python-3.11-blue?logo=python)](https://github.com/nbuchwitz/check_pve/actions/workflows/test.yml)
[![Python 3.12 CI support](https://img.shields.io/badge/Python-3.12-blue?logo=python)](https://github.com/nbuchwitz/check_pve/actions/workflows/test.yml)
[![Python 3.13 CI support](https://img.shields.io/badge/Python-3.13-blue?logo=python)](https://github.com/nbuchwitz/check_pve/actions/workflows/test.yml)
[![Python 3.14 CI support](https://img.shields.io/badge/Python-3.14-blue?logo=python)](https://github.com/nbuchwitz/check_pve/actions/workflows/test.yml)
[![Python 3.15 CI support](https://img.shields.io/badge/Python-3.15-blue?logo=python)](https://github.com/nbuchwitz/check_pve/actions/workflows/test.yml)

## Check modes

| Mode | Checks | VE | Backup Server |
|------|--------|:--:|:-------------:|
| `backup` | Failed backups, on Proxmox VE also missed jobs and guests without backup schedule | ✓ | ✓ |
| `backup-age` | Age of the last backup of each guest and host |  | ✓ |
| `ceph-health` | Health of the Ceph cluster | ✓ |  |
| `certificate` | Expiry of the node certificates | ✓ |  |
| `cluster` | Quorum and offline nodes | ✓ |  |
| `cpu` | CPU usage | ✓ | ✓ |
| `datastore` | Availability and usage of datastores |  | ✓ |
| `disk-health` | SMART health and SSD lifetime | ✓ | ✓ |
| `io-wait` | IO wait | ✓ | ✓ |
| `jobs` | Garbage collection, prune, verify and sync jobs |  | ✓ |
| `memory` | Memory usage | ✓ | ✓ |
| `network-status` | Interfaces, bonds and bridges | ✓ |  |
| `qdevice` | Connection to the QDevice | ✓ |  |
| `replication` | Storage replication jobs | ✓ |  |
| `services` | State of the services | ✓ | ✓ |
| `snapshot-age` | Age of snapshots | ✓ |  |
| `storage` | Availability and usage of all storages or a single one | ✓ |  |
| `subscription` | Status and expiry of the subscription | ✓ | ✓ |
| `swap` | Swap usage | ✓ | ✓ |
| `task-queue` | Running and failed tasks | ✓ |  |
| `updates` | Pending updates | ✓ | ✓ |
| `version` | Minimum version | ✓ | ✓ |
| `vm` | Status and usage of all VMs and containers or a single one | ✓ |  |
| `vm-status` | Status of all VMs and containers or a single one | ✓ |  |
| `zfs-fragmentation` | Fragmentation of ZFS pools | ✓ | ✓ |
| `zfs-health` | Health of ZFS pools | ✓ | ✓ |

Use `check_pve.py` for Proxmox VE and `check_pve.py --product pbs` for Proxmox Backup Server. The `check_pbs.py` shortcut needs `check_pve.py` in the same directory.

## Setup

### Requirements

This check command supports **Python 3.9 through 3.15** and depends on the following modules:
 * requests
 * packaging

The test suite runs against each supported Python minor version in CI.

**Installation on Debian / Ubuntu**
```
apt install python3 python3-requests python3-packaging
```

**Installation on Rocky / Alma Linux 9**
```
yum install python3 python3-requests python3-packaging
```

**Installation on FreeBSD**
```
pkg install python3 py39-requests py39-packaging
```

**Installation from requirements file**
```
pip3 install -r requirements.txt
```

**Installation as Docker container**
```
docker build -t check_pve .
```
Start the container.
```
docker run -d --name check_pve --rm check_pve
```
The container includes the Python dependencies. Run checks with `docker exec`.
```
docker exec check_pve python check_pve.py ....rest of the default arguments listed below....
```

### Create an API user on Proxmox VE

Create a role named `Monitoring` and assign necessary privileges:

```
pveum roleadd Monitoring
pveum rolemod Monitoring --privs Sys.Audit,Datastore.Audit,VM.Audit
```

These basic privileges are sufficient for nearly all checks. Some checks need optional privileges:

| Privilege    | Only needed for                                      |
|--------------|------------------------------------------------------|
| `SDN.Audit`  | `network-status` to check bridges                    |
| `Pool.Audit` | `backup`, `vm` and `vm-status` with `--ignore-pools` |
| `Sys.Modify` | `updates` before pve-manager 9.2.31                  |

Add those you need to the role:

```
pveum rolemod Monitoring --append --privs SDN.Audit,Pool.Audit
```

Proxmox VE 9.0 removed `VM.Monitor`. Older versions may still require it.

Create the user `monitoring@pve`.

```
pveum useradd monitoring@pve --comment "The ICINGA 2 monitoring user"
```

#### Use token-based authorization (recommended)

Create an API token named `monitoring` for the user `monitoring` with backend `pve`:

```
pveum user token add monitoring@pve monitoring
```

Save the token secret now. You cannot retrieve it later.

Assign role `Monitoring` to token `monitoring` and the user `monitoring@pve`:

```
pveum acl modify / --roles Monitoring --user 'monitoring@pve'
pveum acl modify / --roles Monitoring --tokens 'monitoring@pve!monitoring'
```

You can now use the check command like this: `./check_pve.py -u monitoring@pve -t monitoring=abcdef12-3456-7890-abcd-deadbeef1234 ...`

#### Use password-based authorization

Set password for the user `monitoring`:

```
pveum passwd monitoring@pve
```

Assign the `Monitoring` role to the user `monitoring`:

```
pveum acl modify / --users monitoring@pve --roles Monitoring
```

For more information about the Proxmox VE privilege system, see the [documentation](https://pve.proxmox.com/pve-docs/pve-admin-guide.html#_strong_pveum_strong_proxmox_ve_user_manager).

### Create an API user on Proxmox Backup Server

Create a user and an API token named `monitoring` and assign the role `Audit` to both:

```
proxmox-backup-manager user create monitoring@pbs
proxmox-backup-manager user generate-token monitoring@pbs monitoring
proxmox-backup-manager acl update / Audit --auth-id 'monitoring@pbs'
proxmox-backup-manager acl update / Audit --auth-id 'monitoring@pbs!monitoring'
```

If you use sync jobs with a remote, also assign the role `RemoteAudit`. Without it, `jobs` cannot see them:

```
proxmox-backup-manager acl update /remote RemoteAudit --auth-id 'monitoring@pbs'
proxmox-backup-manager acl update /remote RemoteAudit --auth-id 'monitoring@pbs!monitoring'
```

### Test the setup

Test the connection, the login and the privileges:

```
./check_pve.py -u <API_USER> -t <API_TOKEN> -e <API_ENDPOINT> --check-setup
OK       Connected to pve.example.com
OK       Certificate is valid
OK       Logged in as monitoring@pve
OK       Proxmox VE 9.3.1
OK       Nodes: node1, node2

Basic privileges:
OK       Sys.Audit on /
OK       Datastore.Audit on /storage
OK       VM.Audit on /vms

Optional privileges:
OK       Pool.Audit on /pool
         only needed for vm, vm-status, backup with --ignore-pools
WARNING  SDN.Audit or SDN.Use on /sdn/zones/localnetwork is missing
         only needed for network-status to check bridges
...
```

For a Proxmox Backup Server, use `check_pbs.py`.

The output contains hints for errors and the commands to add missing privileges. The exit code is 1 if anything failed. Missing optional privileges are only a warning.

Privileges which are only granted for single guests or storages are not taken into account.

## Usage

### Icinga 2

The `icinga2` directory contains the check command and sample services.

The Icinga Director basket includes the command, service templates and service sets. If your base template has a different name, replace `Base Service` before importing the basket.

```
# Update the base service template
sed -i 's/Base Service/<YOUR_BASE_SERVICE_TEMPLATE>/' pve.json

# Import the basket
icingacli director basket restore --verbose < pve.json
```

Assign `Proxmox` to each PVE host and `Proxmox-Clusterwide` to one host per cluster. This lets you schedule downtime for a single host separately from cluster checks.

For PBS, use `Proxmox-Backup-Server`. Without Director, set `vars.pve_product = "pbs"` on the host as in `service.conf`. Icinga only needs `check_pve.py`.

Set `pve_thresholds_mb` to true to use `pve_unit` (default `MiB`) for memory and storage limits. The old spelling `pve_tresholds_mb` still works.

### CLI Usage

#### Proxmox VE

```
usage: check_pve.py [-h] [--version] [--product {pve,pbs}] [-e API_ENDPOINT] [--api-port API_PORT] [-u API_USER]
                    [-p API_PASSWORD | -P API_PASSWORD_FILE | -t API_TOKEN | -T API_TOKEN_FILE] [-k]
                    [-m {backup,ceph-health,certificate,cluster,cpu,disk-health,io-wait,io_wait,memory,network-status,qdevice,replication,services,snapshot-age,storage,subscription,swap,task-queue,updates,version,vm,vm-status,vm_status,zfs-fragmentation,zfs-health}]
                    [--check-setup] [-n NODE] [--name NAME] [--vmid VMID] [--expected-vm-status STATUS]
                    [--ignore-vmid VMID] [--ignore-vm-status] [--ignore-service NAME] [--ignore-disk DISK]
                    [--ignore-pools NAME] [--ignore-storage NAME] [--ignore-interface NAME] [--ignore-no-backup]
                    [-w THRESHOLD_WARNING] [-c THRESHOLD_CRITICAL] [-M] [-V MIN_VERSION]
                    [--unit {GB,MB,KB,GiB,MiB,KiB,B}]

Check command for Proxmox VE via API

options:
  -h, --help            show this help message and exit
  --version             Show version of check command
  --product {pve,pbs}   Proxmox VE (pve) or Proxmox Backup Server (pbs). The available modes and options depend on
                        it, see --product pbs --help (default: pve)

API Options:
  -e, -H, --api-endpoint API_ENDPOINT
                        PVE api endpoint hostname or IP address (no additional data like paths)
  --api-port API_PORT   PVE api endpoint port (default: 8006)
  -u, --username API_USER
                        PVE api user (e.g. icinga2@pve or icinga2@pam, depending on which backend you have chosen
                        in proxmox)
  -p, --password API_PASSWORD
                        PVE API user password
  -P, --password-file API_PASSWORD_FILE
                        PVE API user password in a file
  -t, --api-token API_TOKEN
                        PVE API token (format: TOKEN_ID=TOKEN_SECRET)
  -T, --api-token-file API_TOKEN_FILE
                        PVE API token contained in a file (format: TOKEN_ID=TOKEN_SECRET)
  -k, --insecure        Don't verify HTTPS certificate

Check Options:
  -m, --mode {backup,ceph-health,certificate,cluster,cpu,disk-health,io-wait,io_wait,memory,network-status,qdevice,replication,services,snapshot-age,storage,subscription,swap,task-queue,updates,version,vm,vm-status,vm_status,zfs-fragmentation,zfs-health}
                        Mode to use.
  --check-setup         Test connection, login and privileges of the API user and exit
  -n, --node NODE       Node to check (optional for backup, ceph-health, certificate, cluster, qdevice,
                        snapshot-age, task-queue, version, vm, vm-status)
  --name NAME           Name of storage, vm, or container
  --vmid VMID           ID of virtual machine or container
  --expected-vm-status STATUS
                        Expected VM status, e.g. running (default), stopped, paused or prelaunch. Separate several
                        accepted ones with a comma
  --ignore-vmid VMID    Ignore VM with vmid in checks
  --ignore-vm-status    Ignore VM status in checks
  --ignore-service NAME
                        Ignore service NAME in checks
  --ignore-disk DISK    Ignore disk DISK in health check. Accepts either the device name (e.g. 'sdb') or the
                        disk's serial number; matching is case-insensitive. Can be given multiple times.
  --ignore-pools NAME   Ignore VMs and containers in pool(s) NAME in checks
  --ignore-storage NAME
                        Ignore storage NAME if all storages are checked
  --ignore-interface NAME
                        Ignore network interface NAME in network status check
  -w, --warning THRESHOLD_WARNING
                        Warning threshold for check value. Multiple thresholds with name:value,name:value
  -c, --critical THRESHOLD_CRITICAL
                        Critical threshold for check value. Multiple thresholds with name:value,name:value
  -M, --absolute        Values are shown in the unit which is set with --unit (if available). Thresholds are also
                        treated in this unit
  -V, --min-version MIN_VERSION
                        The minimum PVE version to check for. Any version lower than this will return CRITICAL.
  --unit {GB,MB,KB,GiB,MiB,KiB,B}
                        Unit which is used for performance data and other values
```

#### Proxmox Backup Server

The default port is 8007 and `--node` is not needed. List all options with:

```
./check_pbs.py --help
```

## Check examples

### Proxmox VE

**Check cluster health**
```
./check_pve.py -u <API_USER> -t <API_TOKEN> -e <API_ENDPOINT> -m cluster
OK - Cluster 'proxmox1' is healthy|nodes_total=3;;;0; nodes_online=3;;;0;
```

**Check QDevice**

Only the connection of the node behind `<API_ENDPOINT>` is checked:
```
./check_pve.py -u <API_USER> -t <API_TOKEN> -e <API_ENDPOINT> -m qdevice
OK - QDevice is connected to 192.0.2.10:5403
```

**Check PVE version**
```
./check_pve.py -u <API_USER> -p <API_PASSWORD> -e <API_ENDPOINT> -m version -V 5.0.0
OK - Your PVE instance version '5.2' (0fcd7879) is up to date
```

**Check CPU load**
```
./check_pve.py -u <API_USER> -p <API_PASSWORD> -e <API_ENDPOINT> -m cpu -n node1
OK - CPU usage is 2.4 %|usage=2.4%;;;0;
```

**Check memory usage**
```
./check_pve.py -u <API_USER> -p <API_PASSWORD> -e <API_ENDPOINT> -m memory -n node1
OK - Memory usage is 37.44 %|usage=37.44%;;;0; used=96544.72MiB;;;0;257867.91
```

**Check for updates**

Without thresholds, a single pending update results in WARNING:
```
./check_pve.py -u <API_USER> -p <API_PASSWORD> -e <API_ENDPOINT> -m updates -n node1
WARNING - 6 pending updates

./check_pve.py -u <API_USER> -p <API_PASSWORD> -e <API_ENDPOINT> -m updates -n node1 -w 100 -c 250
OK - 6 pending updates
```

**Check disk-health**
```
./check_pve.py -u <API_USER> -p <API_PASSWORD> -e <API_ENDPOINT> -m disk-health -n node1
OK - All disks are healthy|wearout_sdb=96%;;;0; wearout_sdc=96%;;;0; wearout_sdd=96%;;;0; wearout_sde=96%;;;0;
```

With thresholds, the check also warns about worn SSDs. The values are the remaining lifetime in percent:
```
./check_pve.py -u <API_USER> -p <API_PASSWORD> -e <API_ENDPOINT> -m disk-health -n node1 -w 50 -c 30
WARNING - 1 of 2 disks have a low remaining lifetime:
- /dev/sdc with serial 'ABC123': 45 %
|wearout_sdb=96%;50.0:;30.0:;0; wearout_sdc=45%;50.0:;30.0:;0;
```

Set limits per disk with `-w wearout_sdb:40,wearout_sdc:60`.

**Check storage usage**

Check all storages of a node:
```
./check_pve.py -u <API_USER> -p <API_PASSWORD> -e <API_ENDPOINT> -m storage -n node1 -w 80 -c 90
WARNING - 1 of 2 storages have problems:
- local: 54.23 % used
- vms: 85.0 % used (WARNING)|usage_local=54.23%;80.0;90.0;0; used_local=128513.11MiB;;;0;236980.36 usage_vms=85.0%;80.0;90.0;0; used_vms=870400.0MiB;;;0;1024000.0
```

Use `-w usage_local:90` to set a limit for one storage or `--ignore-storage <NAME>` to skip it. Inactive storage is CRITICAL. If an active storage reports no capacity, the check shows `available` and omits usage metrics.

Check a single storage:
```
./check_pve.py -u <API_USER> -p <API_PASSWORD> -e <API_ENDPOINT> -m storage -n node1 --name local
OK - Usage of storage 'local' is 54.23 %|usage=54.23%;;;0; used=128513.11MiB;;;0;236980.36

./check_pve.py -u <API_USER> -p <API_PASSWORD> -e <API_ENDPOINT> -m storage -n node1 --name vms-disx
CRITICAL - Storage 'vms-disx' doesn't exist on node 'node1'

./check_pve.py -u <API_USER> -p <API_PASSWORD> -e <API_ENDPOINT> -m storage -n node1 --name pbs-disk
CRITICAL - Storage 'pbs-disk' is inactive on node 'node1'
```

**Check subscription status**
```
./check_pve.py -u <API_USER> -p <API_PASSWORD> -e <API_ENDPOINT> -m subscription -n node1 -w 50 -c 10
OK - Community is valid until 2028-01-09
```

**Check VMs and containers**

Check all guests of the cluster, or only those of one node with `--node`:
```
./check_pve.py -u <API_USER> -p <API_PASSWORD> -e <API_ENDPOINT> -m vm -n node1 -w memory:80 -c memory:90
CRITICAL - 2 of 4 guests have problems, 2 running, 2 stopped:
- mail (105): stopped, but starts at boot (CRITICAL)
- web (101): running, CPU 3.1 %, memory 85.2 % (WARNING)
- db (104): running, CPU 12.0 %, memory 71.5 %
- test (110): stopped|cpu_101=3.1%;;;0; memory_101=85.2%;80.0;90.0;0; cpu_104=12.0%;;;0; memory_104=71.5%;80.0;90.0;0;
```

By default, a stopped guest is CRITICAL if "Start at boot" is set. Use `--expected-vm-status running` to require all guests to run.

Set limits per guest with `-w memory_101:90`. Exclude guests with `--ignore-vmid <VMID>` or `--ignore-pools <NAME>`.

Select a guest by `--name` or `--vmid`. If several guests share a name, `vm` and `vm-status` return UNKNOWN. Use the VMID to select one.
```
./check_pve.py -u <API_USER> -p <API_PASSWORD> -e <API_ENDPOINT> -m vm --name test-vm
OK - VM 'test-vm' is running on node 'node1'|cpu=1.85%;;;0; memory=8.33%;;;0;
```

The same command accepts a container name. Only containers report disk usage.
```
./check_pve.py -u <API_USER> -p <API_PASSWORD> -e <API_ENDPOINT> -m vm --name test-lxc
OK - LXC 'test-lxc' is running on node 'node1'|cpu=0.11%;;;0; memory=13.99%;;;0; disk=5.0%;;;0;
```

With memory thresholds:
```
./check_pve.py -u <API_USER> -p <API_PASSWORD> -e <API_ENDPOINT> -m vm --name test-vm -w memory:50 -c memory:80
OK - VM 'test-vm' is running on node 'node1'|cpu=1.85%;;;0; memory=40.33%;50.0;80.0;0;
```

For a single guest, `--node` warns if the guest runs elsewhere.
```
./check_pve.py -u <API_USER> -p <API_PASSWORD> -e <API_ENDPOINT> -m vm -n node1 --name test-vm
OK - VM 'test-vm' is running on node 'node1'|cpu=1.85%;;;0; memory=8.33%;;;0;

./check_pve.py -u <API_USER> -p <API_PASSWORD> -e <API_ENDPOINT> -m vm -n node1 --name test-vm
WARNING - VM 'test-vm' is running, but located on node 'node2' instead of 'node1'|cpu=1.85%;;;0; memory=8.33%;;;0;
```

Use `--ignore-vm-status` to check usage alone.
```
./check_pve.py -u <API_USER> -p <API_PASSWORD> -e <API_ENDPOINT> -m vm --name test-vm --ignore-vm-status
OK - VM 'test-vm' is stopped (expected: running)
```

Specify the expected VM status:
```
./check_pve.py -u <API_USER> -p <API_PASSWORD> -e <API_ENDPOINT> -m vm --name test-vm --expected-vm-status stopped
OK - VM 'test-vm' is stopped on node 'node1'
```

Proxmox VE sets the status of a stopped VM to `prelaunch` during a backup. Accept both with `--expected-vm-status stopped,prelaunch`.

For host checks, `vm-status` accepts the same guest options as `vm` and skips usage metrics.

**Check swap usage**
```
./check_pve.py -u <API_USER> -p <API_PASSWORD> -e <API_ENDPOINT> -m swap -n pve
OK - Swap usage is 0.0 %|usage=0.0%;;;0; used=0.0MiB;;;0;8192.0
```

**Check storage replication status**
```
./check_pve.py -u <API_USER> -p <API_PASSWORD> -e <API_ENDPOINT> -m replication -n node1
OK - No failed replication jobs on node1
```

**Check Ceph cluster health**
```
./check_pve.py -u <API_USER> -p <API_PASSWORD> -e <API_ENDPOINT> -m ceph-health
WARNING - Ceph Cluster is in warning state
- nobackfill,norebalance,norecover flag(s) set
```

**Check ZFS pool health**
```
./check_pve.py -u <API_USER> -p <API_PASSWORD> -e <API_ENDPOINT> -m zfs-health -n pve
OK - All ZFS pools are healthy
```

Check for specific pool:
```
./check_pve.py -u <API_USER> -p <API_PASSWORD> -e <API_ENDPOINT> -m zfs-health -n pve --name rpool
OK - ZFS pool 'rpool' is healthy
- rpool: Some supported and requested features are not enabled on the pool. The pool can still be used, but some features are unavailable.
```

The status text is only informational and does not change the result.

A pool which is not online is CRITICAL. An online pool with data errors is a WARNING.

**Check ZFS pool fragmentation**
```
./check_pve.py -u <API_USER> -p <API_PASSWORD> -e <API_ENDPOINT> -m zfs-fragmentation -n pve -w 40 -c 60
CRITICAL - 2 of 2 ZFS pools are above fragmentation thresholds:
- rpool (71 %) is CRITICAL
- diskpool (50 %) is WARNING|fragmentation_diskpool=50%;40.0;60.0;0; fragmentation_rpool=71%;40.0;60.0;0;
```

Check for specific pool:
```
./check_pve.py -u <API_USER> -p <API_PASSWORD> -e <API_ENDPOINT> -m zfs-fragmentation -n pve --name diskpool -w 40 -c 60
WARNING - Fragmentation of ZFS pool 'diskpool' is above thresholds: 50 %|fragmentation=50%;40.0;60.0;0;
```

**Check VZDump Backups**

By default, `backup` checks the last 24 hours of task history on all nodes.

```
./check_pve.py -u <API_USER> -p <API_PASSWORD> -e <API_ENDPOINT> -m backup
CRITICAL - 8 backup tasks successful, 1 backup tasks failed within the last 86400.0s
- Guest 103 on node 'node1' at 2026-12-26 21:00: unable to find VM '103'
```

The check lists the reasons for the last 10 failures.

Use `-n` to check tasks and unscheduled guests on one node. Set the task history window in seconds with `-c`.

```
./check_pve.py -u <API_USER> -p <API_PASSWORD> -e <API_ENDPOINT> -m backup -n pve -c 604800
OK - 14 backup tasks successful, 0 backup tasks failed within the last 604800.0s
```

Exclude a guest from the schedule check with `--ignore-vmid`. Failed tasks still count.
```
./check_pve.py -u <API_USER> -p <API_PASSWORD> -e <API_ENDPOINT> -m backup --ignore-vmid 123
```

The check warns if no backup started since the last planned run of a job. Jobs for all guests are checked on each node. Jobs for selected guests or a pool need a backup on any node and are skipped with `--node`. Any other backup, including a manual one, hides a missed job. New and changed jobs can cause a warning until their next run.

Use `--ignore-no-backup` to skip the check for unscheduled guests and missed jobs.
```
./check_pve.py -u <API_USER> -p <API_PASSWORD> -e <API_ENDPOINT> -m backup --ignore-no-backup
```

**Check snapshot age**
Set snapshot age limits in seconds. By default, the check covers all nodes.
```
./check_pve.py -u <API_USER> -p <API_PASSWORD> -e <API_ENDPOINT> -m snapshot-age -w 43200 -c 86400
```
You can filter by a specific node:
```
./check_pve.py -u <API_USER> -p <API_PASSWORD> -e <API_ENDPOINT> -m snapshot-age -n pve -w 43200 -c 86400
```
Or by VM/Container:
```
./check_pve.py -u <API_USER> -p <API_PASSWORD> -e <API_ENDPOINT> -m snapshot-age --name test-vm -w 43200 -c 86400
```
Or both:
```
./check_pve.py -u <API_USER> -p <API_PASSWORD> -e <API_ENDPOINT> -m snapshot-age -n pve --name test-vm -w 43200 -c 86400
```
You can also filter by VM/Container ID:
```
./check_pve.py -u <API_USER> -p <API_PASSWORD> -e <API_ENDPOINT> -m snapshot-age -n pve --vmid 123 -w 43200 -c 86400
```

**Check network interface status**

The API reports whether an interface is enabled. The check cannot detect a pulled cable or failed LACP negotiation. Selecting an unsupported interface type with `--name` returns UNKNOWN.

Check all network interfaces on a node:
```
./check_pve.py -u <API_USER> -p <API_PASSWORD> -e <API_ENDPOINT> -m network-status -n node1
OK - All network interfaces on node 'node1' are healthy
```

Ports which are not configured to start and not used by a bridge or bond are skipped, unless selected with `--name`.

Check specific interface (e.g., bond):
```
./check_pve.py -u <API_USER> -p <API_PASSWORD> -e <API_ENDPOINT> -m network-status -n node1 --name bond0
OK - Network interface 'bond0' is healthy
```

Degraded bond example (one member down):
```
./check_pve.py -u <API_USER> -p <API_PASSWORD> -e <API_ENDPOINT> -m network-status -n node1 --name bond0
WARNING - Bond 'bond0' degraded: 1/2 members active (mode: 802.3ad)
```

Ignore specific interfaces:
```
./check_pve.py -u <API_USER> -p <API_PASSWORD> -e <API_ENDPOINT> -m network-status -n node1 --ignore-interface vmbr1
OK - All network interfaces on node 'node1' are healthy
```

**Check task queue**

Check cluster-wide task queue:
```
./check_pve.py -u <API_USER> -p <API_PASSWORD> -e <API_ENDPOINT> -m task-queue
OK - Cluster: 2 tasks running (1 backup, 1 qmigrate)|running_tasks=2;;;0; failed_tasks=0;0;;0;
```

Use `-n` to check one node. Both `task-queue` and `snapshot-age` return UNKNOWN for a missing node.
```
./check_pve.py -u <API_USER> -p <API_PASSWORD> -e <API_ENDPOINT> -m task-queue -n node1
OK - Node 'node1': 1 tasks running (1 backup)|running_tasks=1;;;0; failed_tasks=0;0;;0;
```

By default, a single failed task results in WARNING. Set limits for running and failed tasks with `-w` and `-c`:
```
./check_pve.py -u <API_USER> -p <API_PASSWORD> -e <API_ENDPOINT> -m task-queue -w running_tasks:5,failed_tasks:3 -c running_tasks:10,failed_tasks:5
WARNING - Cluster: 6 tasks running (3 backup, 2 qmigrate, 1 qmrestore)|running_tasks=6;5.0;10.0;0; failed_tasks=0;3.0;5.0;0;
```

By default, only the last 25 tasks of each node are checked. Check all tasks started within the last hour:
```
./check_pve.py -u <API_USER> -p <API_PASSWORD> -e <API_ENDPOINT> -m task-queue -c delta:3600
OK - Cluster: 0 tasks running within the last 3600.0s|running_tasks=0;;;0; failed_tasks=0;0;;0;
```

**Check SSL certificates**

Check all cluster node certificates (checks pveproxy-ssl.pem if present, otherwise pve-ssl.pem):
```
./check_pve.py -u <API_USER> -p <API_PASSWORD> -e <API_ENDPOINT> -m certificate
OK - All certificates on 3 node(s) are valid|days_left=180;30:;7:;0;
```

Check specific node certificate:
```
./check_pve.py -u <API_USER> -p <API_PASSWORD> -e <API_ENDPOINT> -m certificate -n node1
OK - Certificate on node 'node1' is valid|days_left=180;30:;7:;0;
```

With custom thresholds (default: warning=30 days, critical=7 days):
```
./check_pve.py -u <API_USER> -p <API_PASSWORD> -e <API_ENDPOINT> -m certificate -w 60 -c 14
WARNING - 1 certificate(s) expiring soon: node1/pveproxy-ssl.pem expires in 45 days|days_left=45;60.0:;14.0:;0;
```

### Proxmox Backup Server

The modes which support both products work as shown above, but with `check_pbs.py` and without `--node`:

```
./check_pbs.py -u <API_USER> -t <API_TOKEN> -e <API_ENDPOINT> -m memory
OK - Memory usage is 25.0 %|usage=25.0%;;;0; used=4096.0MiB;;;0;16384.0
```

**Check datastores**

Check availability and usage of datastores:
```
./check_pbs.py -u <API_USER> -t <API_TOKEN> -e <API_ENDPOINT> -m datastore -w usage:80,days_left:30 -c usage:90,days_left:7
WARNING - 1 of 2 datastores have problems:
- store1: 53.74 % used
- store2: 71.2 % used, estimated to be full in 21 days (WARNING)|usage_store1=53.74%;80.0;90.0;0; usage_store2=71.2%;80.0;90.0;0; days_left_store2=21;30.0:;7.0:;0;
```

`days_left` is based on the usage of the last month and missing if the usage does not grow. Set limits per datastore with `-w usage_store1:90`.

For S3 datastores, only the usage of the local cache is shown and the limits do not apply.

A datastore in maintenance mode is a WARNING, one which is not mounted is CRITICAL. Exclude removable datastores with `--ignore-datastore <NAME>`.

**Check jobs**

Check the last run of all garbage collection, prune, verify and sync jobs:
```
./check_pbs.py -u <API_USER> -t <API_TOKEN> -e <API_ENDPOINT> -m jobs
CRITICAL - The last run of 1 of 4 jobs failed:
- Verify (store1, v-1cd58ab4-526e): verification failed - please check the log for details|failed_jobs=1;;;0;4
```

The alert remains until the job succeeds. Interrupted jobs with the state `unknown` are only a WARNING.

**Check backup tasks**

PBS checks the last 24 hours by default. Set a different window in seconds with `-c`. Both PVE and PBS reject `-w` in `backup` mode.
```
./check_pbs.py -u <API_USER> -t <API_TOKEN> -e <API_ENDPOINT> -m backup
OK - 12 backup tasks successful, 0 backup tasks failed within the last 86400.0s
```

If no tasks match `--name`, the check verifies that the datastore exists. An unknown datastore returns UNKNOWN. Use `backup-age` to catch missed runs.

**Check backup age**

Check the last backup of each guest and host in all namespaces (thresholds are specified in seconds):
```
./check_pbs.py -u <API_USER> -t <API_TOKEN> -e <API_ENDPOINT> -m backup-age -w 172800 -c 604800
WARNING - 1 of 12 last backups are too old:
- store1:vm/122: 3.1 days (WARNING)|oldest_backup=267840s;172800.0;604800.0;0;
```

Every `backup-age` scan stops issuing requests after 45 seconds, even if all requests succeed and Icinga allows more time. The check marks skipped locations with `time limit` and reports the results collected so far.

If a datastore times out, the check moves on to the next one and limits each subsequent request to five seconds or the remaining scan time, whichever is shorter.

PBS keeps backups of deleted guests. Exclude them with `--ignore-group vm/122`. PBS cannot report guests it has never backed up.

The modes `datastore`, `jobs`, `backup` and `backup-age` check all datastores. Use `--name` or `--ignore-datastore` to select them.

## FAQ

### Individual thresholds per metric

For `vm`, a single limit applies to all usage metrics. To set separate limits, use `name:value,name:value,...`. Give each metric once per option and use finite numbers.

```
./check_pve.py -u <API_USER> -p <API_PASSWORD> -e <API_ENDPOINT> -m vm --name test-vm -w memory:50 -c cpu:50,memory:80
OK - VM 'test-vm' is running on node 'node1'|cpu=1.85%;;50.0;0; memory=40.33%;50.0;80.0;0;
```

An unknown metric returns UNKNOWN and lists the available metrics.

### Could not connect to PVE API: Failed to resolve hostname

Verify that your DNS server can resolve the Proxmox hostname.

### Could not connect to PVE API: Proxy connection failed

Check HTTP_PROXY and HTTPS_PROXY. The proxy may block connections to port 8006.

## Contributors

Thanks to everyone who contributes to `check_pve`: https://github.com/nbuchwitz/check_pve/graphs/contributors.
