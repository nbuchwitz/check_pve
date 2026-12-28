# check_pve

Icinga check command for Proxmox VE and Proxmox Backup Server via API

[![Linter](https://github.com/nbuchwitz/check_pve/actions/workflows/lint.yml/badge.svg)](https://github.com/nbuchwitz/check_pve/actions/workflows/lint.yml)
[![Tests](https://github.com/nbuchwitz/check_pve/actions/workflows/test.yml/badge.svg)](https://github.com/nbuchwitz/check_pve/actions/workflows/test.yml)
![Python 3.9 to 3.15](https://img.shields.io/badge/Python-3.9_to_3.15-blue?logo=python)

- [Quick start](#quick-start)
- [Check modes](#check-modes)
- [Installation](#installation)
- [API user](#api-user): [Proxmox VE](#proxmox-ve), [Proxmox Backup Server](#proxmox-backup-server)
- [Icinga 2](#icinga-2)
- [Command line](#command-line): [options](#common-options), [thresholds](#thresholds)
- [Checks in detail](#checks-in-detail): [cluster](#cluster), [nodes](#nodes), [storage and disks](#storage-and-disks), [guests](#guests), [backups and snapshots](#backups-and-snapshots)
- [Troubleshooting](#troubleshooting)

## Quick start

1. [Install](#installation) the check command on your monitoring host.
2. Create an [API user](#api-user) with a token and store it in a [file](#token-file).
3. Test the connection, the login and the privileges:
   ```
   ./check_pve.py -e <API_ENDPOINT> -u monitoring@pve -T <TOKEN_FILE> --check-setup
   ```
4. Run your first check:
   ```
   ./check_pve.py -e <API_ENDPOINT> -u monitoring@pve -T <TOKEN_FILE> -m cluster
   OK - Cluster 'proxmox1' is healthy|nodes_total=3;;;0; nodes_online=3;;;0;
   ```
5. Add the checks to [Icinga 2](#icinga-2).

For a Proxmox Backup Server, use `check_pbs.py` instead:

```
./check_pbs.py -e <API_ENDPOINT> -u monitoring@pbs -T <TOKEN_FILE> -m memory
OK - Memory usage is 25.0 %|usage=25.0%;;;0; used=4096.0MiB;;;0;16384.0
```

It is a shortcut for `check_pve.py --product pbs` and needs `check_pve.py` in the same directory.

## Check modes

| Mode | Checks | VE | Backup Server |
|------|--------|:--:|:-------------:|
| [`backup`](#backup) | Failed backups, on Proxmox VE also missed jobs and guests without backup schedule | ✓ | ✓ |
| [`backup-age`](#backup-age) | Age of the last backup of each guest and host |  | ✓ |
| [`ceph-health`](#ceph-health) | Health of the Ceph cluster | ✓ |  |
| [`certificate`](#certificate) | Expiry of the node certificates | ✓ |  |
| [`cluster`](#cluster-1) | Quorum and offline nodes | ✓ |  |
| [`cpu`](#cpu-memory-swap-io-wait) | CPU usage | ✓ | ✓ |
| [`datastore`](#datastore) | Availability and usage of datastores |  | ✓ |
| [`disk-health`](#disk-health) | SMART health and SSD lifetime | ✓ | ✓ |
| [`io-wait`](#cpu-memory-swap-io-wait) | IO wait | ✓ | ✓ |
| [`jobs`](#jobs) | Garbage collection, prune, verify and sync jobs |  | ✓ |
| [`memory`](#cpu-memory-swap-io-wait) | Memory usage | ✓ | ✓ |
| [`network-status`](#network-status) | Interfaces, bonds and bridges | ✓ |  |
| [`qdevice`](#qdevice) | Connection to the QDevice | ✓ |  |
| [`replication`](#replication) | Storage replication jobs | ✓ |  |
| [`services`](#services) | State of the services | ✓ | ✓ |
| [`snapshot-age`](#snapshot-age) | Age of snapshots | ✓ |  |
| [`storage`](#storage) | Availability and usage of all storages or a single one | ✓ |  |
| [`subscription`](#subscription) | Status and expiry of the subscription | ✓ | ✓ |
| [`swap`](#cpu-memory-swap-io-wait) | Swap usage | ✓ | ✓ |
| [`task-queue`](#task-queue) | Running and failed tasks | ✓ |  |
| [`updates`](#updates) | Pending updates | ✓ | ✓ |
| [`version`](#version) | Minimum version | ✓ | ✓ |
| [`vm`](#vm-and-vm-status) | Status and usage of all VMs and containers or a single one | ✓ |  |
| [`vm-status`](#vm-and-vm-status) | Status of all VMs and containers or a single one | ✓ |  |
| [`zfs-fragmentation`](#zfs-fragmentation) | Fragmentation of ZFS pools | ✓ | ✓ |
| [`zfs-health`](#zfs-health) | Health of ZFS pools | ✓ | ✓ |

## Installation

The check command supports **Python 3.9 through 3.15** and needs the modules `requests` and `packaging`.

### Packages

Each [release](https://github.com/nbuchwitz/check_pve/releases) since 2.1.0 provides packages for Debian/Ubuntu and RHEL and its open source derivatives.

Install the latest one on Debian 12, Ubuntu 22.04 and newer:

```
url=$(wget -qO- https://api.github.com/repos/nbuchwitz/check_pve/releases/latest | grep -o 'https://[^"]*_all\.deb')
file=${url##*/}
wget -O "$file" "$url" && apt install "./$file"
```

On RHEL 9, Rocky Linux 9, AlmaLinux 9 and newer:

```
dnf install $(curl -s https://api.github.com/repos/nbuchwitz/check_pve/releases/latest | grep -o 'https://[^"]*\.noarch\.rpm')
```

The packages install the check plugin into `/usr/lib/nagios/plugins`, or `/usr/lib64/nagios/plugins` on RHEL and its derivatives. The [Icinga 2](#icinga-2) examples are installed into `/usr/share/doc/check-pve/icinga2`.

The packages have GitHub build attestations. To verify one before the installation, download it from the release and use the [GitHub CLI](https://cli.github.com):

```
gh attestation verify <PACKAGE> --repo nbuchwitz/check_pve
```

### Manual installation

Copy `check_pve.py` to the plugin directory and install the Python modules:

| System | Command |
|--------|---------|
| Debian, Ubuntu | `apt install python3 python3-requests python3-packaging` |
| Rocky Linux 9, AlmaLinux 9 | `yum install python3 python3-requests python3-packaging` |
| FreeBSD | `pkg install python3 py39-requests py39-packaging` |
| Others | `pip3 install -r requirements.txt` |

### Docker

Build and start the container, then run the checks in it:

```
docker build -t check_pve .
docker run -d --name check_pve --rm check_pve
docker exec check_pve python check_pve.py <OPTIONS>
```

## API user

### Proxmox VE

1. Create the role `Monitoring` with the privileges for nearly all checks:
   ```
   pveum roleadd Monitoring
   pveum rolemod Monitoring --privs Sys.Audit,Datastore.Audit,VM.Audit
   ```
2. Create the user:
   ```
   pveum useradd monitoring@pve --comment "The ICINGA 2 monitoring user"
   ```
3. Create an API token and save the secret, you cannot retrieve it later:
   ```
   pveum user token add monitoring@pve monitoring
   ```
4. Assign the role to the user and the token:
   ```
   pveum acl modify / --roles Monitoring --users 'monitoring@pve'
   pveum acl modify / --roles Monitoring --tokens 'monitoring@pve!monitoring'
   ```

Store the token in a [file](#token-file) and log in with `-u monitoring@pve -T <TOKEN_FILE>`.

To use a password instead of a token, set it with `pveum passwd monitoring@pve`, assign the role only to the user and log in with `-u monitoring@pve -P <PASSWORD_FILE>`.

#### Optional privileges

| Privilege    | Only needed for                                      |
|--------------|------------------------------------------------------|
| `SDN.Audit`  | `network-status` to check bridges                    |
| `Pool.Audit` | `backup`, `vm` and `vm-status` with `--ignore-pools` |
| `Sys.Modify` | `updates` before pve-manager 9.2.31                  |

Add those you need to the role:

```
pveum rolemod Monitoring --append --privs SDN.Audit,Pool.Audit
```

Versions before Proxmox VE 9.0 may also require `VM.Monitor`, which was removed in 9.0.

See the [Proxmox VE documentation](https://pve.proxmox.com/pve-docs/pve-admin-guide.html#_strong_pveum_strong_proxmox_ve_user_manager) for more about users and privileges.

### Proxmox Backup Server

Create a user and an API token and assign the role `Audit` to both:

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

### Token file

A token file is the preferred way to log in. Only the user of your monitoring system should be able to read it, for example `nagios` on Debian or `icinga` on RHEL:

```
install -m 0600 -o nagios /dev/null /etc/icinga2/pve-token
vi /etc/icinga2/pve-token
```

The file contains the token as `monitoring=<SECRET>`. For a password, use `-P` with a file in the same way.

Consider `-t` and `-p` deprecated for security reasons. They expose the secret in the process list and in the command line which Icinga records.

### API certificate

If your monitoring host does not trust the certificate, copy one of these files to it and set the copy with `--ca-file`:

- Proxmox VE: `/etc/pve/pve-root-ca.pem`
- Proxmox Backup Server with a self-signed certificate: `/etc/proxmox-backup/proxy.pem`

The certificate has to contain the name or IP address you use as API endpoint.

The error `CA cert does not include key usage extension` comes from an old Proxmox VE CA, which Python 3.13 and newer can reject. Update pve-cluster to 9.1.8 or newer, run `pvecm updatecerts` and copy the CA again.

With `--insecure`, an attacker in the network can read the credentials.

### Test the setup

`--check-setup` tests the connection, the login and the privileges. For problems it shows hints and the commands to add missing privileges:

```
./check_pve.py -e <API_ENDPOINT> -u <API_USER> -T <TOKEN_FILE> --check-setup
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

The exit code is 1 if anything failed. Missing optional privileges are only a warning. Privileges for single guests or storages do not count.

## Icinga 2

The `icinga2` directory contains the check command (`command.conf`), sample services (`service.conf`) and a basket for the Icinga Director (`pve.json`). Icinga only needs `check_pve.py`, also for Proxmox Backup Server.

Set `pve_thresholds_mb` to true to use `pve_unit` (default `MiB`) for memory and storage limits. The old spelling `pve_tresholds_mb` still works.

### Director

The basket includes the command, service templates and service sets. If your base template is not called `Base Service`, replace the name before the import:

```
sed -i 's/Base Service/<YOUR_BASE_SERVICE_TEMPLATE>/' pve.json
icingacli director basket restore --verbose < pve.json
```

| Service set | Assign to |
|-------------|-----------|
| `Proxmox` | Each Proxmox VE host |
| `Proxmox-Clusterwide` | One host per cluster |
| `Proxmox-Backup-Server` | Each Proxmox Backup Server |

This way, you can schedule a downtime for a single host without the cluster checks.

### Without Director

For a Proxmox Backup Server, set `vars.pve_product = "pbs"` on the host as in `service.conf`.

## Command line

### Common options

| Option | Description |
|--------|-------------|
| `-e`, `--api-endpoint` | Hostname or IP address of the API |
| `--api-port` | Port of the API (default: 8006, Proxmox Backup Server: 8007) |
| `-u`, `--username` | API user with its realm, for example `monitoring@pve` |
| `-T`, `--api-token-file` | [File](#token-file) with the API token as `TOKEN_ID=TOKEN_SECRET` (preferred) |
| `-P`, `--password-file` | File with the password |
| `-t`, `--api-token` | API token (deprecated, use `-T`) |
| `-p`, `--password` | Password (deprecated, use `-P`) |
| `--ca-file` | File with the CA of the [certificate](#api-certificate) |
| `-k`, `--insecure` | Do not verify the certificate |
| `--follow-redirects` | Follow redirects to other HTTPS addresses, which also receive the credentials |
| `-m`, `--mode` | [Check mode](#check-modes) |
| `-n`, `--node` | Node to check, not needed for Proxmox Backup Server |
| `-w`, `--warning` | Limit for WARNING, see [thresholds](#thresholds) |
| `-c`, `--critical` | Limit for CRITICAL |
| `-M`, `--absolute` | Show and limit usage in the unit of `--unit` instead of percent |
| `--unit` | Unit for sizes: `B`, `KB`, `MB`, `GB`, `KiB`, `MiB` (default) or `GiB` |

List all options with `./check_pve.py --help` or `./check_pbs.py --help`.

### Thresholds

A single value such as `-w 80 -c 90` applies to all usage metrics of a check. Set separate limits with `name:value,name:value,...`:

```
./check_pve.py ... -m vm --name test-vm -w memory:50 -c cpu:50,memory:80
OK - VM 'test-vm' is running on node 'node1'|cpu=1.85%;;50.0;0; memory=40.33%;50.0;80.0;0;
```

- The names are usually those in the performance data. The exceptions are `age` for `backup-age` and `fragmentation_<pool>` for `zfs-fragmentation`, also with `--name`. A name which does not accept limits returns UNKNOWN and lists the available ones.
- Checks for several objects accept limits for one of them, for example `-w usage_local:90` or `-w memory_101:90`.
- Limits for the remaining time or lifetime are lower limits. `-m certificate -w 60` warns below 60 days.
- Give each metric once per option and use finite numbers.

## Checks in detail

The examples leave out the connection options `-e`, `-u` and `-T`. Modes which support both products work the same with `check_pbs.py`, but without `--node`:

```
./check_pbs.py ... -m memory
OK - Memory usage is 25.0 %|usage=25.0%;;;0; used=4096.0MiB;;;0;16384.0
```

### Cluster

#### `cluster`

```
./check_pve.py ... -m cluster
OK - Cluster 'proxmox1' is healthy|nodes_total=3;;;0; nodes_online=3;;;0;
```

#### `qdevice`

Only the connection of the node behind `<API_ENDPOINT>` is checked.

```
./check_pve.py ... -m qdevice
OK - QDevice is connected to 192.0.2.10:5403
```

#### `ceph-health`

```
./check_pve.py ... -m ceph-health
WARNING - Ceph Cluster is in warning state
- nobackfill,norebalance,norecover flag(s) set
```

#### `certificate`

Checks the certificates of all nodes, or of one node with `--node`. This is `pveproxy-ssl.pem` if present, otherwise `pve-ssl.pem`. The default limits are 30 days for WARNING and 7 days for CRITICAL.

```
./check_pve.py ... -m certificate
OK - All certificates on 3 node(s) are valid|days_left=180;30:;7:;0;

./check_pve.py ... -m certificate -w 60 -c 14
WARNING - 1 certificate(s) expiring soon: node1/pveproxy-ssl.pem expires in 45 days|days_left=45;60.0:;14.0:;0;
```

#### `task-queue`

Checks the tasks of the whole cluster, or of one node with `--node`. By default, a single failed task results in WARNING. Set limits for running and failed tasks with `-w` and `-c`.

```
./check_pve.py ... -m task-queue
OK - Cluster: 2 tasks running (1 backup, 1 qmigrate)|running_tasks=2;;;0; failed_tasks=0;0;;0;

./check_pve.py ... -m task-queue -w running_tasks:5,failed_tasks:3 -c running_tasks:10,failed_tasks:5
WARNING - Cluster: 6 tasks running (3 backup, 2 qmigrate, 1 qmrestore)|running_tasks=6;5.0;10.0;0; failed_tasks=0;3.0;5.0;0;
```

Only the last 25 tasks of each node are checked. Set a time frame in seconds to check all tasks started within it:

```
./check_pve.py ... -m task-queue -c delta:3600
OK - Cluster: 0 tasks running within the last 3600.0s|running_tasks=0;;;0; failed_tasks=0;0;;0;
```

### Nodes

#### `cpu`, `memory`, `swap`, `io-wait`

```
./check_pve.py ... -m cpu -n node1
OK - CPU usage is 2.4 %|usage=2.4%;;;0;

./check_pve.py ... -m memory -n node1
OK - Memory usage is 37.44 %|usage=37.44%;;;0; used=96544.72MiB;;;0;257867.91

./check_pve.py ... -m swap -n node1
OK - Swap usage is 0.0 %|usage=0.0%;;;0; used=0.0MiB;;;0;8192.0
```

#### `services`

A service which should run but does not is CRITICAL. Skip one with `--ignore-service <NAME>`.

```
./check_pve.py ... -m services -n node1
OK - All services are running
```

#### `updates`

Without thresholds, a single pending update results in WARNING.

```
./check_pve.py ... -m updates -n node1
WARNING - 6 pending updates

./check_pve.py ... -m updates -n node1 -w 100 -c 250
OK - 6 pending updates
```

#### `subscription`

The limits are the remaining days.

```
./check_pve.py ... -m subscription -n node1 -w 50 -c 10
OK - Community is valid until 2028-01-09
```

#### `version`

An older version than the one given with `-V` is CRITICAL.

```
./check_pve.py ... -m version -V 5.0.0
OK - Your PVE instance version '5.2' (0fcd7879) is up to date
```

#### `network-status`

Checks all interfaces of a node, or a single one with `--name`. Skip interfaces with `--ignore-interface <NAME>`.

```
./check_pve.py ... -m network-status -n node1
OK - All network interfaces on node 'node1' are healthy

./check_pve.py ... -m network-status -n node1 --name bond0
WARNING - Bond 'bond0' degraded: 1/2 members active (mode: 802.3ad)
```

- The check cannot detect a pulled cable or failed LACP negotiation, because the API only reports whether an interface is enabled.
- Ports which are not configured to start and not used by a bridge or bond are skipped, unless selected with `--name`.
- Selecting an unsupported interface type returns UNKNOWN.

### Storage and disks

#### `storage`

Checks all storages of a node. Skip storages with `--ignore-storage <NAME>`.

```
./check_pve.py ... -m storage -n node1 -w 80 -c 90
WARNING - 1 of 2 storages have problems:
- local: 54.23 % used
- vms: 85.0 % used (WARNING)|usage_local=54.23%;80.0;90.0;0; used_local=128513.11MiB;;;0;236980.36 usage_vms=85.0%;80.0;90.0;0; used_vms=870400.0MiB;;;0;1024000.0
```

Use `-w usage_local:90` to set a limit for one storage. Inactive storage is CRITICAL. If an active storage reports no capacity, the check shows `available` and omits usage metrics.

Select a single storage with `--name`:

```
./check_pve.py ... -m storage -n node1 --name local
OK - Usage of storage 'local' is 54.23 %|usage=54.23%;;;0; used=128513.11MiB;;;0;236980.36

./check_pve.py ... -m storage -n node1 --name pbs-disk
CRITICAL - Storage 'pbs-disk' is inactive on node 'node1'
```

#### `datastore`

Proxmox Backup Server only. Checks availability and usage of all datastores.

```
./check_pbs.py ... -m datastore -w usage:80,days_left:30 -c usage:90,days_left:7
WARNING - 1 of 2 datastores have problems:
- store1: 53.74 % used
- store2: 71.2 % used, estimated to be full in 21 days (WARNING)|usage_store1=53.74%;80.0;90.0;0; usage_store2=71.2%;80.0;90.0;0; days_left_store2=21;30.0:;7.0:;0;
```

- `days_left` is based on the last month and missing if the usage does not grow.
- Set limits per datastore with `-w usage_store1:90`.
- For S3 datastores, only the usage of the local cache is shown and the limits do not apply.
- A datastore in maintenance mode is a WARNING, one which is not mounted is CRITICAL.

The modes `datastore`, `jobs`, `backup` and `backup-age` check all datastores. Select one with `--name` or skip some with `--ignore-datastore <NAME>`, for example removable ones.

#### `disk-health`

Limits apply to the remaining lifetime of SSDs in percent. Set them per disk with `-w wearout_sdb:40,wearout_sdc:60`.

```
./check_pve.py ... -m disk-health -n node1
OK - All disks are healthy|wearout_sdb=96%;;;0; wearout_sdc=96%;;;0; wearout_sdd=96%;;;0; wearout_sde=96%;;;0;

./check_pve.py ... -m disk-health -n node1 -w 50 -c 30
WARNING - 1 of 2 disks have a low remaining lifetime:
- /dev/sdc with serial 'ABC123': 45 %
|wearout_sdb=96%;50.0:;30.0:;0; wearout_sdc=45%;50.0:;30.0:;0;
```

Skip disks with `--ignore-disk`, which accepts the device name (`sdb`) or the serial number.

#### `zfs-health`

A pool which is not online is CRITICAL. An online pool with data errors is a WARNING. Select a single pool with `--name`.

```
./check_pve.py ... -m zfs-health -n node1
OK - All ZFS pools are healthy

./check_pve.py ... -m zfs-health -n node1 --name rpool
OK - ZFS pool 'rpool' is healthy
- rpool: Some supported and requested features are not enabled on the pool. The pool can still be used, but some features are unavailable.
```

The status text does not change the result.

#### `zfs-fragmentation`

```
./check_pve.py ... -m zfs-fragmentation -n node1 -w 40 -c 60
CRITICAL - 2 of 2 ZFS pools are above fragmentation thresholds:
- rpool (71 %) is CRITICAL
- diskpool (50 %) is WARNING|fragmentation_diskpool=50%;40.0;60.0;0; fragmentation_rpool=71%;40.0;60.0;0;
```

Select a single pool with `--name`:

```
./check_pve.py ... -m zfs-fragmentation -n node1 --name diskpool -w 40 -c 60
WARNING - Fragmentation of ZFS pool 'diskpool' is above thresholds: 50 %|fragmentation=50%;40.0;60.0;0;
```

#### `replication`

```
./check_pve.py ... -m replication -n node1
OK - No failed replication jobs on node1
```

### Guests

#### `vm` and `vm-status`

`vm` checks the status and usage of VMs and containers. `vm-status` accepts the same guest options, but skips usage metrics. Use it for host checks.

Check all guests of the cluster, or only those of one node with `--node`:

```
./check_pve.py ... -m vm -n node1 -w memory:80 -c memory:90
CRITICAL - 2 of 4 guests have problems, 2 running, 2 stopped:
- mail (105): stopped, but starts at boot (CRITICAL)
- web (101): running, CPU 3.1 %, memory 85.2 % (WARNING)
- db (104): running, CPU 12.0 %, memory 71.5 %
- test (110): stopped|cpu_101=3.1%;;;0; memory_101=85.2%;80.0;90.0;0; cpu_104=12.0%;;;0; memory_104=71.5%;80.0;90.0;0;
```

- By default, a stopped guest is CRITICAL if "Start at boot" is set. Use `--expected-vm-status running` to require all guests to run.
- Set limits per guest with `-w memory_101:90`.
- Exclude guests with `--ignore-vmid <VMID>` or `--ignore-pools <NAME>`.

Select a single guest with `--name` or `--vmid`. If several guests share a name, the result is UNKNOWN and you need the VMID. Only containers report disk usage.

```
./check_pve.py ... -m vm --name test-vm -w memory:50 -c memory:80
OK - VM 'test-vm' is running on node 'node1'|cpu=1.85%;;;0; memory=40.33%;50.0;80.0;0;

./check_pve.py ... -m vm --name test-lxc
OK - LXC 'test-lxc' is running on node 'node1'|cpu=0.11%;;;0; memory=13.99%;;;0; disk=5.0%;;;0;
```

With `--node`, the check warns if the guest runs elsewhere:

```
./check_pve.py ... -m vm -n node1 --name test-vm
WARNING - VM 'test-vm' is running, but located on node 'node2' instead of 'node1'|cpu=1.85%;;;0; memory=8.33%;;;0;
```

Set the expected status, or ignore it to check usage alone:

```
./check_pve.py ... -m vm --name test-vm --expected-vm-status stopped
OK - VM 'test-vm' is stopped on node 'node1'

./check_pve.py ... -m vm --name test-vm --ignore-vm-status
OK - VM 'test-vm' is stopped (expected: running)
```

Proxmox VE sets the status of a stopped VM to `prelaunch` during a backup. Accept both with `--expected-vm-status stopped,prelaunch`.

### Backups and snapshots

#### `backup`

Checks the backup tasks of the last 24 hours. Set a different time frame in seconds with `-c`. `-w` is not supported.

On Proxmox VE, the check covers all nodes, or a single one with `--node`. It lists the reasons for the last 10 failures.

```
./check_pve.py ... -m backup
CRITICAL - 8 backup tasks successful, 1 backup tasks failed within the last 86400.0s
- Guest 103 on node 'node1' at 2026-12-26 21:00: unable to find VM '103'

./check_pve.py ... -m backup -n node1 -c 604800
OK - 14 backup tasks successful, 0 backup tasks failed within the last 604800.0s
```

It also warns about:

- Guests without backup schedule. Exclude them with `--ignore-vmid <VMID>` or `--ignore-pools <NAME>`. Their failed tasks still count.
- Missed jobs, if no backup started since the last planned run. Jobs for all guests are checked on each node. Jobs for selected guests or a pool need a backup on any node and are skipped with `--node`. Any other backup, including a manual one, hides a missed job. New and changed jobs can cause a warning until their next run.

Turn both off with `--ignore-no-backup`.

On Proxmox Backup Server, only the tasks are checked. Use [`backup-age`](#backup-age) to catch missed runs.

```
./check_pbs.py ... -m backup
OK - 12 backup tasks successful, 0 backup tasks failed within the last 86400.0s
```

An unknown datastore in `--name` returns UNKNOWN.

#### `backup-age`

Proxmox Backup Server only. Checks the last backup of each guest and host in all namespaces. The limits are in seconds.

```
./check_pbs.py ... -m backup-age -w 172800 -c 604800
WARNING - 1 of 12 last backups are too old:
- store1:vm/122: 3.1 days (WARNING)|oldest_backup=267840s;172800.0;604800.0;0;
```

- Proxmox Backup Server keeps backups of deleted guests. Exclude them with `--ignore-group vm/122`.
- It cannot report guests which were never backed up.
- The scan stops after 45 seconds, even if Icinga allows more time. Skipped locations are marked with `time limit`.
- After a timeout, the check continues with the next datastore and waits at most five seconds for each request.

#### `jobs`

Proxmox Backup Server only. Checks the last run of all garbage collection, prune, verify and sync jobs.

```
./check_pbs.py ... -m jobs
CRITICAL - The last run of 1 of 4 jobs failed:
- Verify (store1, v-1cd58ab4-526e): verification failed - please check the log for details|failed_jobs=1;;;0;4
```

The alert remains until the job succeeds. Interrupted jobs with the state `unknown` are only a WARNING.

#### `snapshot-age`

Checks the snapshots of all guests. The limits are in seconds. Select guests with `--node`, `--name` or `--vmid`.

```
./check_pve.py ... -m snapshot-age -w 43200 -c 86400
./check_pve.py ... -m snapshot-age -n node1 --name test-vm -w 43200 -c 86400
```

## Troubleshooting

Start with [`--check-setup`](#test-the-setup).

| Message | Solution |
|---------|----------|
| `Could not connect to PVE API: Failed to resolve hostname` | Verify that your DNS server can resolve the Proxmox hostname. |
| `Could not connect to PVE API: Certificate validation failed` | Check the reason in parentheses and the CA set with `--ca-file`, see [API certificate](#api-certificate). |
| `API request was redirected` | Set the endpoint and port to the target of the redirect. If you trust all targets, you can use `--follow-redirects` instead. |
| `Could not connect to PVE API: Proxy connection failed` | Check `HTTP_PROXY` and `HTTPS_PROXY`. The proxy may block connections to port 8006. |

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Thanks to [everyone who contributes](https://github.com/nbuchwitz/check_pve/graphs/contributors) to `check_pve`.
