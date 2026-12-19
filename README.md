# composeaudit

[![tests](https://github.com/subnetsmith/composeaudit/actions/workflows/ci.yml/badge.svg)](https://github.com/subnetsmith/composeaudit/actions/workflows/ci.yml)

Reads your docker-compose files and lists the settings that weaken container isolation, each with the exact line to change.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/demo-dark.svg">
  <img alt="Terminal: composeaudit examples/risky.yml, with its real output on the included sample: a mounted Docker socket, a privileged container, PostgreSQL on every interface, and the fix for each" src="docs/demo-light.svg">
</picture>

## Install

```
pipx install git+https://github.com/subnetsmith/composeaudit
```

## Use

Run it in a folder with a compose file. It reads the same files `docker compose` would: `compose.yaml` (or `compose.yml`, `docker-compose.yaml`, `docker-compose.yml`) and the override file if there is one. `examples/pihole` is made-up sample data:

```
$ cd examples/pihole
$ composeaudit
Read compose.yaml
MEDIUM pihole       cap-add              cap_add: NET_ADMIN
       fix: remove NET_ADMIN from cap_add unless the service's docs say it needs it
MEDIUM pihole       env-secret           environment FTLCONF_webserver_api_password holds a literal value
       fix: write FTLCONF_webserver_api_password: ${FTLCONF_webserver_api_password} here and put FTLCONF_webserver_api_password=<value> in a .env file next to it (chmod 600)
LOW    pihole       image-unpinned       image pihole/pihole:latest has no fixed tag, so a pull can change what runs
       fix: pin a version: image: pihole/pihole:<version>
LOW    pihole       port-all-interfaces  ports 53:53/tcp, 53:53/udp, 80:80/tcp, 443:443/tcp listen on every interface and ufw does not block it
       fix: if only this machine needs it, write "127.0.0.1:53:53/tcp" instead

0 high, 2 medium, 2 low
```

Give it files or folders, for example every stack at once: `composeaudit ~/stacks/*`.

A file with nothing to flag:

```
$ composeaudit examples/tidy.yml
Read examples/tidy.yml
No findings.
```

JSON for scripts:

```
$ composeaudit examples/risky.yml --json
[
  {
    "service": "monitor",
    "severity": "high",
    "check": "privileged",
    "message": "privileged: true gives the container every capability and all host devices",
    "fix": "delete 'privileged: true'; add only the cap_add or devices entries the service's docs ask for",
    "file": "examples/risky.yml"
  },
  ...
```

Exit code: 0 = nothing at or above `--fail-on` (default `medium`), 1 = findings, 2 = no file found or a file could not be read. So it can gate a CI job: `composeaudit compose.yaml --fail-on high`.

Severity words are coloured at a terminal and plain when piped or when `NO_COLOR` is set.

## What it checks

| Check | Why it matters |
|---|---|
| `privileged` | the container gets every capability and all host devices |
| `docker-socket` | `docker.sock` or `podman.sock` mounted, or `/run` / `/var/run` which hold it; whoever controls the socket controls the host, and `:ro` does not stop API calls |
| `host-path` | `/`, `/etc`, `/root`, `/proc`, `/sys`, `/dev` and similar mounted from the host |
| `raw-device` | `/dev/mem` or a whole disk (`/dev/sda`, `/dev/nvme0n1`) passed in with `devices:`; GPUs and serial sticks are fine |
| `cap-add` | `SYS_ADMIN`, `SYS_MODULE`, `SYS_PTRACE`, `BPF`, `NET_ADMIN`, `ALL` and others |
| `security-opt` | seccomp or AppArmor `unconfined`, `label:disable`, `systempaths=unconfined` |
| `host-network`, `host-pid`, `host-ipc`, `host-cgroup` | the container shares the host's namespace |
| `db-no-password` | `POSTGRES_HOST_AUTH_METHOD=trust`, or `MYSQL_ALLOW_EMPTY_PASSWORD` with no root password (the image treats any non-empty value as yes) |
| `database-port` | PostgreSQL, MySQL, Redis, MongoDB and similar published on every interface |
| `env-secret` | a password or token written straight into `environment:` (the value is never printed); `..._FILE` pointers and yes/no switches are left alone |
| `port-all-interfaces` | low: Docker opens published ports with its own iptables rules, so ufw does not block them |
| `image-unpinned` | no tag or `:latest`, so the next pull can change what runs |

## Why it's useful

Home-lab compose files are often copied from a project's README, and those examples tend to publish every port and mount the Docker socket.
This gives a short list of what to tighten before a service goes on the network, and the line to write instead.

## How it works

- It parses the YAML with `yaml.safe_load`, so tags in a file can never run code, and looks at each service on its own.
- Volume and port entries are read in both the short (`"127.0.0.1:8080:80"`) and long (`host_ip:`) forms; paths are normalised first, so `/etc//` is still `/etc`.
- The database checks follow what the official `postgres` and `mysql` images do in their entrypoints: `trust` writes `host all all all trust` into `pg_hba.conf`, and the MySQL image only tests that `MYSQL_ALLOW_EMPTY_PASSWORD` is non-empty.
- Publishing a web or DNS port to the LAN is often the point, so it is low; a database port facing the network is medium.

## Limits

- Each file is checked on its own. It does not merge the override file into the main one, expand `extends:` or read `.env`; run `docker compose config > merged.yml` first if you want the merged view.
- Looks only at settings in the file. It does not scan images for vulnerable packages or check what runs inside them.
- Short volume syntax is split on `:`, so Windows host paths like `C:\data` are not understood.
- A finding is a prompt to look, not proof of a problem: some services (a VPN, a monitoring agent, Pi-hole as a DHCP server) need what they ask for.
