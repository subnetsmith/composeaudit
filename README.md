# composeaudit

[![tests](https://github.com/subnetsmith/composeaudit/actions/workflows/ci.yml/badge.svg)](https://github.com/subnetsmith/composeaudit/actions/workflows/ci.yml)

Reads a docker-compose file and lists the settings that weaken container isolation.

## Install

```
pipx install git+https://github.com/subnetsmith/composeaudit
```

## Use

Check a file (`examples/risky.yml` is made-up sample data):

```
$ composeaudit examples/risky.yml
HIGH   monitor      privileged           privileged: true gives the container every capability and all host devices
HIGH   monitor      security-opt         security_opt apparmor:unconfined turns off a kernel safety filter
HIGH   portainer    docker-socket        mounts /var/run/docker.sock: the container can control Docker and so the host
HIGH   vpn          cap-add              cap_add: SYS_MODULE
MEDIUM db           env-secret           environment POSTGRES_PASSWORD holds a literal value; move it to a .env file or Docker secret
MEDIUM db           port-all-interfaces  port 5432:5432 listens on every interface; bind to 127.0.0.1 if only local use is needed
MEDIUM monitor      host-path            mounts host path / read-only
MEDIUM monitor      host-pid             pid: host shares the host's pid namespace
MEDIUM portainer    port-all-interfaces  port 9443:9443 listens on every interface; bind to 127.0.0.1 if only local use is needed
MEDIUM vpn          cap-add              cap_add: NET_ADMIN
MEDIUM vpn          host-network         network_mode: host shares the host's network stack; port rules no longer apply
LOW    monitor      image-unpinned       image example/agent:latest has no fixed tag, so a pull can change what runs
LOW    portainer    image-unpinned       image portainer/portainer-ce has no fixed tag, so a pull can change what runs

4 high, 7 medium, 2 low
```

A file with nothing to flag:

```
$ composeaudit examples/tidy.yml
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
    "message": "privileged: true gives the container every capability and all host devices"
  },
  ...
```

Exit code: 0 = nothing at or above `--fail-on` (default `medium`), 1 = findings, 2 = the file could not be read. So it can gate a CI job:
`composeaudit compose.yaml --fail-on high`.

## What it checks

| Check | Why it matters |
|---|---|
| `privileged` | the container gets every capability and all host devices |
| `docker-socket` | whoever controls the Docker socket controls the host; `:ro` does not stop API calls |
| `host-path` | `/`, `/etc`, `/root`, `/proc`, `/sys`, `/dev` and similar mounted from the host |
| `cap-add` | `SYS_ADMIN`, `SYS_MODULE`, `SYS_PTRACE`, `NET_ADMIN`, `ALL` and others |
| `security-opt` | seccomp or AppArmor set to `unconfined` |
| `host-network`, `host-pid`, `host-ipc` | the container shares the host's namespace |
| `port-all-interfaces` | Docker opens published ports with its own iptables rules, so ufw does not block them |
| `env-secret` | a password or token written straight into `environment:` (the value is never printed) |
| `image-unpinned` | no tag or `:latest`, so the next pull can change what runs |

## Why it's useful

Home-lab compose files are often copied from a project's README, and those examples tend to publish every port and mount the Docker socket.
This gives a quick list of what to tighten before a service goes on the network.

## Limits

- Reads one file. It does not merge `override` files, expand `extends:` or read `.env`; run `docker compose config > merged.yml` first if you use those.
- Looks only at settings in the file. It does not scan images for vulnerable packages or check what runs inside them.
- Short volume syntax is split on `:`, so Windows host paths like `C:\data` are not understood.
- A finding is a prompt to look, not proof of a problem: some services (a VPN, a monitoring agent) need what they ask for.
