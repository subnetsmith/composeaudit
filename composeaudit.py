"""composeaudit: read a docker-compose file and flag settings that weaken isolation.

Each check looks at one service at a time and returns Finding objects.
The CLI prints them as text or JSON and sets the exit code, so it can run in CI.
"""

import argparse
import json
import re
import sys
from dataclasses import dataclass, asdict
from pathlib import Path

import yaml

SEVERITIES = ["low", "medium", "high"]
MAX_FILE_BYTES = 1_000_000  # compose files are small; refuse anything huge

# Capabilities that let a container reach the host kernel or other processes.
DANGEROUS_CAPS = {
    "ALL": "high",
    "SYS_ADMIN": "high",
    "SYS_MODULE": "high",
    "SYS_PTRACE": "high",
    "SYS_RAWIO": "high",
    "DAC_READ_SEARCH": "high",
    "NET_ADMIN": "medium",
    "NET_RAW": "low",
}

# Host paths that give a container control of the host if mounted.
SENSITIVE_HOST_PATHS = ["/", "/etc", "/root", "/boot", "/proc", "/sys", "/dev", "/var/lib/docker", "/home"]
DOCKER_SOCKETS = {"/var/run/docker.sock", "/run/docker.sock"}

# Variable names that usually hold a secret.
SECRET_NAME = re.compile(r"PASS|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY|CREDENTIAL", re.IGNORECASE)


@dataclass
class Finding:
    service: str
    severity: str
    check: str
    message: str


class ComposeError(Exception):
    """The file is missing, too big, not YAML, or not shaped like a compose file."""


def load_compose(path):
    p = Path(path)
    if not p.is_file():
        raise ComposeError(f"not a file: {path}")
    if p.stat().st_size > MAX_FILE_BYTES:
        raise ComposeError(f"file is larger than {MAX_FILE_BYTES} bytes")
    try:
        # safe_load never builds arbitrary Python objects from YAML tags.
        data = yaml.safe_load(p.read_text(encoding="utf-8"))
    except (yaml.YAMLError, UnicodeDecodeError) as e:
        raise ComposeError(f"could not parse YAML: {e}") from None
    return data


def services_of(data):
    if not isinstance(data, dict) or not isinstance(data.get("services"), dict):
        raise ComposeError("no 'services:' mapping found")
    for name, svc in data["services"].items():
        if not isinstance(svc, dict):
            raise ComposeError(f"service '{name}' is not a mapping")
    return data["services"]


# ---- checks: each takes (name, service dict) and yields Findings ----

def check_privileged(name, svc):
    if svc.get("privileged") is True:
        yield Finding(name, "high", "privileged",
                      "privileged: true gives the container every capability and all host devices")


def check_host_namespaces(name, svc):
    if svc.get("network_mode") == "host":
        yield Finding(name, "medium", "host-network",
                      "network_mode: host shares the host's network stack; port rules no longer apply")
    for key in ("pid", "ipc", "userns_mode"):
        if svc.get(key) == "host":
            yield Finding(name, "medium", f"host-{key}",
                          f"{key}: host shares the host's {key} namespace")


def check_caps(name, svc):
    for cap in svc.get("cap_add") or []:
        cap_name = str(cap).upper().removeprefix("CAP_")
        if cap_name in DANGEROUS_CAPS:
            yield Finding(name, DANGEROUS_CAPS[cap_name], "cap-add", f"cap_add: {cap_name}")


def check_security_opt(name, svc):
    for opt in svc.get("security_opt") or []:
        opt = str(opt).replace("=", ":")
        if opt in ("seccomp:unconfined", "apparmor:unconfined", "label:disable"):
            yield Finding(name, "high", "security-opt", f"security_opt {opt} turns off a kernel safety filter")
        elif opt == "no-new-privileges:false":
            yield Finding(name, "low", "security-opt", "no-new-privileges is explicitly off")


def parse_volume(vol):
    """Return (source, read_only) for a bind mount, or None for a named volume."""
    if isinstance(vol, dict):
        if vol.get("type") != "bind":
            return None
        return str(vol.get("source", "")), bool(vol.get("read_only"))
    # Short syntax: SOURCE:TARGET[:MODE]
    # shortcut: splitting on ':' breaks Windows paths like C:\data; fine for Linux hosts.
    parts = str(vol).split(":")
    if len(parts) < 2:
        return None  # just a container path, an anonymous volume
    source = parts[0]
    if not source.startswith(("/", ".", "~")):
        return None  # a named volume managed by Docker
    read_only = len(parts) >= 3 and "ro" in parts[2].split(",")
    return source, read_only


def check_volumes(name, svc):
    for vol in svc.get("volumes") or []:
        parsed = parse_volume(vol)
        if parsed is None:
            continue
        source, read_only = parsed
        clean = source.rstrip("/") or "/"
        if clean in DOCKER_SOCKETS:
            # Read-only does not help much: the API still accepts commands over the socket.
            yield Finding(name, "high", "docker-socket",
                          f"mounts {clean}: the container can control Docker and so the host"
                          + (" (':ro' does not stop API calls)" if read_only else ""))
        elif clean in SENSITIVE_HOST_PATHS:
            sev = "medium" if read_only else "high"
            yield Finding(name, sev, "host-path",
                          f"mounts host path {clean}" + (" read-only" if read_only else " read-write"))


def parse_port(port):
    """Return the host IP a published port binds to ('' means all interfaces), or None if not published."""
    if isinstance(port, dict):
        if port.get("published") in (None, ""):
            return None
        return str(port.get("host_ip", ""))
    text = str(port).split("/")[0]  # drop /tcp or /udp
    # IPv6 host IPs are written in brackets: [::1]:8080:80
    m = re.match(r"^\[([^\]]+)\]:(.+)$", text)
    if m:
        return m.group(1)
    parts = text.split(":")
    if len(parts) == 3:
        return parts[0]
    # "8080:80" binds all interfaces; a bare "80" also does, on a random host port.
    return ""


def check_ports(name, svc):
    for port in svc.get("ports") or []:
        host_ip = parse_port(port)
        if host_ip in ("", "0.0.0.0", "::"):
            # Docker writes its own iptables rules, so ufw/firewalld on the host do not block these.
            yield Finding(name, "medium", "port-all-interfaces",
                          f"port {port} listens on every interface; bind to 127.0.0.1 if only local use is needed")


def check_image(name, svc):
    image = svc.get("image")
    if not image:
        return  # built locally from 'build:'
    image = str(image)
    if "@sha256:" in image:
        return
    last = image.rsplit("/", 1)[-1]
    if ":" not in last or last.endswith(":latest"):
        yield Finding(name, "low", "image-unpinned",
                      f"image {image} has no fixed tag, so a pull can change what runs")


def env_items(env):
    if isinstance(env, dict):
        return [(str(k), v) for k, v in env.items()]
    items = []
    for entry in env or []:
        key, sep, value = str(entry).partition("=")
        items.append((key, value if sep else None))
    return items


def check_env_secrets(name, svc):
    for key, value in env_items(svc.get("environment")):
        if not SECRET_NAME.search(key):
            continue
        if value is None or value == "":
            continue  # taken from the shell or left empty
        text = str(value)
        if "${" in text or text.startswith("$"):
            continue  # interpolated from .env or the shell, not written in the file
        # Never print the value itself: the report may end up in a CI log.
        yield Finding(name, "medium", "env-secret",
                      f"environment {key} holds a literal value; move it to a .env file or Docker secret")


CHECKS = [check_privileged, check_host_namespaces, check_caps, check_security_opt,
          check_volumes, check_ports, check_image, check_env_secrets]


def audit(data):
    findings = []
    for name, svc in services_of(data).items():
        for check in CHECKS:
            findings.extend(check(str(name), svc))
    order = {s: i for i, s in enumerate(SEVERITIES)}
    findings.sort(key=lambda f: (-order[f.severity], f.service, f.check))
    return findings


def main(argv=None):
    ap = argparse.ArgumentParser(prog="composeaudit",
                                 description="Flag risky settings in a docker-compose file.")
    ap.add_argument("file", help="path to docker-compose.yml / compose.yaml")
    ap.add_argument("--json", action="store_true", help="print findings as JSON")
    ap.add_argument("--fail-on", choices=SEVERITIES, default="medium",
                    help="exit 1 if any finding is at this level or above (default: medium)")
    args = ap.parse_args(argv)

    try:
        findings = audit(load_compose(args.file))
    except ComposeError as e:
        print(f"composeaudit: {e}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps([asdict(f) for f in findings], indent=2))
    elif not findings:
        print("No findings.")
    else:
        for f in findings:
            print(f"{f.severity.upper():6} {f.service:12} {f.check:20} {f.message}")
        counts = {s: sum(f.severity == s for f in findings) for s in reversed(SEVERITIES)}
        print("\n" + ", ".join(f"{n} {s}" for s, n in counts.items()))

    threshold = SEVERITIES.index(args.fail_on)
    return 1 if any(SEVERITIES.index(f.severity) >= threshold for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
