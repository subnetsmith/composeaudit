"""composeaudit: read a docker-compose file and flag settings that weaken isolation.

Each check looks at one service at a time and returns Finding objects.
Every finding carries the exact change to make. The CLI prints them as text
or JSON and sets the exit code, so it can run in CI.
"""

import argparse
import json
import os
import posixpath
import re
import sys
from dataclasses import dataclass, asdict
from pathlib import Path

import yaml

SEVERITIES = ["low", "medium", "high"]
MAX_FILE_BYTES = 1_000_000  # compose files are small; refuse anything huge

# The names Docker Compose looks for, in its own order (compose.yaml is preferred),
# and the override file it merges in automatically when it is there.
DEFAULT_NAMES = ["compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml"]
OVERRIDE_NAMES = ["compose.override.yaml", "compose.override.yml",
                  "docker-compose.override.yaml", "docker-compose.override.yml"]

# Capabilities that let a container reach the host kernel or other processes.
DANGEROUS_CAPS = {
    "ALL": "high",
    "SYS_ADMIN": "high",
    "SYS_MODULE": "high",
    "SYS_PTRACE": "high",
    "SYS_RAWIO": "high",
    "DAC_READ_SEARCH": "high",
    "BPF": "high",
    "NET_ADMIN": "medium",
    "NET_RAW": "low",
}

# Host paths that give a container control of the host if mounted.
SENSITIVE_HOST_PATHS = ["/", "/etc", "/root", "/boot", "/proc", "/sys", "/dev", "/var/lib/docker", "/home"]
# Folders that hold the Docker socket, so mounting them is the same as mounting the socket.
SOCKET_FOLDERS = {"/run", "/var/run", "/run/docker", "/var/run/docker"}
SOCKET_NAMES = {"docker.sock", "podman.sock"}

# Devices that expose all of host memory or a whole disk.
RAW_DEVICES = re.compile(r"^/dev/(mem|kmem|port|sd[a-z]+\d*|nvme\d+n\d+(p\d+)?|mmcblk\d+(p\d+)?|vd[a-z]+\d*|xvd[a-z]+\d*)$")

# Ports that are almost always a database or cache, which should not face the network.
DATABASE_PORTS = {"3306": "MySQL/MariaDB", "5432": "PostgreSQL", "6379": "Redis", "27017": "MongoDB",
                  "9200": "Elasticsearch", "11211": "Memcached", "5984": "CouchDB"}

# Variable names that usually hold a secret.
SECRET_NAME = re.compile(r"PASS|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY|CREDENTIAL", re.IGNORECASE)
# ..._FILE and ..._PATH name a file that holds the secret (the Docker secrets way), not the secret.
POINTER_NAME = re.compile(r"_(FILE|PATH|DIR)$", re.IGNORECASE)
# Switch values such as DISABLE_PASSWORD_LOGIN=false are settings, not secrets.
SWITCH_VALUES = {"true", "false", "yes", "no", "on", "off", "0", "1"}


@dataclass
class Finding:
    service: str
    severity: str
    check: str
    message: str
    fix: str
    file: str = ""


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


def find_files(folder):
    """The files `docker compose` itself would read in this folder: the first default name, plus an override."""
    found = []
    for names in (DEFAULT_NAMES, OVERRIDE_NAMES):
        for n in names:
            if (folder / n).is_file():
                found.append(folder / n)
                break
    return found


# ---- checks: each takes (name, service dict) and yields Findings ----

def check_privileged(name, svc):
    if svc.get("privileged") is True:
        yield Finding(name, "high", "privileged",
                      "privileged: true gives the container every capability and all host devices",
                      "delete 'privileged: true'; add only the cap_add or devices entries the service's docs ask for")


def check_host_namespaces(name, svc):
    if svc.get("network_mode") == "host":
        yield Finding(name, "medium", "host-network",
                      "network_mode: host shares the host's network stack; every port it opens is on the network",
                      "delete 'network_mode: host' and list the ports it needs under 'ports:'")
    for key in ("pid", "ipc", "userns_mode", "cgroup"):
        if svc.get(key) == "host":
            yield Finding(name, "medium", f"host-{key}",
                          f"{key}: host shares the host's {key} namespace",
                          f"delete '{key}: host' unless the service really needs to see the host")


def check_caps(name, svc):
    for cap in svc.get("cap_add") or []:
        cap_name = str(cap).upper().removeprefix("CAP_")
        if cap_name in DANGEROUS_CAPS:
            yield Finding(name, DANGEROUS_CAPS[cap_name], "cap-add", f"cap_add: {cap_name}",
                          f"remove {cap_name} from cap_add unless the service's docs say it needs it")


def check_security_opt(name, svc):
    for opt in svc.get("security_opt") or []:
        opt = str(opt).replace("=", ":")
        if opt in ("seccomp:unconfined", "apparmor:unconfined", "label:disable"):
            yield Finding(name, "high", "security-opt", f"security_opt {opt} turns off a kernel safety filter",
                          f"remove '{opt}' from security_opt")
        elif opt == "systempaths:unconfined":
            yield Finding(name, "high", "security-opt",
                          "security_opt systempaths:unconfined unmasks the /proc and /sys paths Docker hides",
                          f"remove '{opt}' from security_opt")
        elif opt == "no-new-privileges:false":
            yield Finding(name, "low", "security-opt", "no-new-privileges is explicitly off",
                          "use 'no-new-privileges:true'")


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
        # normpath turns /etc// and /etc/./ into /etc so they cannot slip past the list.
        clean = posixpath.normpath(source) if source.startswith("/") else source
        if clean.startswith("//"):
            clean = "/" + clean.lstrip("/")
        if posixpath.basename(clean) in SOCKET_NAMES or clean in SOCKET_FOLDERS:
            # Read-only does not help much: the API still accepts commands over the socket.
            held = "" if posixpath.basename(clean) in SOCKET_NAMES else " (it holds docker.sock)"
            yield Finding(name, "high", "docker-socket",
                          f"mounts {clean}{held}: the container can control Docker and so the host"
                          + (" (':ro' does not stop API calls)" if read_only else ""),
                          "remove the mount, or give it a socket proxy that allows only the API calls it needs")
        elif clean in SENSITIVE_HOST_PATHS:
            sev = "medium" if read_only else "high"
            yield Finding(name, sev, "host-path",
                          f"mounts host path {clean}" + (" read-only" if read_only else " read-write"),
                          f"mount only the folder it needs inside {clean}, with ':ro' on the end")


def parse_device(dev):
    if isinstance(dev, dict):
        return str(dev.get("source", ""))
    return str(dev).split(":")[0]


def check_devices(name, svc):
    for dev in svc.get("devices") or []:
        host = parse_device(dev)
        if RAW_DEVICES.match(host):
            if host[5:] in ("mem", "kmem", "port"):
                what, fix = "host memory", f"remove {host} from devices"
            else:
                what, fix = "a whole disk, past file permissions", \
                    f"remove {host}; mount the folder it needs from that disk under 'volumes:' instead"
            yield Finding(name, "high", "raw-device", f"devices: {host} gives the container {what}", fix)


def parse_port(port):
    """Return (host_ip, container_port) for a published port ('' host_ip = all interfaces), or None."""
    if isinstance(port, dict):
        if port.get("published") in (None, ""):
            return None
        return str(port.get("host_ip", "")), str(port.get("target", ""))
    text = str(port).split("/")[0]  # drop /tcp or /udp
    # IPv6 host IPs are written in brackets: [::1]:8080:80
    m = re.match(r"^\[([^\]]+)\]:(.+)$", text)
    if m:
        return m.group(1), m.group(2).split(":")[-1]
    parts = text.split(":")
    if len(parts) == 3:
        return parts[0], parts[2]
    # "8080:80" binds all interfaces; a bare "80" also does, on a random host port.
    return "", parts[-1]


def local_only(port):
    """The same port entry, bound to 127.0.0.1."""
    if isinstance(port, dict):
        return "add 'host_ip: 127.0.0.1' to that port entry"
    text = str(port)
    parts = text.split("/")[0].split(":")
    if len(parts) == 3:
        text = text.split(":", 1)[1]  # drop 0.0.0.0 or ::
    elif len(parts) == 1:
        text = ":" + text  # bare "80": keep the random host port
    return f'write "127.0.0.1:{text}" instead'


def check_ports(name, svc):
    if svc.get("network_mode") == "host":
        return  # Compose ignores ports: here; host-network already covers it
    wide = []
    for port in svc.get("ports") or []:
        parsed = parse_port(port)
        if parsed is None or parsed[0] not in ("", "0.0.0.0", "::"):
            continue
        target = parsed[1].split("-")[0]
        if target in DATABASE_PORTS:
            yield Finding(name, "medium", "database-port",
                          f"port {port} puts {DATABASE_PORTS[target]} on every interface",
                          local_only(port) + "; other containers reach it over the compose network without it")
        else:
            wide.append(port)
    if wide:
        # Low on purpose: publishing a web or DNS port to the LAN is often the point.
        # It is still worth knowing that Docker writes its own iptables rules, so ufw does not block it.
        listed = ", ".join(str(p) for p in wide)
        what = f"port {listed} listens" if len(wide) == 1 else f"ports {listed} listen"
        yield Finding(name, "low", "port-all-interfaces",
                      f"{what} on every interface and ufw does not block it",
                      "if only this machine needs it, " + local_only(wide[0]))


def check_image(name, svc):
    image = svc.get("image")
    if not image:
        return  # built locally from 'build:'
    image = str(image)
    if "@sha256:" in image or "$" in image:
        return  # pinned by digest, or set from .env where we cannot see it
    last = image.rsplit("/", 1)[-1]
    if ":" not in last or last.endswith(":latest"):
        base = image.removesuffix(":latest")
        yield Finding(name, "low", "image-unpinned",
                      f"image {image} has no fixed tag, so a pull can change what runs",
                      f"pin a version: image: {base}:<version>")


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
        if not SECRET_NAME.search(key) or POINTER_NAME.search(key):
            continue
        if value is None or value == "" or isinstance(value, bool):
            continue  # taken from the shell, left empty, or a yes/no switch
        text = str(value)
        if text.lower() in SWITCH_VALUES:
            continue
        if "${" in text or text.startswith("$"):
            continue  # interpolated from .env or the shell, not written in the file
        # Never print the value itself: the report may end up in a CI log.
        yield Finding(name, "medium", "env-secret",
                      f"environment {key} holds a literal value",
                      f"write {key}: ${{{key}}} here and put {key}=<value> in a .env file next to it (chmod 600)")


def check_database_auth(name, svc):
    """Settings in the official postgres and mysql/mariadb images that leave the database with no password."""
    env = {k: v for k, v in env_items(svc.get("environment"))}
    if str(env.get("POSTGRES_HOST_AUTH_METHOD", "")).strip() == "trust":
        yield Finding(name, "high", "db-no-password",
                      "POSTGRES_HOST_AUTH_METHOD=trust lets anyone who can reach it log in as any user, no password",
                      "delete POSTGRES_HOST_AUTH_METHOD (the image then uses scram-sha-256) and set POSTGRES_PASSWORD")
    for key, root_key in (("MYSQL_ALLOW_EMPTY_PASSWORD", "MYSQL_ROOT_PASSWORD"),
                          ("MARIADB_ALLOW_EMPTY_ROOT_PASSWORD", "MARIADB_ROOT_PASSWORD")):
        value = env.get(key)
        if value in (None, "") or env.get(root_key) not in (None, ""):
            continue
        # The entrypoint only tests that the variable is non-empty, so even "no" counts as yes.
        yield Finding(name, "high", "db-no-password",
                      f"{key} is set and there is no {root_key}, so root has an empty password"
                      + (" (the image reads any non-empty value as yes, even 'no')" if str(value).lower() in ("no", "false", "0") else ""),
                      f"delete {key} and set {root_key}: ${{{root_key}}} from .env")


CHECKS = [check_privileged, check_host_namespaces, check_caps, check_security_opt,
          check_volumes, check_devices, check_ports, check_image, check_env_secrets,
          check_database_auth]


def audit(data):
    findings = []
    for name, svc in services_of(data).items():
        for check in CHECKS:
            findings.extend(check(str(name), svc))
    order = {s: i for i, s in enumerate(SEVERITIES)}
    findings.sort(key=lambda f: (-order[f.severity], f.service, f.check))
    return findings


COLOURS = {"high": "\033[1;31m", "medium": "\033[33m", "low": "\033[36m"}


def use_colour():
    # Colour only for a person at a terminal; never in pipes, files or when NO_COLOR is set.
    return sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def print_text(results, colour):
    for path, findings in results:
        print(f"Read {path}")
        for f in findings:
            word = f"{f.severity.upper():6}"
            if colour:
                word = COLOURS[f.severity] + word + "\033[0m"
            print(f"{word} {f.service:12} {f.check:20} {f.message}")
            print(f"{'':7}fix: {f.fix}")
        if not findings:
            print("No findings.")
        print()
    every = [f for _, fs in results for f in fs]
    if every:
        counts = {s: sum(f.severity == s for f in every) for s in reversed(SEVERITIES)}
        print(", ".join(f"{n} {s}" for s, n in counts.items()))


def main(argv=None):
    ap = argparse.ArgumentParser(prog="composeaudit",
                                 description="Flag risky settings in docker-compose files.")
    ap.add_argument("paths", nargs="*",
                    help="compose files or folders (default: the compose files in the current folder)")
    ap.add_argument("--json", action="store_true", help="print findings as JSON")
    ap.add_argument("--fail-on", choices=SEVERITIES, default="medium",
                    help="exit 1 if any finding is at this level or above (default: medium)")
    args = ap.parse_args(argv)

    files = []
    for p in [Path(x) for x in args.paths] or [Path(".")]:
        if p.is_dir():
            found = find_files(p)
            if not found:
                print(f"composeaudit: no compose file in {p.resolve()}\n"
                      f"  looked for {', '.join(DEFAULT_NAMES)}\n"
                      f"  try: composeaudit path/to/compose.yaml", file=sys.stderr)
                return 2
            files.extend(found)
        else:
            files.append(p)

    results = []
    try:
        for path in files:
            findings = audit(load_compose(path))
            for f in findings:
                f.file = str(path)
            results.append((path, findings))
    except ComposeError as e:
        print(f"composeaudit: {path}: {e}", file=sys.stderr)
        return 2

    every = [f for _, fs in results for f in fs]
    if args.json:
        print(json.dumps([asdict(f) for f in every], indent=2))
    else:
        print_text(results, use_colour())

    threshold = SEVERITIES.index(args.fail_on)
    return 1 if any(SEVERITIES.index(f.severity) >= threshold for f in every) else 0


if __name__ == "__main__":
    sys.exit(main())
