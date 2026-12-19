from pathlib import Path

import pytest

import composeaudit as ca

EXAMPLES = Path(__file__).parent.parent / "examples"


def checks(data):
    return {(f.service, f.check, f.severity) for f in ca.audit(data)}


def test_risky_example_finds_each_problem():
    found = checks(ca.load_compose(EXAMPLES / "risky.yml"))
    assert ("portainer", "docker-socket", "high") in found
    assert ("portainer", "image-unpinned", "low") in found
    assert ("portainer", "port-all-interfaces", "low") in found
    assert ("db", "database-port", "medium") in found
    assert ("db", "env-secret", "medium") in found
    assert ("vpn", "cap-add", "high") in found  # SYS_MODULE
    assert ("vpn", "cap-add", "medium") in found  # NET_ADMIN
    assert ("vpn", "host-network", "medium") in found
    assert ("monitor", "privileged", "high") in found
    assert ("monitor", "host-pid", "medium") in found
    assert ("monitor", "security-opt", "high") in found
    assert ("monitor", "host-path", "medium") in found  # / mounted read-only
    # /lib/modules is not on the sensitive list, so no host-path finding for vpn
    assert not any(s == "vpn" and c == "host-path" for s, c, _ in found)


def test_tidy_example_is_clean():
    assert ca.audit(ca.load_compose(EXAMPLES / "tidy.yml")) == []


def test_secret_value_is_never_printed():
    data = {"services": {"a": {"environment": ["API_TOKEN=s3cr3t-value"]}}}
    findings = ca.audit(data)
    assert len(findings) == 1
    assert "s3cr3t-value" not in findings[0].message


@pytest.mark.parametrize("port,expected", [
    ("80", ("", "80")),
    ("8080:80", ("", "80")),
    ("8080:80/udp", ("", "80")),
    ("127.0.0.1:8080:80", ("127.0.0.1", "80")),
    ("[::1]:8080:80", ("::1", "80")),
    ({"target": 80, "published": 8080, "host_ip": "192.168.1.5"}, ("192.168.1.5", "80")),
    ({"target": 80}, None),
])
def test_parse_port(port, expected):
    assert ca.parse_port(port) == expected


@pytest.mark.parametrize("vol,expected", [
    ("db_data:/var/lib/db", None),
    ("/data", None),
    ("/etc:/host-etc:ro", ("/etc", True)),
    ("./conf:/conf", ("./conf", False)),
    ({"type": "bind", "source": "/", "target": "/host"}, ("/", False)),
    ({"type": "volume", "source": "x", "target": "/x"}, None),
])
def test_parse_volume(vol, expected):
    assert ca.parse_volume(vol) == expected


def test_docker_socket_ro_still_high():
    data = {"services": {"a": {"volumes": ["/var/run/docker.sock:/var/run/docker.sock:ro"]}}}
    [f] = ca.audit(data)
    assert f.severity == "high"


def test_pinned_digest_and_build_only_are_fine():
    data = {"services": {
        "a": {"image": "nginx@sha256:" + "0" * 64},
        "b": {"build": "."},
        "c": {"image": "registry.local:5000/app:2.1"},
    }}
    assert ca.audit(data) == []


def test_registry_port_is_not_a_tag():
    data = {"services": {"a": {"image": "registry.local:5000/app"}}}
    assert [f.check for f in ca.audit(data)] == ["image-unpinned"]


@pytest.mark.parametrize("bad", [None, [], {"version": "3"}, {"services": ["a"]}, {"services": {"a": "x"}}])
def test_bad_shapes_raise(bad):
    with pytest.raises(ca.ComposeError):
        ca.audit(bad)


def test_bad_yaml_and_missing_file(tmp_path):
    bad = tmp_path / "bad.yml"
    bad.write_text("services: [unclosed")
    with pytest.raises(ca.ComposeError):
        ca.load_compose(bad)
    with pytest.raises(ca.ComposeError):
        ca.load_compose(tmp_path / "missing.yml")


def test_yaml_tags_are_not_executed(tmp_path):
    evil = tmp_path / "evil.yml"
    evil.write_text("services: !!python/object/apply:os.system ['echo hi']")
    with pytest.raises(ca.ComposeError):
        ca.load_compose(evil)


def test_exit_codes(capsys):
    assert ca.main([str(EXAMPLES / "tidy.yml")]) == 0
    assert ca.main([str(EXAMPLES / "risky.yml")]) == 1
    assert ca.main([str(EXAMPLES / "nope.yml")]) == 2
    low_only = EXAMPLES.parent / "tests" / "low_only.yml"
    assert ca.main([str(low_only)]) == 0
    assert ca.main([str(low_only), "--fail-on", "low"]) == 1
    capsys.readouterr()


# ---- fixes from the 19 Dec review: each one was a wrong or missing finding ----

def test_secret_file_pointer_and_switches_are_not_secrets():
    # POSTGRES_PASSWORD_FILE is the Docker-secrets way, the safe one; switches are not secrets.
    data = {"services": {"a": {"environment": {
        "POSTGRES_PASSWORD_FILE": "/run/secrets/db",
        "DISABLE_PASSWORD_LOGIN": "false",
        "USE_TOKEN": True,
    }}}}
    assert ca.audit(data) == []


def test_postgres_trust_is_high():
    data = {"services": {"db": {"image": "postgres:17",
                                "environment": ["POSTGRES_HOST_AUTH_METHOD=trust"]}}}
    assert [(f.check, f.severity) for f in ca.audit(data)] == [("db-no-password", "high")]


@pytest.mark.parametrize("env,flagged", [
    ({"MYSQL_ALLOW_EMPTY_PASSWORD": "yes"}, True),
    ({"MYSQL_ALLOW_EMPTY_PASSWORD": "no"}, True),  # the entrypoint only tests for non-empty
    ({"MYSQL_ALLOW_EMPTY_PASSWORD": "yes", "MYSQL_ROOT_PASSWORD": "${ROOT_PW}"}, False),
    ({"MARIADB_ALLOW_EMPTY_ROOT_PASSWORD": "1"}, True),
    ({"MYSQL_RANDOM_ROOT_PASSWORD": "yes"}, False),
])
def test_mysql_empty_root_password(env, flagged):
    data = {"services": {"db": {"image": "mysql:8.4", "environment": env}}}
    assert any(f.check == "db-no-password" for f in ca.audit(data)) == flagged


@pytest.mark.parametrize("vol", [
    "/var/run:/var/run",
    "/run:/run:ro",
    "/run/user/1000/docker.sock:/var/run/docker.sock",
    "/run/podman/podman.sock:/var/run/docker.sock",
])
def test_socket_in_other_places_is_found(vol):
    [f] = ca.audit({"services": {"a": {"volumes": [vol]}}})
    assert (f.check, f.severity) == ("docker-socket", "high")


def test_paths_are_normalised():
    [f] = ca.audit({"services": {"a": {"volumes": ["/etc//:/x", "/etc/localtime:/etc/localtime:ro"]}}})
    assert f.check == "host-path" and "/etc " in f.message + " "


def test_raw_devices_but_not_gpu_or_serial():
    data = {"services": {"a": {"devices": ["/dev/sda:/dev/sda", "/dev/mem", "/dev/nvme0n1p2",
                                           "/dev/dri:/dev/dri", "/dev/ttyUSB0:/dev/ttyUSB0"]}}}
    assert sorted(f.message.split()[1] for f in ca.audit(data)) == ["/dev/mem", "/dev/nvme0n1p2", "/dev/sda"]


def test_systempaths_unconfined():
    [f] = ca.audit({"services": {"a": {"security_opt": ["systempaths=unconfined"]}}})
    assert f.severity == "high"


def test_web_ports_are_one_low_finding_databases_medium():
    data = {"services": {"pihole": {"ports": ["53:53/tcp", "53:53/udp", "80:80"]},
                         "db": {"ports": ["6379:6379"]}}}
    got = [(f.service, f.check, f.severity) for f in ca.audit(data)]
    assert got == [("db", "database-port", "medium"), ("pihole", "port-all-interfaces", "low")]


def test_ports_ignored_with_host_network():
    data = {"services": {"a": {"network_mode": "host", "ports": ["5432:5432"]}}}
    assert [f.check for f in ca.audit(data)] == ["host-network"]


def test_interpolated_image_is_not_unpinned():
    assert ca.audit({"services": {"a": {"image": "${APP_IMAGE}"}}}) == []


@pytest.mark.parametrize("port,fix", [
    ("5432:5432", '"127.0.0.1:5432:5432"'),
    ("0.0.0.0:5432:5432", '"127.0.0.1:5432:5432"'),
    ("5432", '"127.0.0.1::5432"'),
])
def test_fix_line_is_valid_compose(port, fix):
    [f] = ca.audit({"services": {"a": {"ports": [port]}}})
    assert fix in f.fix


def test_every_finding_has_a_fix():
    for f in ca.audit(ca.load_compose(EXAMPLES / "risky.yml")):
        assert f.fix


def test_no_arguments_reads_compose_files_in_folder(tmp_path, monkeypatch, capsys):
    (tmp_path / "docker-compose.yml").write_text("services:\n  a:\n    image: x:1\n")
    (tmp_path / "compose.yaml").write_text("services:\n  a:\n    privileged: true\n")
    (tmp_path / "compose.override.yaml").write_text("services:\n  a:\n    image: y:2\n")
    monkeypatch.chdir(tmp_path)
    assert ca.main([]) == 1
    out = capsys.readouterr().out
    # Compose prefers compose.yaml over docker-compose.yml and adds the override file.
    assert "Read compose.yaml" in out and "Read compose.override.yaml" in out
    assert "docker-compose.yml" not in out


def test_empty_folder_says_what_to_try(tmp_path, capsys):
    assert ca.main([str(tmp_path)]) == 2
    assert "try: composeaudit" in capsys.readouterr().err


def test_no_colour_when_piped(capsys):
    ca.main([str(EXAMPLES / "risky.yml")])
    assert "\033[" not in capsys.readouterr().out
