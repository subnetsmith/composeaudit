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
    assert ("portainer", "port-all-interfaces", "medium") in found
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


@pytest.mark.parametrize("port,host_ip", [
    ("80", ""),
    ("8080:80", ""),
    ("8080:80/udp", ""),
    ("127.0.0.1:8080:80", "127.0.0.1"),
    ("[::1]:8080:80", "::1"),
    ({"target": 80, "published": 8080, "host_ip": "192.168.1.5"}, "192.168.1.5"),
    ({"target": 80}, None),
])
def test_parse_port(port, host_ip):
    assert ca.parse_port(port) == host_ip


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
