from __future__ import annotations

import json
import os
import socket
import stat
import threading
from pathlib import Path

import pytest

from six_agent.config import Config, ConfigError, load_config, load_key, new_key, save_config, save_key
from six_agent.ops import OPS, run, validate
from six_agent.ops.dns import parse_resolv_conf, parse_scutil
from six_agent.ops.nat import verdict
from six_agent.ops.netutil import OpError, classify, mac_oui, run_fixed
from six_agent.ops.public_ip import parse_echo
from six_agent.ops.routes import parse_macos_route, parse_proc_ipv6_route, parse_proc_route
from six_agent.ops.stun import binding, build_request, build_success, parse_response

FX = Path(__file__).parent / "fixtures"


def test_route_parsers():
    assert parse_macos_route((FX / "macos_route_v4.txt").read_text(), "ipv4") == \
        {"family": "ipv4", "gateway": "192.168.1.1", "interface": "en0"}
    assert parse_macos_route((FX / "macos_route_v6.txt").read_text(), "ipv6")["gateway"] == "fe80::1"
    assert parse_macos_route("route: writing to routing socket: not in table", "ipv4") is None
    assert parse_proc_route((FX / "proc_net_route.txt").read_text()) == \
        [{"family": "ipv4", "gateway": "192.168.1.1", "interface": "eth0"}]
    assert parse_proc_ipv6_route((FX / "proc_net_ipv6_route.txt").read_text()) == \
        [{"family": "ipv6", "gateway": "fe80::1", "interface": "eth0"}]


def test_dns_parsers():
    # The scoped section and search-domain resolvers (mDNS "local") are not default resolvers.
    assert parse_scutil((FX / "scutil_dns.txt").read_text()) == ["192.168.1.1", "2001:db8::53"]
    assert parse_resolv_conf((FX / "resolv.conf").read_text()) == ["127.0.0.53", "9.9.9.9"]


def test_address_helpers():
    assert mac_oui("A4:83:E7:12:34:56") == "a4:83:e7:xx:xx:xx"
    assert mac_oui("00:00:00:00:00:00") is None and mac_oui(None) is None
    assert classify("100.72.1.2") == "cgnat" and classify("10.0.0.1") == "private"
    assert classify("fe80::1%en0") == "link_local" and classify("203.0.113.7") == "public"
    assert classify("fd12::1") == "ula" and classify("nonsense") == "unknown"


def test_echo_parsing_keeps_no_location():
    ipinfo = json.dumps({"ip": "203.0.113.7", "city": "Somewhere", "region": "X", "country": "BD",
                         "loc": "23.81,90.41", "postal": "1000", "org": "AS64500 Example ISP"}).encode()
    assert parse_echo(ipinfo) == {"ip": "203.0.113.7", "asn": "AS64500", "org": "Example ISP", "country": "BD"}
    assert parse_echo(b'{"ip":"2001:db8::7"}')["ip"] == "2001:db8::7"
    assert parse_echo(b"198.51.100.4\n") == {"ip": "198.51.100.4"}
    assert parse_echo(b"<html>blocked</html>") == {}


def test_stun_codec_ipv4_and_ipv6():
    for addr, port in (("203.0.113.9", 54321), ("2001:db8::9", 3478)):
        txid = os.urandom(12)
        assert parse_response(build_success(txid, addr, port), txid) == (addr, port)
        assert parse_response(build_success(txid, addr, port), os.urandom(12)) is None
    assert parse_response(build_request(b"x" * 12), b"x" * 12) is None  # a request is not a response


def test_stun_over_real_udp():
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", 0))

    def serve():
        data, src = srv.recvfrom(2048)
        srv.sendto(build_success(data[8:20], src[0], src[1]), src)

    threading.Thread(target=serve, daemon=True).start()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as c:
        c.bind(("127.0.0.1", 0))
        r = binding(c, srv.getsockname())
        assert (r["mapped_address"], r["mapped_port"]) == c.getsockname() and r["error"] is None
    srv.close()


def test_nat_verdicts():
    s = [{"mapped_address": "203.0.113.5", "mapped_port": 40000},
         {"mapped_address": "203.0.113.5", "mapped_port": 40000}]
    assert verdict(["192.168.1.2"], s, None) == {"nat": "present", "mapping": "endpoint_independent",
                                                "cgnat": False, "notes": []}
    s2 = [s[0], {"mapped_address": "203.0.113.5", "mapped_port": 40007}]
    assert verdict(["192.168.1.2"], s2, None)["mapping"] == "endpoint_dependent"
    assert verdict(["203.0.113.5"], s, None)["nat"] == "none"
    v = verdict(["100.70.0.2"], [], "10.0.0.9")
    assert v["nat"] == "unknown" and v["mapping"] == "unknown" and v["cgnat"] is True
    assert verdict(["192.168.1.2"], [], "198.51.100.1")["nat"] == "present"


def test_operation_policy():
    caps = list(OPS)
    with pytest.raises(OpError) as e:
        run("shell.exec", {"cmd": "id"}, caps, {})
    assert e.value.code == "unsupported_operation"
    with pytest.raises(OpError) as e:
        run("net.stats", {}, ["system.info"], {})
    assert e.value.code == "capability_disabled"
    for op, params in (("net.stats", {"x": 1}), ("net.dns", {"hosts": ["a b"]}),
                       ("net.dns", {"hosts": ["h"] * 11}), ("net.latency", {"url": "file:///etc/passwd"}),
                       ("net.latency", {"url": "https://a.test", "samples": 99})):
        with pytest.raises(OpError):
            validate(op, params)
    with pytest.raises(OpError) as e:
        run_fixed(("/bin/sh", "-c", "id"))
    assert e.value.code == "not_allowed"


def test_local_ops_return_documented_shapes():
    caps = list(OPS)
    assert {"os", "os_version", "arch", "agent_version"} <= set(run("system.info", {}, caps, {}))
    ifs = run("net.interfaces", {}, caps, {})["interfaces"]
    assert ifs and all({"name", "addresses", "mac_oui"} <= set(i) for i in ifs)
    assert all(i["mac_oui"] is None or i["mac_oui"].endswith(":xx:xx:xx") for i in ifs)
    assert "interfaces" in run("net.stats", {}, caps, {})
    pub = run("net.public_ip", {}, caps, {"approved_ip_echo": []})
    assert pub["observations"] == []  # nothing contacted without approval


def test_state_files_are_private(tmp_path):
    d = tmp_path / "home"
    save_config(Config("wss://127.0.0.1:8743/agent/v1/ws", "ab" * 32, ["system.info"], "agt_1"), d)
    save_key(new_key(), d)
    assert stat.S_IMODE(d.stat().st_mode) == 0o700
    for f in ("config.json", "device.key"):
        assert stat.S_IMODE((d / f).stat().st_mode) == 0o600
    assert load_config(d).agent_id == "agt_1"
    load_key(d)
    os.chmod(d / "device.key", 0o644)
    with pytest.raises(ConfigError, match="readable by other users"):
        load_key(d)


def test_capture_is_opt_in_and_validated():
    from six_agent.ops import OPT_IN
    from six_agent.ops.capture import build_filter

    assert "capture.packets" in OPT_IN
    with pytest.raises(OpError) as e:
        run("capture.packets", {"hosts": ["lab.test"]}, sorted(set(OPS) - OPT_IN), {})
    assert e.value.code == "capability_disabled"
    for params in ({"hosts": []}, {"hosts": ["h"] * 17}, {"hosts": ["a b"]},
                   {"hosts": ["lab.test"], "duration_s": 121},
                   {"hosts": ["lab.test"], "max_kb": 20_001},
                   {"hosts": ["lab.test"], "filter": "tcp"}):
        with pytest.raises(OpError):
            validate("capture.packets", params)
    ok = validate("capture.packets", {"hosts": ["Lab.Test."]})
    assert ok["hosts"] == ["lab.test"] and ok["duration_s"] <= 120
    # the filter is built from parsed addresses only; anything else is rejected
    assert build_filter({"a.test": ["192.0.2.1", "2001:db8::1"]}, False) == \
        "host 192.0.2.1 or host 2001:db8::1"
    assert "0x2112a442" in build_filter({"a.test": ["192.0.2.1"]}, True)
    # hosts the controller limited to ports are captured only on those ports
    assert build_filter({"a.test": ["127.0.0.1"]}, False, {"a.test": [8811, 443]}) == \
        "(host 127.0.0.1 and (port 443 or port 8811))"
    # a shared address with an any-port host stays any-port
    assert build_filter({"a.test": ["127.0.0.1"], "b.test": ["127.0.0.1"]}, False,
                        {"a.test": [443]}) == "host 127.0.0.1"
    with pytest.raises(ValueError):
        build_filter({"a.test": ["192.0.2.1 or port 22"]}, False)
    with pytest.raises(OpError):
        build_filter({"a.test": []}, False)
    for bad in ({"other.test": [1]}, {"lab.test": [0]}, {"lab.test": ["22 or 1=1"]}, {"lab.test": []}):
        with pytest.raises(OpError):
            validate("capture.packets", {"hosts": ["lab.test"], "ports": bad})
    assert validate("capture.packets", {"hosts": ["lab.test"], "ports": {"lab.test": [443, 443]}})["ports"] == \
        {"lab.test": [443]}


def test_capture_failure_is_explained_without_gui_advice():
    from six_agent.ops.capture import explain_failure

    err = ("Capturing on 'Wi-Fi: en0'\ndumpcap: You do not have permission to capture on device "
           "\"en0\".\n((cannot open BPF device) /dev/bpf0: Permission denied)\nPlease check...\n\n"
           "If you installed Wireshark using the package from wireshark.org, close this dialog and click")
    code, msg = explain_failure(err, "en0")
    assert code == "capture_permission_denied" and "ChmodBPF" in msg and "dialog" not in msg
    assert explain_failure("dumpcap: There is no device named \"zz0\".", "zz0") == \
        ("capture_failed", "There is no device named \"zz0\".")
