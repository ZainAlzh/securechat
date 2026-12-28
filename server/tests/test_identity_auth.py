# server/tests/test_identity_auth.py
import pytest
from securechat_server.identity_auth import resolve_account, AuthError

IDMAP = {"alice@example.invalid": {"userId": "alice", "role": "owner"},
         "bob@example.invalid": {"userId": "bob", "role": "contractor"},
         "carol@example.invalid": {"userId": "carol", "role": "contractor"}}

def fake_whois(ip):  # injected; returns the tailnet login for a tailnet IP
    return {"UserProfile": {"LoginName": "alice@example.invalid"}}

def test_owner_resolves_over_tailnet():
    acct = resolve_account("100.64.0.30", IDMAP, whois=fake_whois, self_ips={"100.64.0.1"})
    assert acct["userId"] == "alice" and acct["role"] == "owner"

@pytest.mark.parametrize("ip", ["127.0.0.1", "::1", "10.200.0.10", "172.16.0.10", "100.64.0.1"])
def test_local_lan_and_self_are_rejected(ip):
    # a process ON relay-host (a contractor uid) must NOT be resolved as the owner
    with pytest.raises(AuthError):
        resolve_account(ip, IDMAP, whois=fake_whois, self_ips={"100.64.0.1"})

def test_unknown_identity_rejected():
    with pytest.raises(AuthError):
        resolve_account("100.99.99.99", IDMAP,
                        whois=lambda ip: {"UserProfile": {"LoginName": "stranger@x"}},
                        self_ips={"100.64.0.1"})


# --- Regression tests locking in the security-critical properties (quality review #3) ---

@pytest.mark.parametrize("ip", [
    "::ffff:10.200.0.10",     # IPv4-mapped IPv6 of a LAN host
    "::ffff:127.0.0.1",       # IPv4-mapped IPv6 of loopback
    "::ffff:100.64.0.30",  # IPv4-mapped IPv6 of a (would-be) tailnet host
    "fc00::1",                # IPv6 ULA (private)
    "fe80::1",                # IPv6 link-local
    "2606:4700:4700::1111",   # public IPv6
])
def test_ipv6_and_mapped_ipv6_are_not_tailnet(ip):
    # The CGNAT membership test is an IPv4 network, so NO IPv6 form (incl. an
    # IPv4-mapped LAN/loopback address) can pass as a tailnet origin.
    with pytest.raises(AuthError):
        resolve_account(ip, IDMAP, whois=fake_whois, self_ips={"100.64.0.1"})


@pytest.mark.parametrize("ip", ["", "   ", "not-an-ip", "100.64.0.1:443", "10.200.0.1%eth0"])
def test_malformed_ip_fails_closed(ip):
    with pytest.raises(AuthError):
        resolve_account(ip, IDMAP, whois=fake_whois, self_ips=set())


def _raise(exc):
    def _w(ip):
        raise exc
    return _w


@pytest.mark.parametrize("whois", [
    _raise(TimeoutError("whois timed out")),         # subprocess timeout-equivalent
    _raise(RuntimeError("tailscale missing")),        # generic failure
    lambda ip: None,                                  # non-dict result
    lambda ip: {},                                    # no UserProfile
    lambda ip: {"UserProfile": {}},                   # no LoginName
    lambda ip: {"UserProfile": {"LoginName": None}},  # null login
    lambda ip: {"UserProfile": {"LoginName": "   "}}, # whitespace-only login
    lambda ip: {"UserProfile": {"LoginName": 123}},   # non-string login
])
def test_whois_failures_fail_closed(whois):
    # A valid tailnet IP, but any whois failure / unusable login -> AuthError.
    with pytest.raises(AuthError):
        resolve_account("100.64.0.30", IDMAP, whois=whois, self_ips=set())


def test_id_map_is_not_mutated():
    snapshot = {k: dict(v) for k, v in IDMAP.items()}
    acct = resolve_account("100.64.0.30", IDMAP, whois=fake_whois, self_ips=set())
    assert acct["login"] == "alice@example.invalid"  # binding added on the copy
    assert IDMAP == snapshot  # original entries untouched (no 'login' key leaked in)
