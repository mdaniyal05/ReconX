import ipaddress

import pytest

from reconx.core.audit_log import AuditLog
from reconx.core.exceptions import AuthorizationDeclined, ScopeError
from reconx.core.scope_guard import ScopeGuard, ScopePolicy


def build_guard(tmp_path, answer="y", resolver=None):
    audit = AuditLog(tmp_path / "audit.jsonl")
    policy = ScopePolicy.from_defaults()
    guard = ScopeGuard(
        policy=policy,
        audit_log=audit,
        prompt=lambda _message: answer,
        resolver=resolver or (lambda host: [ipaddress.ip_address("192.168.56.10")]),
    )
    return guard, policy, audit


def test_private_ip_is_authorized(tmp_path):
    guard, _policy, audit = build_guard(tmp_path)
    resolved = guard.authorize("192.168.56.101")
    assert resolved.kind == "host"
    entries = audit.read_entries()
    assert entries[-1]["outcome"] == "authorized"


def test_public_ip_is_rejected(tmp_path):
    guard, _policy, audit = build_guard(tmp_path)
    with pytest.raises(ScopeError):
        guard.authorize("8.8.8.8")
    assert audit.read_entries()[-1]["outcome"] == "refused-out-of-scope"


def test_private_network_in_scope(tmp_path):
    guard, _policy, _audit = build_guard(tmp_path)
    resolved = guard.authorize("192.168.56.0/24")
    assert resolved.kind == "network"


def test_public_network_rejected(tmp_path):
    guard, _policy, _audit = build_guard(tmp_path)
    with pytest.raises(ScopeError):
        guard.authorize("8.8.8.0/24")


def test_declined_confirmation_raises(tmp_path):
    guard, _policy, audit = build_guard(tmp_path, answer="n")
    with pytest.raises(AuthorizationDeclined):
        guard.authorize("10.0.0.5")
    assert audit.read_entries()[-1]["outcome"] == "declined"


def test_assume_yes_skips_prompt(tmp_path):
    def refusing_prompt(_message):
        raise AssertionError("prompt should not be called")

    audit = AuditLog(tmp_path / "audit.jsonl")
    guard = ScopeGuard(ScopePolicy.from_defaults(), audit, prompt=refusing_prompt)
    resolved = guard.authorize("127.0.0.1", assume_yes=True)
    assert resolved.addresses[0] == ipaddress.ip_address("127.0.0.1")


def test_hostname_resolving_to_public_is_rejected(tmp_path):
    resolver = lambda host: [ipaddress.ip_address("93.184.216.34")]
    guard, _policy, _audit = build_guard(tmp_path, resolver=resolver)
    with pytest.raises(ScopeError):
        guard.authorize("example.com")


def test_allowlisted_host_is_permitted(tmp_path):
    resolver = lambda host: [ipaddress.ip_address("93.184.216.34")]
    guard, policy, _audit = build_guard(tmp_path, resolver=resolver)
    policy.add_host("approved.lab")
    resolved = guard.authorize("approved.lab")
    assert resolved.hostname == "approved.lab"
