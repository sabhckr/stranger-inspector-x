from datetime import timedelta

import pytest

from strangerx.core.errors import IntrusivenessDenied, ScopeViolation, ValidationFailed
from strangerx.core.ids import utcnow
from strangerx.core.scope import Intrusiveness, ScopeGuard, ScopeRule, normalize_host_pattern


def rule(**kw):
    base = dict(authorization_id="auth_1", host_patterns=("app.example.com", "*.api.example.com"),
                environment="production", max_intrusiveness=Intrusiveness.safe)
    base.update(kw)
    return ScopeRule(**base)


@pytest.mark.parametrize("bad", ["*", "*.*", "a*.example.com", "*.com", "exa mple.com", ""])
def test_too_broad_or_invalid_patterns_rejected(bad):
    with pytest.raises(ValidationFailed):
        normalize_host_pattern(bad)


def test_pattern_normalization():
    assert normalize_host_pattern("App.Example.COM.") == "app.example.com"
    assert normalize_host_pattern("[::1]") == "::1"
    assert normalize_host_pattern("*.example.com") == "*.example.com"


def test_exact_and_wildcard_matching():
    g = ScopeGuard([rule()])
    assert g.evaluate("https://app.example.com/x").allowed
    assert g.evaluate("https://v1.api.example.com/").allowed
    assert not g.evaluate("https://api.example.com/").allowed  # wildcard excludes apex
    assert not g.evaluate("https://evil-app.example.com/").allowed
    assert not g.evaluate("https://app.example.com.evil.net/").allowed


def test_unknown_host_raises_scope_violation_with_hint():
    with pytest.raises(ScopeViolation) as exc:
        ScopeGuard([rule()]).require("https://other.example.org/")
    assert exc.value.hint


def test_intrusiveness_ladder():
    g = ScopeGuard([rule(max_intrusiveness=Intrusiveness.safe)])
    with pytest.raises(IntrusivenessDenied):
        g.require("https://app.example.com/", Intrusiveness.active)


def test_intrusive_never_allowed_on_production_even_if_rule_says_so():
    g = ScopeGuard([rule(max_intrusiveness=Intrusiveness.intrusive)])
    assert not g.evaluate("https://app.example.com/", Intrusiveness.intrusive).allowed
    g2 = ScopeGuard([rule(max_intrusiveness=Intrusiveness.intrusive, environment="staging")])
    assert g2.evaluate("https://app.example.com/", Intrusiveness.intrusive).allowed


def test_revoked_and_expired_rules_ignored():
    now = utcnow()
    assert not ScopeGuard([rule(revoked=True)]).evaluate("https://app.example.com/").allowed
    assert not ScopeGuard([rule(valid_until=now - timedelta(seconds=1))]).evaluate(
        "https://app.example.com/").allowed
    assert not ScopeGuard([rule(valid_from=now + timedelta(hours=1))]).evaluate(
        "https://app.example.com/").allowed


def test_scheme_and_port_restrictions():
    g = ScopeGuard([rule(schemes=("https",), ports=(443,))])
    assert g.evaluate("https://app.example.com/").allowed
    assert not g.evaluate("http://app.example.com/").allowed
    assert not g.evaluate("https://app.example.com:8443/").allowed
    assert not g.evaluate("ftp://app.example.com/").allowed
    assert not g.evaluate("not a url").allowed
