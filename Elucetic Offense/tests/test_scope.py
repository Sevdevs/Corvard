from elucetic.scope import is_ip, is_valid_target, normalize_target, target_matches


def test_normalize_strips_scheme_port_and_path():
    assert normalize_target("https://Example.COM:8443/login?x=1") == "example.com"
    assert normalize_target("example.com:8080") == "example.com"
    assert normalize_target("example.com/admin") == "example.com"
    assert normalize_target("  10.0.0.5 ") == "10.0.0.5"


def test_normalize_handles_ipv6_with_and_without_brackets_and_port():
    # Bare IPv6 (>1 colon) must not be mistaken for host:port.
    assert normalize_target("2001:DB8::1") == "2001:db8::1"
    # Bracketed IPv6, with and without a port, reduces to the address.
    assert normalize_target("[::1]") == "::1"
    assert normalize_target("[::1]:8765") == "::1"
    assert normalize_target("[2001:db8::1]:443") == "2001:db8::1"
    # URL form with a bracketed IPv6 host + port.
    assert normalize_target("http://[::1]:8765/x") == "::1"


def test_bracketed_ipv6_with_port_is_a_valid_in_scope_target():
    assert is_valid_target("[::1]:8765")
    assert is_ip("[2001:db8::1]:443")
    # Still correctly scope-gated: it matches its own address / network, not others.
    assert target_matches("[2001:db8::1]:443", "2001:db8::/48")
    assert not target_matches("[2001:db8::1]:443", "2001:dead::/48")


def test_domain_scope_covers_subdomains_but_not_lookalikes():
    assert target_matches("example.com", "example.com")
    assert target_matches("api.example.com", "example.com")
    assert target_matches("api.example.com", "*.example.com")
    assert not target_matches("badexample.com", "example.com")
    assert not target_matches("example.com.evil.net", "example.com")


def test_ip_scope_and_cidr():
    assert target_matches("10.0.0.5", "10.0.0.0/24")
    assert target_matches("10.0.0.5", "10.0.0.5")
    assert not target_matches("10.0.1.5", "10.0.0.0/24")
    assert not target_matches("10.0.0.5", "example.com")
    assert not target_matches("example.com", "10.0.0.0/24")


def test_target_validation():
    assert is_valid_target("example.com")
    assert is_valid_target("https://example.com/path")
    assert is_valid_target("192.168.1.10")
    assert not is_valid_target("10.0.0.0/24")  # ranges are not single targets
    assert not is_valid_target("not a host")
    assert not is_valid_target("")
