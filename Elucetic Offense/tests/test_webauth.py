"""Authenticated web-app testing: header normalisation, injection into web
engine commands, and secret redaction."""

from pathlib import Path

import pytest

from elucetic.engines import get_engine
from elucetic.engines.base import EngineContext
from elucetic.webauth import (
    normalize_auth,
    redact_command,
    redacted_options,
    secret_values,
)


def ctx(tmp_path, **kw):
    d = dict(target="target.test", host="target.test", is_ip=False, options={},
             workdir=tmp_path, wordlist=Path("wordlists/common.txt"),
             upstream={"live_urls": ["https://target.test"]})
    d.update(kw)
    return EngineContext(**d)


# ---- normalisation ------------------------------------------------------

def test_empty_auth_yields_no_headers():
    assert normalize_auth(None) == []
    assert normalize_auth({}) == []
    assert normalize_auth({"bearer": "", "cookie": "", "headers": []}) == []


def test_bearer_cookie_and_custom_headers_in_stable_order():
    headers = normalize_auth({
        "bearer": "abc.def",
        "cookie": "session=xyz; csrf=1",
        "headers": ["X-Api-Key: k123"],
    })
    assert headers == [
        "Authorization: Bearer abc.def",
        "Cookie: session=xyz; csrf=1",
        "X-Api-Key: k123",
    ]


def test_bearer_prefix_is_not_doubled():
    assert normalize_auth({"bearer": "Bearer tok"}) == ["Authorization: Bearer tok"]


def test_stored_form_renormalises_idempotently():
    once = normalize_auth({"bearer": "t", "cookie": "s=1"})
    twice = normalize_auth({"headers": once})
    assert once == twice == ["Authorization: Bearer t", "Cookie: s=1"]


def test_crlf_injection_is_rejected():
    with pytest.raises(ValueError):
        normalize_auth({"cookie": "s=1\r\nX-Evil: 1"})
    with pytest.raises(ValueError):
        normalize_auth({"headers": ["X-A: 1\nX-B: 2"]})


def test_malformed_custom_header_and_bad_name_rejected():
    with pytest.raises(ValueError):
        normalize_auth({"headers": ["no-colon-here"]})
    with pytest.raises(ValueError):
        normalize_auth({"headers": ["Bad Name: v"]})  # space in name


def test_duplicate_header_rejected():
    with pytest.raises(ValueError):
        normalize_auth({"cookie": "s=1", "headers": ["Cookie: t=2"]})


def test_too_many_headers_rejected():
    with pytest.raises(ValueError):
        normalize_auth({"headers": [f"X-H{i}: v" for i in range(25)]})


# ---- injection into engine commands ------------------------------------

@pytest.mark.parametrize("engine_id", ["httpx", "katana", "nuclei", "ffuf"])
def test_web_engines_emit_auth_headers(tmp_path, engine_id):
    headers = ["Authorization: Bearer tok", "Cookie: s=1"]
    c = ctx(tmp_path, auth_headers=headers)
    cmd = get_engine(engine_id).build_command(c, Path(engine_id))
    emitted = [cmd[i + 1] for i, a in enumerate(cmd) if a == "-H"]
    assert emitted == headers


def test_gowitness_uses_its_own_header_flag(tmp_path):
    c = ctx(tmp_path, auth_headers=["Cookie: s=1"])
    cmd = get_engine("gowitness").build_command(c, Path("gowitness"))
    assert cmd[cmd.index("Cookie: s=1") - 1] == "--chrome-header"  # checked against gowitness 3.2.2
    assert "-H" not in cmd


def test_unauthenticated_scan_adds_no_headers(tmp_path):
    cmd = get_engine("httpx").build_command(ctx(tmp_path), Path("httpx"))
    assert "-H" not in cmd


# ---- redaction ----------------------------------------------------------

def test_redact_command_hides_values_but_keeps_names():
    headers = ["Authorization: Bearer secret-token", "Cookie: session=topsecret"]
    cmd = ["nuclei", "-u", "https://target.test", "-H", headers[0], "-H", headers[1]]
    red = redact_command(cmd, headers)
    assert "secret-token" not in " ".join(red)
    assert "topsecret" not in " ".join(red)
    assert "Authorization: <redacted>" in red
    assert "Cookie: <redacted>" in red


def test_redact_command_noop_without_headers():
    cmd = ["httpx", "-u", "target.test"]
    assert redact_command(cmd, []) == cmd


def test_redacted_options_summarises_auth_without_values():
    opts = {"auth": {"headers": ["Authorization: Bearer tok", "Cookie: s=1"]},
            "nuclei": {"rate_limit": 100}}
    out = redacted_options(opts)
    assert out["auth"] == {"headers": ["Authorization", "Cookie"], "header_count": 2}
    assert out["nuclei"] == {"rate_limit": 100}
    assert "tok" not in str(out)


def test_secret_values_longest_first():
    assert secret_values(["A: tok", "B: tokenlong"]) == ["tokenlong", "tok"]
