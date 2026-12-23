import os
import stat
import sys
import time
from pathlib import Path

import pytest

from elucetic.engines import get_engine
from elucetic.engines.base import EngineContext, run_process, strip_ansi


def ctx(tmp_path, **kw):
    defaults = dict(target="target.test", host="target.test", is_ip=False, options={},
                    workdir=tmp_path, wordlist=Path("wordlists/common.txt"))
    defaults.update(kw)
    return EngineContext(**defaults)


def test_ansi_codes_are_stripped_before_parsing():
    assert strip_ansi("\x1b[1;33m[+]\x1b[0m done") == "[+] done"


def test_nmap_progress_maps_phases_to_overall_percent():
    e = get_engine("nmap")
    assert e.parse_progress("Connect Scan Timing: About 50.00% done; ETC: 12:00")[0] == 30
    assert e.parse_progress("Service scan Timing: About 50.00% done; ETC: 12:00")[0] == 80
    assert e.parse_progress("Nmap scan report for x") is None


def test_nuclei_progress_reads_stats_json_and_ignores_results():
    e = get_engine("nuclei")
    pct, label = e.parse_progress('{"percent":"42","requests":"420","total":"1000","matched":"3"}')
    assert pct == 42 and "420/1000" in label and "3 matched" in label
    assert e.parse_progress('{"template-id":"x","info":{}}') is None


def test_ffuf_progress_from_carriage_return_lines():
    e = get_engine("ffuf")
    pct, label = e.parse_progress(":: Progress: [250/1000] :: Job [1/1] :: 312 req/sec :: Duration: [0:00:01]")
    assert pct == 25 and "312 req/s" in label


def test_option_validation_rejects_injection_attempts():
    with pytest.raises(ValueError):
        get_engine("nmap").validate_options({"ports": "80;rm -rf /"})
    with pytest.raises(ValueError):
        get_engine("nuclei").validate_options({"tags": "cve -exec"})
    with pytest.raises(ValueError):
        get_engine("ffuf").validate_options({"extensions": ".php;id"})


def test_nuclei_excludes_unsafe_tags_unless_opted_in(tmp_path):
    e = get_engine("nuclei")
    cmd = e.build_command(ctx(tmp_path, upstream={"live_urls": ["https://target.test"]}), Path("nuclei"))
    assert "-etags" in cmd and "intrusive" in cmd[cmd.index("-etags") + 1]
    cmd = e.build_command(ctx(tmp_path, options={"include_intrusive": True}), Path("nuclei"))
    assert "-etags" not in cmd


def test_downstream_engines_use_httpx_live_urls(tmp_path):
    c = ctx(tmp_path, upstream={"live_urls": ["https://target.test", "http://target.test:8080", "https://other.test"]})
    assert c.base_urls() == ["https://target.test", "http://target.test:8080"]
    # Without httpx, both schemes are tried rather than guessing one.
    assert ctx(tmp_path).base_urls() == ["https://target.test", "http://target.test"]
    assert ctx(tmp_path, target="http://target.test:8080").base_urls() == ["http://target.test:8080"]


def test_nmap_reports_an_unreachable_host_explicitly(tmp_path):
    (tmp_path / "nmap.xml").write_text(
        '<nmaprun><scaninfo numservices="1000"/><host><address addr="1.2.3.4" addrtype="ipv4"/>'
        '<ports><extraports state="filtered" count="1000"/></ports></host></nmaprun>')
    res = get_engine("nmap").parse_results(ctx(tmp_path))
    assert len(res.findings) == 1
    f = res.findings[0]
    assert "unreachable" in f.title and "1000 filtered" in f.evidence


def test_nmap_distinguishes_closed_from_filtered(tmp_path):
    (tmp_path / "nmap.xml").write_text(
        '<nmaprun><scaninfo numservices="100"/><host><address addr="1.2.3.4" addrtype="ipv4"/>'
        '<ports><extraports state="closed" count="98"/><extraports state="filtered" count="2"/></ports></host></nmaprun>')
    f = get_engine("nmap").parse_results(ctx(tmp_path)).findings[0]
    assert f.title == "No open ports found"


def test_nmap_with_open_ports_adds_no_reachability_finding(tmp_path):
    (tmp_path / "nmap.xml").write_text(
        '<nmaprun><host><address addr="1.2.3.4" addrtype="ipv4"/><ports>'
        '<extraports state="closed" count="999"/>'
        '<port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port></ports></host></nmaprun>')
    titles = [f.title for f in get_engine("nmap").parse_results(ctx(tmp_path)).findings]
    assert titles == ["Open port 80/tcp: http"]


def test_nmap_no_longer_hides_hosts_with_open_flag(tmp_path):
    assert "--open" not in get_engine("nmap").build_command(ctx(tmp_path), Path("nmap"))


def test_signature_rejects_a_different_program_with_the_same_name(tmp_path):
    # Python's own `httpx` package installs an `httpx` command too.
    impostor = tmp_path / "httpx"
    impostor.write_text(f"#!{sys.executable}\nprint('Usage: httpx [OPTIONS] URL')\n")
    impostor.chmod(impostor.stat().st_mode | stat.S_IEXEC)
    e = get_engine("httpx")
    assert e._probe_version(impostor) is None


def test_runner_kills_a_process_that_exceeds_its_time_limit(tmp_path):
    started = time.monotonic()
    out = run_process(
        [sys.executable, "-c", "import time\nwhile True:\n print('tick', flush=True); time.sleep(0.1)"],
        cwd=tmp_path, log_path=tmp_path / "log.txt", on_line=lambda l: None,
        should_cancel=lambda: False, timeout_seconds=1.0,
    )
    assert out.reason == "timed_out"
    assert time.monotonic() - started < 8


def test_runner_cancels_and_streams_lines(tmp_path):
    seen = []
    flag = {"stop": False}

    def on_line(line):
        seen.append(line)
        if len(seen) >= 3:
            flag["stop"] = True

    out = run_process(
        [sys.executable, "-c", "import time,sys\nwhile True:\n sys.stdout.write('step\\r'); sys.stdout.flush(); time.sleep(0.05)"],
        cwd=tmp_path, log_path=tmp_path / "log.txt", on_line=on_line,
        should_cancel=lambda: flag["stop"], timeout_seconds=20, cancel_poll=0.1,
    )
    assert out.reason == "cancelled"
    assert seen[:3] == ["step", "step", "step"]
