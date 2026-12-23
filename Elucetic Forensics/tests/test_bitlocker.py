"""BitLocker: a locked disk is recognised, a key unlocks it, and the key never
leaves Elucetic's key store (not in the database, the custody log, the reports or
any command line)."""

import json
import os
import stat

import pytest

from tests.conftest import DISSECT_ARGS
from tests.test_disk import add, evidence, job
from elucetic import keys
from elucetic.forensics import dissect

KEY = "000000-111111-222222-333333-444444-555555-666666-707707"   # the fake Dissect's key
WRONG = "000000-111111-222222-333333-444444-555555-666666-121121"  # valid form, wrong key
REAL_LOG = ("\x1b[2m2026-12-14T11:19:01.213121Z\x1b[0m [\x1b[31m\x1b[1merror    \x1b[0m] \x1b[1mFailed to open an encrypted "
            "volume <Volume name='part_00100000' size=66060288 fs=None> with volume manager bitlocker: No valid BDE "
            "information found\x1b[0m [\x1b[0m\x1b[1m\x1b[34mdissect.target.volume\x1b[0m]\x1b[0m")


def test_locked_volume_parsed_from_real_dissect_log():
    # Recorded from dissect.target 3.25.1 on a disk with a BitLocker partition.
    assert dissect.locked_volumes(REAL_LOG + "\n" + REAL_LOG) == [
        {"volume": "part_00100000", "manager": "bitlocker", "reason": "No valid BDE information found"}]
    assert dissect.locked_volumes("warning: Failed to find OS plugin") == []


@pytest.mark.parametrize("value,ok", [
    (KEY, True), (KEY.replace("-", ""), True), (" " + KEY.replace("-", " ") + " ", True),
    ("000000-111111-222222-333333-444444-555555-666666-707708", False),   # one digit off
    ("000000-111111-222222-333333-444444-555555-666666", False),          # too short
    ("720896-111111-222222-333333-444444-555555-666666-707707", False),   # beyond 16 bits x 11
])
def test_recovery_key_checksum(value, ok):
    if ok:
        assert keys.normalise_recovery_key(value) == KEY
    else:
        with pytest.raises(keys.KeyProblem):
            keys.normalise_recovery_key(value)


def test_locked_disk_then_unlocked_with_the_key(app_client, case, inbox):
    DISSECT_ARGS.write_text("")
    ev = add(app_client, case, inbox, f"bitlocker-{case['id']}.raw", "disk")
    j = job(app_client, case, "disk_analysis")
    assert j["status"] == "failed"
    assert "encrypted with BitLocker" in j["error"] and "part_00100000 (5.4 GB)" in j["error"]
    assert "recovery key" in j["error"]
    item = evidence(app_client, case, ev)
    assert item["meta"]["encryption"]["locked"][0]["manager"] == "bitlocker" and item["key"] is None

    # A malformed key is refused before it is stored.
    r = app_client.put(f"/api/evidence/{ev}/key", json={"kind": "recovery_key", "value": KEY[:-1] + "8"})
    assert r.status_code == 422 and "Group 8" in r.json()["detail"]

    # A valid but wrong key: still locked, and the message says the key did not work.
    assert app_client.put(f"/api/evidence/{ev}/key", json={"kind": "recovery_key", "value": WRONG}).status_code == 200
    app_client.post(f"/api/evidence/{ev}/analyse")
    j = job(app_client, case, "disk_analysis")
    assert j["status"] == "failed" and "did not unlock it" in j["error"] and keys.fingerprint(WRONG) in j["error"]

    # The right key unlocks it and the analysis runs.
    r = app_client.put(f"/api/evidence/{ev}/key", json={"kind": "recovery_key", "value": KEY.replace("-", "")})
    assert r.status_code == 200 and r.json()["key"] == {"kind": "recovery_key", "label": "BitLocker recovery key",
                                                       "fingerprint": keys.fingerprint(KEY)}
    app_client.post(f"/api/evidence/{ev}/analyse")
    assert job(app_client, case, "disk_analysis")["status"] == "completed"
    item = evidence(app_client, case, ev)
    assert item["meta"]["encryption"]["locked"] == [] and item["meta"]["encryption"]["was_locked"] is True
    assert item["meta"]["system"]["hostname"]

    # Every Dissect call got the key as a file, never on its command line.
    calls = [json.loads(line) for line in DISSECT_ARGS.read_text().splitlines()]
    keyed = [c for c in calls if "-K" in c]
    assert keyed and all(KEY not in " ".join(c) and KEY.replace("-", "") not in " ".join(c) for c in calls)
    kc = keys.keychain(ev)
    assert stat.S_IMODE(os.stat(kc).st_mode) == 0o600 and kc.read_text() == f"bitlocker,recovery_key,,{KEY}\n"

    # The key appears nowhere a reviewer or the database would see it.
    custody = json.dumps(app_client.get(f"/api/evidence/{ev}/custody").json())
    assert "decryption key added" in custody and keys.fingerprint(KEY) in custody
    everything = custody + json.dumps(app_client.get(f"/api/cases/{case['id']}/evidence").json()) \
        + json.dumps(app_client.get(f"/api/cases/{case['id']}/jobs").json()) \
        + app_client.get(f"/api/cases/{case['id']}/report").text
    for secret in (KEY, KEY.replace("-", ""), WRONG):
        assert secret not in everything

    # Removing the key is recorded too.
    app_client.delete(f"/api/evidence/{ev}/key")
    assert keys.keychain(ev) is None
    assert "decryption key removed" in [c["action"] for c in app_client.get(f"/api/evidence/{ev}/custody").json()]


def test_tool_output_never_carries_a_key(tmp_path):
    kc = tmp_path / "k.csv"
    kc.write_text(f"bitlocker,recovery_key,,{KEY}\n")
    import sys
    proc = dissect._run([sys.executable, "-c", f"import sys; print('{KEY}'); sys.stderr.write('{KEY.replace('-', '')}')"],
                        30, kc)
    assert KEY not in proc.stdout and "[key]" in proc.stdout and KEY.replace("-", "") not in proc.stderr
