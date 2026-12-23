#!/usr/bin/env python3
"""Stand-in for Dissect 3.25's target-info / target-query / target-fs. Replays
real output recorded from a Windows triage collection (tests/data/dissect).
Which tool it acts as comes from its file name; scenarios from the target's name."""

import gzip
import json
import os
import pathlib
import sys

DATA = pathlib.Path(os.environ["FAKE_DISSECT_DATA"])
tool = pathlib.Path(sys.argv[0]).name
args = sys.argv[1:]
if "--version" in args:
    print("dissect.target version 3.25.1")
    sys.exit(0)
target = next(a for a in reversed(args) if not a.startswith("-")) if tool != "target-fs" else \
    [a for a in args if not a.startswith("-")][0]
name = pathlib.Path(target).name.lower()

# Every call is logged, so tests can check how Elucetic ran the tools.
if os.environ.get("FAKE_DISSECT_ARGS"):
    with open(os.environ["FAKE_DISSECT_ARGS"], "a") as fh:
        fh.write(json.dumps([tool] + args) + "\n")

# BitLocker: unlocked only by a keychain file (-K) holding the right key.
TEST_KEY = "000000-111111-222222-333333-444444-555555-666666-707707"
unlocked = False
if "-K" in args:
    rows = pathlib.Path(args[args.index("-K") + 1]).read_text().splitlines()
    unlocked = any(r.split(",")[-1].strip('"') == TEST_KEY for r in rows)
LOCKED_LOG = ("\x1b[2m2026-12-14T11:15:15.405319Z\x1b[0m [\x1b[31m\x1b[1merror    \x1b[0m] \x1b[1mFailed to open an encrypted "
              "volume <Volume name='part_00100000' size=5368709120 fs=None> with volume manager bitlocker: Failed to unlock "
              "BDE volume\x1b[0m [\x1b[0m\x1b[1m\x1b[34mdissect.target.volume\x1b[0m]\x1b[0m\n")
if "bitlocker" in name and not unlocked and tool != "target-info":
    sys.exit(0)  # a locked disk: nothing to read

if "datadrive" in name and tool != "target-info":
    sys.exit(0)  # no Windows: every source is empty

if tool == "target-info":
    info = json.loads((DATA / "target-info.json").read_text())
    if "nowindows" in name:
        info.update(os_family="default", os_version=None, hostname=None, mounts=[],
                    volumes=[{"name": None, "size": 100000, "fs": None}])
    if "datadrive" in name:  # as real Dissect 3.25.1 describes a GPT disk with one NTFS volume and no Windows
        info = {"disks": [{"type": "raw", "size": 67108864}],
                "volumes": [{"name": "Basic data partition", "size": 65011200, "fs": "ntfs"}],
                "mounts": [{"fs": "ntfs", "path": "/"}], "children": [], "hostname": None, "domain": None, "ips": [],
                "os_family": "default", "os_version": None, "architecture": None, "language": [], "timezone": None,
                "install_date": None, "last_activity": None}
    if "bitlocker" in name and not unlocked:
        info.update(os_family="default", mounts=[], volumes=[{"name": "part_00100000", "size": 5 << 30, "fs": None}])
        if "-q" not in args:  # like real Dissect: the volume error appears only without -q
            sys.stderr.write(LOCKED_LOG)
    print(json.dumps(info))
elif tool == "target-query":
    function = args[args.index("-f") + 1]
    if "badplugin" in name and function == "usb":
        sys.stderr.write("[error] usb: KeyError: 'Enum'\n")
        sys.exit(1)
    if function == "amcache.application_files":  # real Dissect 3.25 crashes on this hive, exactly like this
        sys.stderr.write('Traceback (most recent call last):\n  File "flow/record/base.py", line 196, in __setattr__\n'
                         "    v = field_type(v)\nValueError: invalid literal for int() with base 10: '0x7fac0'\n")
        sys.exit(1)
    path = DATA / f"{function}.jsonl.gz"
    if path.exists():
        sys.stdout.write(gzip.open(path, "rt").read())
elif tool == "target-fs":
    out = pathlib.Path(args[args.index("-o") + 1])
    if "nologs" in name:
        print("[!] Path doesn't exist")
        sys.exit(1)
    out.mkdir(parents=True, exist_ok=True)
    (out / "Security.evtx").write_bytes(b"ElfFile\x00" + b"\x00" * 64)
    print(f"/sysvol/windows/system32/winevt/logs/Security.evtx -> {out / 'Security.evtx'}")
