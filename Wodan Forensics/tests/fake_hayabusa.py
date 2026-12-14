#!/usr/bin/env python3
"""Stand-in for Hayabusa 4.4's CLI. `help` prints the real banner line;
`dfir-timeline` writes recorded real output (tests/data/hayabusa-sample.jsonl),
chosen by a marker in the input name, and logs its arguments for the tests."""

import json
import os
import pathlib
import shutil
import sys

HERE = pathlib.Path(os.environ.get("FAKE_HAYABUSA_DATA", ""))
args = sys.argv[1:]
if not args or args[0] == "help":
    print("Hayabusa v4.4.0 - CODE BLUE Release\nYamato Security (https://github.com/Yamato-Security/hayabusa - @SecurityYamato)")
    sys.exit(0)
if args[0] != "dfir-timeline":
    sys.stderr.write(f"error: unrecognized subcommand '{args[0]}'\n")
    sys.exit(2)
log = os.environ.get("FAKE_HAYABUSA_ARGS")
if log:
    with open(log, "a") as fh:
        fh.write(json.dumps(args) + "\n")
target = args[args.index("-d") + 1] if "-d" in args else args[args.index("-f") + 1]
out = pathlib.Path(args[args.index("-o") + 1])
rules = pathlib.Path(args[args.index("-r") + 1])
if not (rules / "config").is_dir():
    sys.stderr.write("Rule directory not found\n")
    sys.exit(1)
names = " ".join(p.name for p in pathlib.Path(target).iterdir()) if pathlib.Path(target).is_dir() else pathlib.Path(target).name
if "broken" in names:
    sys.stderr.write("Failed to parse evtx file: invalid header\n")
    sys.exit(1)
if "quiet" in names:
    sys.exit(0)  # no detections: real Hayabusa may not create the file
shutil.copyfile(HERE / "hayabusa-sample.jsonl", out)
