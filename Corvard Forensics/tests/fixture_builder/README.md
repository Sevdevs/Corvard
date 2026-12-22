# Test fixtures

`tests/data/` holds real tool output recorded from real data, replayed by small
fake binaries (`tests/fake_*.py`) so the suite runs anywhere without the tools.

The optional integration tests run the real tools. They are skipped unless their environment variables are set:

| Test | Variables |
|---|---|
| Hayabusa | `WODAN_REAL_HAYABUSA` (binary), `WODAN_REAL_RULES` (hayabusa-rules checkout), `WODAN_REAL_EVTX` (EVTX-ATTACK-SAMPLES) |
| Dissect | `WODAN_REAL_DISSECT` (folder with target-info/query/fs), `WODAN_REAL_IMAGES` (triage.zip, disk.raw, evidence.E01) |

`build_windows_fixture.py` builds the triage collection:
1. It takes real registry hives from regipy (MIT) and real prefetch files from Eric Zimmerman's Prefetch tests (MIT).
2. It adds intrusion artefacts written in their genuine Windows formats.

The disk images are made from that folder with `mkntfs`/`ntfs-3g`, `sfdisk` and `ewfacquire -S 1MiB` (14 E01 segments).
