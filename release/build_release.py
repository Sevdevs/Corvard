#!/usr/bin/env python3
"""Build an Elucetic Platform release: elucetic-<version>.zip and its manifest.

    python3 release/build_release.py --version 1.3.0 --notes release/notes/1.3.0.md

Run it from a clean checkout of the commit being released. The zip holds the
program files git tracks (never cases, evidence, settings or logs); the
manifest lists every file with its size and SHA-256. Sign the manifest with
sign.py (on the computer holding the release key), then check everything with

    cd "Elucetic Launcher" && ELUCETIC_RELEASE=../dist go test -run TestReleaseFiles .

which runs the same checks Elucetic itself runs before installing an update.
"""
import argparse, datetime, hashlib, json, os, re, struct, subprocess, sys, zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Kept out of releases: repository plumbing, the demo videos, the release
# tooling itself, and the README files inside the evidence folders (they are
# already there, and updates never write inside those folders).
EXCLUDE_PREFIXES = (".github/", "release/")
EXCLUDE_FILES = {".gitignore", ".gitattributes",
                 "Elucetic Forensics/evidence-inbox/README.txt",
                 "Elucetic Forensics/evidence-external/README.txt"}
EXCLUDE_SUFFIXES = (".mp4",)
# The zip is uncompressed, with every entry dated 2026-01-01 and nothing
# optional in its headers, so the same files always give the same bytes, on
# any computer and with any tool (release/README.md: checking a release).
DOS_DATE, DOS_TIME = ((2026 - 1980) << 9) | (1 << 5) | 1, 0


def write_zip(path, entries):
    """entries: [(name, data)] in order. Writes a plain stored zip."""
    central, offset = [], 0
    with open(path, "wb") as f:
        for name, data in entries:
            n, crc, size = name.encode("utf-8"), zlib.crc32(data) & 0xFFFFFFFF, len(data)
            head = struct.pack("<IHHHHHIIIHH", 0x04034B50, 10, 0, 0, DOS_TIME, DOS_DATE, crc, size, size, len(n), 0)
            f.write(head + n + data)
            central.append(struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, 10, 10, 0, 0, DOS_TIME, DOS_DATE, crc, size, size,
                                       len(n), 0, 0, 0, 0, 0, offset) + n)
            offset += len(head) + len(n) + size
        cd = b"".join(central)
        f.write(cd + struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, len(entries), len(entries), len(cd), offset, 0))


def git(*args):
    return subprocess.run(["git", *args], cwd=ROOT, check=True, capture_output=True, text=True).stdout


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--version", required=True)
    ap.add_argument("--notes", required=True, help="text file: one change per line, starting with '- '")
    ap.add_argument("--previous", help="the previous release's manifest, to list files this version removes")
    ap.add_argument("--out", default=os.path.join(ROOT, "dist"))
    ap.add_argument("--allow-dirty", action="store_true", help="for trying the tool out only")
    a = ap.parse_args()

    if not re.fullmatch(r"\d{1,4}\.\d{1,4}\.\d{1,4}", a.version):
        sys.exit("version must look like 1.3.0")
    home_version = open(os.path.join(ROOT, "Elucetic Home", "VERSION")).read().strip()
    if home_version != a.version:
        sys.exit(f"Elucetic Home/VERSION says {home_version}, not {a.version}: bump it (and rebuild Elucetic.exe) first")
    if git("status", "--porcelain").strip() and not a.allow_dirty:
        sys.exit("the checkout has uncommitted changes: commit first, so the release is exactly a commit")
    notes = open(a.notes, encoding="utf-8").read().strip()
    if not notes:
        sys.exit("the notes are empty")

    paths = []
    for p in git("ls-files", "-z").split("\0"):
        if not p or p in EXCLUDE_FILES or p.startswith(EXCLUDE_PREFIXES) or p.endswith(EXCLUDE_SUFFIXES):
            continue
        if os.path.islink(os.path.join(ROOT, p)):
            sys.exit(f"{p} is a link; releases hold plain files only")
        paths.append(p)
    paths.sort()
    for must in ("Elucetic.exe", "Elucetic Home/VERSION"):
        if must not in paths:
            sys.exit(f"{must} is missing")

    os.makedirs(a.out, exist_ok=True)
    zip_name = f"elucetic-{a.version}.zip"
    zip_path = os.path.join(a.out, zip_name)
    files, entries = [], []
    for p in paths:
        with open(os.path.join(ROOT, p), "rb") as f:
            data = f.read()
        entries.append((p, data))
        files.append({"path": p, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()})
    if len(entries) >= 0xFFFF or sum(len(d) for _, d in entries) >= 0xFFFFFFFF:
        sys.exit("too big for a plain zip")
    tmp = zip_path + ".part"
    write_zip(tmp, entries)
    os.replace(tmp, zip_path)

    remove = []
    if a.previous:
        prev = json.load(open(a.previous, encoding="utf-8"))
        now = {f["path"] for f in files}
        remove = sorted(f["path"] for f in prev["files"] if f["path"] not in now)

    manifest = {
        "format": 1,
        "version": a.version,
        "released": datetime.date.today().isoformat(),
        "notes": notes,
        "zip": {"name": zip_name, "size": os.path.getsize(zip_path), "sha256": sha256(zip_path)},
        "files": files,
    }
    if remove:
        manifest["remove"] = remove
    man_path = os.path.join(a.out, f"elucetic-{a.version}.json")
    with open(man_path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(manifest, f, indent=1, ensure_ascii=False)
        f.write("\n")
    total = sum(f["size"] for f in files)
    print(f"{zip_name}: {len(files)} files, {total / 1e6:.1f} MB (zip {manifest['zip']['size'] / 1e6:.1f} MB, sha256 {manifest['zip']['sha256']})")
    if remove:
        print(f"removes {len(remove)} file(s) the previous version had: " + ", ".join(remove))
    print(f"next: sign {os.path.basename(man_path)} with sign.py, then check with ELUCETIC_RELEASE")


if __name__ == "__main__":
    main()
