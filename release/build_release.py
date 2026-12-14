#!/usr/bin/env python3
"""Build a Wodan Platform release: wodan-<version>.zip and its manifest.

    python3 release/build_release.py --version 1.3.0 --notes release/notes/1.3.0.md

Run it from a clean checkout of the commit being released. The zip holds the
program files git tracks (never cases, evidence, settings or logs); the
manifest lists every file with its size and SHA-256. Sign the manifest with
sign.py (on the computer holding the release key), then check everything with

    cd "Wodan Launcher" && WODAN_RELEASE=../dist go test -run TestReleaseFiles .

which runs the same checks Wodan itself runs before installing an update.
"""
import argparse, datetime, hashlib, json, os, re, subprocess, sys, zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Kept out of releases: repository plumbing, the demo videos, the release
# tooling itself, and the README files inside the evidence folders (they are
# already there, and updates never write inside those folders).
EXCLUDE_PREFIXES = (".github/", "release/")
EXCLUDE_FILES = {".gitignore", ".gitattributes",
                 "Wodan Forensics/evidence-inbox/README.txt",
                 "Wodan Forensics/evidence-external/README.txt"}
EXCLUDE_SUFFIXES = (".mp4",)
FIXED_TIME = (2026, 1, 1, 0, 0, 0)  # every entry gets the same date: same input, same zip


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
    home_version = open(os.path.join(ROOT, "Wodan Home", "VERSION")).read().strip()
    if home_version != a.version:
        sys.exit(f"Wodan Home/VERSION says {home_version}, not {a.version}: bump it (and rebuild Wodan.exe) first")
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
    for must in ("Wodan.exe", "Wodan Home/VERSION"):
        if must not in paths:
            sys.exit(f"{must} is missing")

    os.makedirs(a.out, exist_ok=True)
    zip_name = f"wodan-{a.version}.zip"
    zip_path = os.path.join(a.out, zip_name)
    files = []
    tmp = zip_path + ".part"
    with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for p in paths:
            full = os.path.join(ROOT, p)
            info = zipfile.ZipInfo(p, FIXED_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            with open(full, "rb") as f:
                data = f.read()
            z.writestr(info, data)
            files.append({"path": p, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()})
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
    man_path = os.path.join(a.out, f"wodan-{a.version}.json")
    with open(man_path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(manifest, f, indent=1, ensure_ascii=False)
        f.write("\n")
    total = sum(f["size"] for f in files)
    print(f"{zip_name}: {len(files)} files, {total / 1e6:.1f} MB -> {manifest['zip']['size'] / 1e6:.1f} MB zipped")
    if remove:
        print(f"removes {len(remove)} file(s) the previous version had: " + ", ".join(remove))
    print(f"next: sign {os.path.basename(man_path)} with sign.py, then check with WODAN_RELEASE")


if __name__ == "__main__":
    main()
