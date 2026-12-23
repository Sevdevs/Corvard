#!/usr/bin/env python3
"""Build Elucetic.exe and the Console, Vault and Collect programs.

    python3 release/build_apps.py            # build them into the repository
    python3 release/build_apps.py --check    # are the committed programs exactly this source?

The versions come from the VERSION files. The same source and Go version give
the same bytes on every computer, so anyone can check that the programs in a
release really were built from the published source. (After a version change,
run make_resources.py first: see each app's README.)
"""
import os, pathlib, subprocess, sys, tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
APPS = [("Elucetic Launcher", "Elucetic.exe", False), ("Elucetic Console", "Elucetic Console/EluceticConsole.exe", True),
        ("Elucetic Vault", "Elucetic Vault/EluceticVault.exe", True), ("Elucetic Collect", "Elucetic Collect/EluceticCollect.exe", True)]


def main():
    check = sys.argv[1:] == ["--check"]
    if sys.argv[1:] and not check:
        sys.exit(__doc__)
    env = {**os.environ, "GOOS": "windows", "GOARCH": "amd64", "CGO_ENABLED": "0"}
    wrong = []
    with tempfile.TemporaryDirectory() as tmp:
        for folder, target, has_version in APPS:
            flags = "-s -w"
            if has_version:
                flags += " -X main.version=" + (ROOT / folder / "VERSION").read_text().strip()
            out = pathlib.Path(tmp) / pathlib.Path(target).name
            subprocess.run(["go", "build", "-trimpath", "-buildvcs=false", "-ldflags", flags, "-o", str(out), "."], cwd=ROOT / folder, env=env, check=True)
            if not check:
                (ROOT / target).write_bytes(out.read_bytes())
                print("built", target)
            elif out.read_bytes() == (ROOT / target).read_bytes():
                print("same ", target)
            else:
                wrong.append(target)
    if wrong:
        sys.exit("not what this source builds: " + ", ".join(wrong))


if __name__ == "__main__":
    main()
