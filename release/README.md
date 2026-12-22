# Making a Corvard release

Corvard checks GitHub for the latest release of Sevdevs/Wodan and offers it to
the examiner, who chooses whether to install it. A release is three files,
attached to a GitHub release tagged `v<version>`:

| File | What it is |
| --- | --- |
| `corvard-<version>.zip` | The program files (what git tracks, minus repository plumbing and the demo videos) |
| `corvard-<version>.json` | The manifest: version, notes, and every file's size and SHA-256 |
| `corvard-<version>.json.sig` | The manifest's Ed25519 signature, made with the Corvard release key |

Corvard installs nothing unless the signature is valid for the public key built
into Corvard.exe, the manifest names only Corvard's program files, and every file
in the zip matches the manifest.

Version 2.0.0 is the first with Corvard's names (Corvard.exe, "Corvard ..."
folders, `corvard-<version>` files). Only 1.6.0 and later can install it; its
updater moves the old folders over. Publish 1.6.0 first, update to it, and
only then publish 2.0.0. When a git clone moves to 2.0.0, evidence stays in
the old folders and has to be moved by hand; Home says so.

## Steps

1. Bump `Corvard Home/VERSION`, rebuild the Windows resources and `Corvard.exe`
   (see `Corvard Launcher/README.md`), commit and push. CI must be green.
2. Write the notes: `release/notes/<version>.md`, one change per line starting with `- `.
3. Build:
   `python3 release/build_release.py --version 1.3.1 --notes release/notes/1.3.1.md --previous dist/corvard-1.3.0.json`
   (`--previous` lists files the new version no longer has, so updating removes them.)
4. Sign, on the computer that holds the release key (it never leaves it):
   `python sign.py corvard-1.3.1.json "F:/Project 1/Corvard Release Signing/wodan-release-signing.key"`
5. Check with Corvard's own code and key:
   `cd "Corvard Launcher" && WODAN_RELEASE=../dist go test -run TestReleaseFiles -v .`
   Add `WODAN_RELEASE_TRY=<copy of a Corvard Platform folder>` to also install
   it into that copy, check every file, and go back.
6. Create the GitHub release `v1.3.1` (not a draft or pre-release; Corvard ignores
   those) and attach the three files.

Never edit the manifest after signing; build and sign again instead.

## Checking a release

The zip is uncompressed and every entry has the same date and no optional
header fields, so building the same commit always gives exactly the same
bytes. Anyone can check a published release by checking out its commit,
running step 3, and comparing the zip's SHA-256 with the one in the manifest.
