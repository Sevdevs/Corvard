# Making a Corvard release

Corvard checks GitHub for the latest release of Sevdevs/Corvard and offers it to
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

Version 2.0.0 is the first under this name. An install from before 1.6.0 can't
update to it and is replaced by hand: unzip 2.0.0 into a new folder and move
the evidence, `.env` files and vault over. Home names any folder that still
holds data.

## Steps

1. Bump `Corvard Home/VERSION`, rebuild the Windows resources and `Corvard.exe`
   (see `Corvard Launcher/README.md`), commit and push. CI must be green.
2. Write the notes: `release/notes/<version>.md`, one change per line starting with `- `.
3. Build:
   `python3 release/build_release.py --version 1.3.1 --notes release/notes/1.3.1.md --previous dist/corvard-1.3.0.json`
   (`--previous` lists files the new version no longer has, so updating removes them.)
4. Sign, on the computer that holds the release key (it never leaves it):
   `python sign.py corvard-1.3.1.json "F:/Project 1/Corvard Release Signing/corvard-release-signing.key"`
5. Check with Corvard's own code and key:
   `cd "Corvard Launcher" && CORVARD_RELEASE=../dist go test -run TestReleaseFiles -v .`
   Add `CORVARD_RELEASE_TRY=<copy of a Corvard Platform folder>` to also install
   it into that copy, check every file, and go back.
6. Create the GitHub release `v1.3.1` (not a draft or pre-release; Corvard ignores
   those) and attach the three files.

Never edit the manifest after signing; build and sign again instead.

## Checking a release

The zip is uncompressed and every entry has the same date and no optional
header fields, so building the same commit always gives exactly the same
bytes. Anyone can check a published release by checking out its commit,
running step 3, and comparing the zip's SHA-256 with the one in the manifest.
