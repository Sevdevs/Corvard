# Making an Elucetic release

Elucetic checks GitHub for the latest release of Sevdevs/Elucetic and offers it to
the examiner, who chooses whether to install it. A release is three files,
attached to a GitHub release tagged `v<version>`:

| File | What it is |
| --- | --- |
| `elucetic-<version>.zip` | The program files (what git tracks, minus repository plumbing and the demo videos) |
| `elucetic-<version>.json` | The manifest: version, notes, and every file's size and SHA-256 |
| `elucetic-<version>.json.sig` | The manifest's Ed25519 signature, made with the Elucetic release key |

Elucetic installs nothing unless the signature is valid for the public key built
into Elucetic.exe, the manifest names only Elucetic's program files, and every file
in the zip matches the manifest.

## Steps

1. Bump `Elucetic Home/VERSION`, rebuild the Windows resources and `Elucetic.exe`
   (see `Elucetic Launcher/README.md`), commit and push. CI must be green.
2. Write the notes: `release/notes/<version>.md`, one change per line starting with `- `.
3. Build:
   `python3 release/build_release.py --version 1.3.1 --notes release/notes/1.3.1.md --previous dist/elucetic-1.3.0.json`
   (`--previous` lists files the new version no longer has, so updating removes them.)
4. Sign, on the computer that holds the release key (it never leaves it):
   `python sign.py elucetic-1.3.1.json "F:/Elucetic Release Signing/elucetic-release-signing.key"`
5. Check with Elucetic's own code and key:
   `cd "Elucetic Launcher" && ELUCETIC_RELEASE=../dist go test -run TestReleaseFiles -v .`
   Add `ELUCETIC_RELEASE_TRY=<copy of an Elucetic Platform folder>` to also install
   it into that copy, check every file, and go back.
6. Create the GitHub release `v1.3.1` (not a draft or pre-release; Elucetic ignores
   those) and attach the three files.

Never edit the manifest after signing; build and sign again instead.

## Checking a release

The zip is uncompressed and every entry has the same date and no optional
header fields, so building the same commit always gives exactly the same
bytes. Anyone can check a published release by checking out its commit,
running step 3, and comparing the zip's SHA-256 with the one in the manifest.
