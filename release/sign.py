#!/usr/bin/env python3
"""Sign a Corvard release manifest with the release key.

    python3 sign.py corvard-1.3.0.json "F:/Project 1/Corvard Release Signing/corvard-release-signing.key"

Writes corvard-1.3.0.json.sig beside the manifest: the Ed25519 signature of the
manifest's exact bytes, in base64. Corvard only installs an update whose
manifest carries a valid signature from this key, so the key file never
leaves the computer it is on, and the manifest must not be edited after
signing (sign it again instead).

Needs: pip install cryptography
"""
import base64, os, sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

# The public key built into Corvard (Corvard Launcher/update.go).
CORVARD_PUBLIC_KEY = "fwBGZAO6lfdbkhBcsTNdz0wM195IpFSmT76+2Qjx/qA="


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    manifest, key_path = sys.argv[1], sys.argv[2]
    with open(key_path, "rb") as f:
        key = serialization.load_pem_private_key(f.read(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        sys.exit("that isn't an Ed25519 key")
    pub = base64.b64encode(key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()
    if pub != CORVARD_PUBLIC_KEY:
        sys.exit("that key isn't the Corvard release key (its public half doesn't match the one built into Corvard)")
    data = open(manifest, "rb").read()
    sig = key.sign(data)
    key.public_key().verify(sig, data)  # raises if anything went wrong
    with open(manifest + ".sig", "w", newline="\n") as f:
        f.write(base64.b64encode(sig).decode() + "\n")
    print(f"signed {os.path.basename(manifest)} -> {os.path.basename(manifest)}.sig")


if __name__ == "__main__":
    main()
