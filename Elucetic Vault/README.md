# Elucetic Vault

An encrypted store for the secrets of an engagement or a case: client test
accounts, VPN and Wi-Fi keys, API tokens, router and switch passwords, and
passwords recovered during an investigation. Part of the Elucetic Platform:
`Elucetic.exe` starts it in the background and Elucetic Home has a Vault tile.
Double-clicking `EluceticVault.exe` on its own also works
(http://127.0.0.1:8780/).

It is meant for work secrets kept apart per engagement or case, one folder
each, so they can be removed when the work is done. It does not fill in
passwords in the browser or sync between computers; for personal passwords a
dedicated manager (Bitwarden, KeePassXC) does more.

- **Entries:** logins (username, password, address), keys and tokens, and
  secure notes, each optionally in a folder for its engagement or case.
- **Copy:** the clipboard clears itself after 30 seconds, and copies are
  marked so Windows leaves them out of clipboard history (Win+V) and the
  cloud clipboard (if it can't mark them, it doesn't copy). Each copy carries
  a random private marker; the clipboard is cleared only if that marker is
  still there, so anything you copied since is left alone.
- **Reveal:** shows a secret for 15 seconds.
- **Generator:** 8 to 64 characters (the API allows up to 128) from the OS's
  cryptographic random source, with every chosen kind of character included.
- **Weak secrets** and **found in breaches** are listed on their own.
  *Check for breaches* asks Have I Been Pwned with only the first 5
  characters of each secret's SHA-1 (k-anonymity, with padding); the secret
  never leaves the PC and the match is done locally.
- **Auto-lock** after 1 to 120 idle minutes (10 by default; the API allows up
  to 240), the Lock button, and stopping Elucetic all forget the key. Locking
  also clears the clipboard if it still holds a copied secret.
- **Backup:** downloads the encrypted file; it opens only with the master
  password. Settings also changes the master password.

## How it is protected

- One file, `vault\elucetic.vault`, encrypted with AES-256-GCM. The key is
  derived from the master password with PBKDF2-HMAC-SHA256, 600,000 rounds
  and a random 16-byte salt (Go's standard library; Argon2id would resist
  graphics-card guessing better but needs an outside library). The header
  (format, KDF, rounds, salt, cipher) is authenticated with the data, so
  changing any of it makes the file refuse to open, and files claiming fewer
  than 100,000 rounds are refused.
- Saves can't lose the vault, even if the power goes in the middle of one:
  the new version is written to `elucetic.vault.new` and flushed to disk, the
  current one is copied to `elucetic.vault.bak`, then the new file replaces the
  old in one step. If the vault file is missing, or won't open (a damaged
  file looks like a wrong password to AES-GCM), the complete `.new` or the
  `.bak` is opened instead when it opens with the same password and was made
  under the current master password (recorded, not secret, in
  `elucetic.vault.id`), so a damaged file never rolls back a password change.
  The damaged file is kept aside as `elucetic.vault.damaged-<time>`. A vault is
  never offered for creation over any of these files. A save that fails
  changes nothing, in memory or on disk, and saves past 64 MB are refused so
  the vault always opens again.
- Changing the master password also replaces `elucetic.vault.bak`, so the old
  password stops opening it. Backups you downloaded earlier, and any
  `.damaged-` file, still open with the old password: delete them if that
  matters.
- After 5 wrong master passwords (when unlocking or changing the password),
  further tries wait 5 to 30 seconds. Tries are checked one at a time, so
  sending many at once doesn't get around the wait.
- The master password needs at least 12 characters, and there is no recovery:
  without it, nobody can open the vault.
- The page listens on 127.0.0.1 only; every API call needs the page's token,
  must be addressed to 127.0.0.1 or localhost (DNS rebinding), must not come
  from another website (Sec-Fetch-Site), and changes must be JSON POSTs.
- Reading or changing entries also needs a session key that the page gets
  when it is unlocked with the master password and keeps only in memory (not
  a cookie: cookies are shared by every port on 127.0.0.1). Another program
  that fetches the page gets its token but still needs the master password,
  and reloading the page asks for it again. Locking forgets every session.
- Lists never include secrets or anything derived from them; a secret is sent
  only when revealed or copied. Breach results are tied to the secret checked
  with an HMAC under a random key stored inside the vault.
- The page runs only its own scripts: the Content-Security-Policy allows
  scripts with a nonce that changes on every load, and Vault serves its own
  copy of the Elucetic app switcher, so no script is loaded from another port or
  site. It loads no web fonts or anything else from the internet, and can't
  be framed.
- Limits: while unlocked, the key and the entries are in the program's memory
  (Go cannot reliably wipe memory), so malware running as you could read them;
  locking forgets them. The vault protects secrets at rest and from other
  websites, not from a compromised PC. If Elucetic is stopped within 30 seconds
  of a copy, the clipboard keeps it until something else is copied.

## Build

From any OS, Go 1.27 standard library only:

    python3 ../Elucetic\ Launcher/make_resources.py 1.1.2 --product "Elucetic Vault" --filename EluceticVault.exe --description "Elucetic Vault: encrypted secrets" --out .
    go test ./
    GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags "-s -w -X main.version=1.1.2" -o EluceticVault.exe .

`go run .` on Linux or macOS serves the same page (copying uses the browser).
