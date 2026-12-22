package main

import "path/filepath"

// A vault opens only with the label it was made with (it is part of the
// encryption's checked data), so the label is read from the file. Vaults
// made before version 2.0 of the platform carry its old name; they get
// today's label when their master password is changed. Removing the old names
// here would lock people out of those vaults.
const (
	appLabel     = "corvard-vault"
	oldAppLabel  = "wodan-vault"
	vaultFile    = "corvard.vault"
	oldVaultFile = "wodan.vault"
)

// vaultPath is the vault file in dir: an existing one under its old name is
// used where it is, with its backups beside it.
func vaultPath(dir string) string {
	p, old := filepath.Join(dir, vaultFile), filepath.Join(dir, oldVaultFile)
	if !NewVault(p).Exists() && NewVault(old).Exists() {
		return old
	}
	return p
}
