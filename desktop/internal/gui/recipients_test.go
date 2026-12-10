package gui

import (
	"os"
	"path/filepath"
	"testing"

	"postlock/internal/core"
)

func TestRecipientContactsRoundTrip(t *testing.T) {
	id, err := core.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	configDir := t.TempDir()
	publicKey := id.PublicKey().String()

	if err := saveRecipientContact(configDir, "  Finance team  ", publicKey); err != nil {
		t.Fatal(err)
	}
	contacts, err := listRecipientContacts(configDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(contacts) != 1 {
		t.Fatalf("got %d saved contacts, want 1", len(contacts))
	}
	got := contacts[0]
	if got.name != "Finance team" {
		t.Fatalf("name = %q, want Finance team", got.name)
	}
	if got.publicKey != publicKey {
		t.Fatal("saved public key changed")
	}
	if len(got.fingerprint) != 64 {
		t.Fatalf("fingerprint length = %d, want 64", len(got.fingerprint))
	}
	if err := saveRecipientContact(configDir, "Duplicate", publicKey); err == nil {
		t.Fatal("saving the same public key twice unexpectedly succeeded")
	}
	if err := removeRecipientContact(configDir, publicKey); err != nil {
		t.Fatal(err)
	}
	contacts, err = listRecipientContacts(configDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(contacts) != 0 {
		t.Fatalf("got %d contacts after removal, want 0", len(contacts))
	}
}

func TestRecipientContactsRejectInvalidInput(t *testing.T) {
	if _, err := normalizeRecipientName(" "); err == nil {
		t.Fatal("empty recipient name unexpectedly accepted")
	}
	if _, err := normalizeRecipientName("bad\nname"); err == nil {
		t.Fatal("control character in recipient name unexpectedly accepted")
	}
	if err := saveRecipientContact(t.TempDir(), "Alice", "not-a-public-key"); err == nil {
		t.Fatal("invalid public key unexpectedly accepted")
	}
}

func TestRecipientContactsIgnoreNonRecordFilesAndRejectSymlinks(t *testing.T) {
	id, err := core.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	configDir := t.TempDir()
	dir := recipientStoreDir(configDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("not a recipient"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A symlink must never be treated as a saved key record.
	target := filepath.Join(t.TempDir(), "outside.json")
	if err := os.WriteFile(target, []byte(`{"name":"Outside","public_key":"bad"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, "link.json")); err == nil {
		// Symlink creation may be unavailable on Windows without developer mode.
	} else {
		t.Logf("symlinks are unavailable on this platform: %v", err)
	}
	if err := saveRecipientContact(configDir, "Alice", id.PublicKey().String()); err != nil {
		t.Fatal(err)
	}
	contacts, err := listRecipientContacts(configDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(contacts) != 1 || contacts[0].name != "Alice" {
		t.Fatalf("unexpected contacts: %#v", contacts)
	}
}
