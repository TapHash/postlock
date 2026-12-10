package gui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"postlock/internal/core"
)

func newRecipientForTest(t *testing.T, name string) recipientRecord {
	t.Helper()
	id, err := core.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return recipientRecord{Name: name, PublicKey: id.PublicKey().String()}
}

func TestRecipientAddressBookImportExportRoundTrip(t *testing.T) {
	sourceDir := t.TempDir()
	records := []recipientRecord{
		newRecipientForTest(t, "Alice"),
		newRecipientForTest(t, "Finance team"),
	}
	for _, record := range records {
		if err := saveRecipientContact(sourceDir, record.Name, record.PublicKey); err != nil {
			t.Fatal(err)
		}
	}

	data, count, err := encodeRecipientBook(sourceDir)
	if err != nil {
		t.Fatal(err)
	}
	if count != len(records) {
		t.Fatalf("exported %d contacts, want %d", count, len(records))
	}
	exportPath := filepath.Join(t.TempDir(), "postlock-recipients.json")
	written, err := exportRecipientBook(sourceDir, exportPath)
	if err != nil {
		t.Fatal(err)
	}
	if written != len(records) {
		t.Fatalf("wrote %d contacts, want %d", written, len(records))
	}
	exported, err := os.ReadFile(exportPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(exported) != string(data) {
		t.Fatal("saved export differs from the encoded recipient address book")
	}
	parsed, err := parseRecipientImport(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(parsed) != len(records) {
		t.Fatalf("parsed %d contacts, want %d", len(parsed), len(records))
	}

	targetDir := t.TempDir()
	added, duplicates, err := importRecipientRecords(targetDir, parsed)
	if err != nil {
		t.Fatal(err)
	}
	if added != 2 || duplicates != 0 {
		t.Fatalf("import result = %d added, %d duplicates; want 2, 0", added, duplicates)
	}
	// Re-imports are safe and never overwrite saved labels.
	added, duplicates, err = importRecipientRecords(targetDir, parsed)
	if err != nil {
		t.Fatal(err)
	}
	if added != 0 || duplicates != 2 {
		t.Fatalf("repeat import result = %d added, %d duplicates; want 0, 2", added, duplicates)
	}
	contacts, err := listRecipientContacts(targetDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(contacts) != 2 || contacts[0].name != "Alice" || contacts[1].name != "Finance team" {
		t.Fatalf("unexpected imported contacts: %#v", contacts)
	}
}

func TestRecipientAddressBookFileExportDoesNotOverwrite(t *testing.T) {
	configDir := t.TempDir()
	record := newRecipientForTest(t, "Alice")
	if err := saveRecipientContact(configDir, record.Name, record.PublicKey); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "recipients.json")
	if err := os.WriteFile(path, []byte("keep this file"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := exportRecipientBook(configDir, path); err == nil {
		t.Fatal("export unexpectedly replaced an existing file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "keep this file" {
		t.Fatalf("existing file changed: %q", data)
	}
}

func TestRecipientTextImport(t *testing.T) {
	alice := newRecipientForTest(t, "Alice")
	bob := newRecipientForTest(t, "Bob")
	input := []byte("# Postlock public recipients\nAlice: " + alice.PublicKey + "\n" + bob.PublicKey + "\n")
	records, err := parseRecipientImport(input)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 2 {
		t.Fatalf("parsed %d recipients, want 2", len(records))
	}
	if records[0].Name != "Alice" || records[1].Name != "Imported recipient 2" {
		t.Fatalf("unexpected imported names: %#v", records)
	}
	if records[0].PublicKey != alice.PublicKey || records[1].PublicKey != bob.PublicKey {
		t.Fatal("public keys changed during text import")
	}
}

func TestRecipientAddressBookRejectsUnsupportedOrInvalidBooks(t *testing.T) {
	for name, input := range map[string][]byte{
		"unsupported version": []byte(`{"format":"postlock-recipient-address-book","version":2,"recipients":[]}`),
		"unknown field":        []byte(`{"format":"postlock-recipient-address-book","version":1,"recipients":[],"private_key":"never"}`),
		"bad key":              []byte(`{"format":"postlock-recipient-address-book","version":1,"recipients":[{"name":"Alice","public_key":"not-a-key"}]}`),
		"empty":                []byte("  "),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := parseRecipientImport(input); err == nil {
				t.Fatal("invalid address book unexpectedly accepted")
			}
		})
	}
	if _, err := parseRecipientImport([]byte(strings.Repeat("x", maxRecipientBookSize+1))); err == nil {
		t.Fatal("oversized recipient import unexpectedly accepted")
	}
}

func TestRenameRecipientContact(t *testing.T) {
	configDir := t.TempDir()
	record := newRecipientForTest(t, "Old name")
	if err := saveRecipientContact(configDir, record.Name, record.PublicKey); err != nil {
		t.Fatal(err)
	}
	before, err := listRecipientContacts(configDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := renameRecipientContact(configDir, record.PublicKey, "New name"); err != nil {
		t.Fatal(err)
	}
	after, err := listRecipientContacts(configDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != 1 || after[0].name != "New name" {
		t.Fatalf("renamed contacts = %#v", after)
	}
	if after[0].publicKey != before[0].publicKey || after[0].fingerprint != before[0].fingerprint {
		t.Fatal("renaming changed the recipient public key or fingerprint")
	}
	if err := renameRecipientContact(configDir, record.PublicKey, "bad\nname"); err == nil {
		t.Fatal("invalid recipient name unexpectedly accepted")
	}
}
