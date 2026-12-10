package gui

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/ncruces/zenity"

	"postlock/internal/core"
)

const (
	recipientBookFormat  = "postlock-recipient-address-book"
	recipientBookVersion = 1
	maxRecipientBookSize = 2 * 1024 * 1024
)

type recipientAddressBook struct {
	Format     string            `json:"format"`
	Version    int               `json:"version"`
	Recipients []recipientRecord `json:"recipients"`
}

// encodeRecipientBook exports public recipient keys only. It never includes
// private identities, passwords, or other local key-store files.
func encodeRecipientBook(configDir string) ([]byte, int, error) {
	contacts, err := listRecipientContacts(configDir)
	if err != nil {
		return nil, 0, err
	}
	book := recipientAddressBook{
		Format:     recipientBookFormat,
		Version:    recipientBookVersion,
		Recipients: make([]recipientRecord, 0, len(contacts)),
	}
	for _, contact := range contacts {
		book.Recipients = append(book.Recipients, recipientRecord{
			Name:      contact.name,
			PublicKey: contact.publicKey,
		})
	}
	data, err := json.MarshalIndent(book, "", "  ")
	if err != nil {
		return nil, 0, err
	}
	data = append(data, '\n')
	if len(data) > maxRecipientBookSize {
		return nil, 0, fmt.Errorf("recipient address book exceeds %d bytes", maxRecipientBookSize)
	}
	return data, len(contacts), nil
}

// writeNewExport writes a same-directory temporary file, then publishes it
// without replacing an existing file. It falls back to rename on filesystems
// that do not support hard links.
func writeNewExport(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".postlock-export-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}()

	if err := tmp.Chmod(0o600); err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Link(tmpPath, path); err == nil {
		return nil
	} else if errors.Is(err, os.ErrExist) {
		return errors.New("a file with that name already exists; choose a new filename")
	} else {
		// Some removable and network filesystems don't support hard links.
		// Match the core file-commit fallback: check the destination, then
		// rename the complete same-directory temporary file into place.
		if _, statErr := os.Lstat(path); statErr == nil {
			return errors.New("a file with that name already exists; choose a new filename")
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return statErr
		}
		if renameErr := os.Rename(tmpPath, path); renameErr != nil {
			return renameErr
		}
		return nil
	}
}

func exportRecipientBook(configDir, path string) (int, error) {
	data, count, err := encodeRecipientBook(configDir)
	if err != nil {
		return 0, err
	}
	if count == 0 {
		return 0, errors.New("there are no saved recipients to export")
	}
	if err := writeNewExport(path, data); err != nil {
		return 0, err
	}
	return count, nil
}

// parseRecipientImport accepts the versioned JSON address-book export and a
// plain-text list. Text files may contain one public key per line, optionally
// prefixed with a friendly name and colon. Lines beginning with # are ignored.
func parseRecipientImport(data []byte) ([]recipientRecord, error) {
	if len(data) == 0 || len(data) > maxRecipientBookSize {
		return nil, fmt.Errorf("recipient import must be between 1 byte and %d bytes", maxRecipientBookSize)
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, errors.New("the selected recipient file is empty")
	}
	var records []recipientRecord
	if trimmed[0] == '{' {
		decoder := json.NewDecoder(bytes.NewReader(trimmed))
		decoder.DisallowUnknownFields()
		var book recipientAddressBook
		if err := decoder.Decode(&book); err != nil {
			return nil, fmt.Errorf("recipient address book is invalid: %w", err)
		}
		if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
			return nil, errors.New("recipient address book contains extra data")
		}
		if book.Format != recipientBookFormat || book.Version != recipientBookVersion {
			return nil, errors.New("unsupported Postlock recipient address-book format or version")
		}
		records = book.Recipients
	} else {
		for _, line := range strings.Split(string(trimmed), "\n") {
			line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			name := ""
			publicKey := line
			if before, after, ok := strings.Cut(line, ":"); ok && strings.TrimSpace(before) != "" && strings.TrimSpace(after) != "" {
				name = strings.TrimSpace(before)
				publicKey = strings.TrimSpace(after)
			}
			if name == "" {
				name = fmt.Sprintf("Imported recipient %d", len(records)+1)
			}
			records = append(records, recipientRecord{Name: name, PublicKey: publicKey})
			if len(records) > maxRecipients {
				return nil, fmt.Errorf("a recipient import can contain at most %d contacts", maxRecipients)
			}
		}
	}
	if len(records) == 0 {
		return nil, errors.New("no recipient public keys were found")
	}
	if len(records) > maxRecipients {
		return nil, fmt.Errorf("a recipient import can contain at most %d contacts", maxRecipients)
	}

	seen := make(map[string]bool, len(records))
	canonical := make([]recipientRecord, 0, len(records))
	for i, record := range records {
		name, err := normalizeRecipientName(record.Name)
		if err != nil {
			return nil, fmt.Errorf("recipient %d: %w", i+1, err)
		}
		key, err := core.ParsePublicKey(record.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("recipient %d (%s): %w", i+1, name, err)
		}
		publicKey := key.String()
		if seen[publicKey] {
			return nil, fmt.Errorf("recipient %d (%s) duplicates a key already in this import", i+1, name)
		}
		seen[publicKey] = true
		canonical = append(canonical, recipientRecord{Name: name, PublicKey: publicKey})
	}
	return canonical, nil
}

// importRecipientRecords validates capacity before writing. Existing keys are
// skipped, never silently renamed or replaced.
func importRecipientRecords(configDir string, records []recipientRecord) (added, duplicates int, err error) {
	existing, err := listRecipientContacts(configDir)
	if err != nil {
		return 0, 0, err
	}
	known := make(map[string]bool, len(existing)+len(records))
	for _, contact := range existing {
		known[contact.publicKey] = true
	}
	toAdd := make([]recipientRecord, 0, len(records))
	for _, record := range records {
		if known[record.PublicKey] {
			duplicates++
			continue
		}
		known[record.PublicKey] = true
		toAdd = append(toAdd, record)
	}
	if len(existing)+len(toAdd) > maxRecipients {
		return 0, duplicates, fmt.Errorf("the address book can hold at most %d recipients", maxRecipients)
	}
	for _, record := range toAdd {
		if err := saveRecipientContact(configDir, record.Name, record.PublicKey); err != nil {
			return added, duplicates, fmt.Errorf("imported %d recipient(s); couldn't save %s: %w", added, record.Name, err)
		}
		added++
	}
	return added, duplicates, nil
}

func renameRecipientContact(configDir, publicKey, newName string) error {
	name, err := normalizeRecipientName(newName)
	if err != nil {
		return err
	}
	key, err := core.ParsePublicKey(publicKey)
	if err != nil {
		return err
	}
	path := filepath.Join(recipientStoreDir(configDir), recipientRecordName(key.String()))
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return errors.New("saved recipient record is not a regular file")
	}
	record := recipientRecord{Name: name, PublicKey: key.String()}
	data, err := json.Marshal(record)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".postlock-recipient-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	ok := false
	defer func() {
		_ = tmp.Close()
		if !ok {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	ok = true
	return nil
}

func importRecipientFlow(configDir string) {
	path, err := zenity.SelectFile(dialogOptions(
		zenity.FileFilters{{Name: "Postlock address book or public-key list", Patterns: []string{"*.json", "*.txt"}, CaseFold: true}},
		zenity.Width(600),
	)...)
	if err != nil {
		return
	}
	fi, err := os.Stat(path)
	if err != nil {
		showErr(err)
		return
	}
	if !fi.Mode().IsRegular() || fi.Size() < 1 || fi.Size() > maxRecipientBookSize {
		showErr(fmt.Errorf("choose a regular recipient file no larger than %d MB", maxRecipientBookSize/(1024*1024)))
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		showErr(err)
		return
	}
	records, err := parseRecipientImport(data)
	if err != nil {
		showErr(err)
		return
	}
	existing, err := listRecipientContacts(configDir)
	if err != nil {
		showErr(err)
		return
	}
	known := make(map[string]bool, len(existing))
	for _, contact := range existing {
		known[contact.publicKey] = true
	}
	newCount, duplicateCount := 0, 0
	for _, record := range records {
		if known[record.PublicKey] {
			duplicateCount++
		} else {
			newCount++
			known[record.PublicKey] = true
		}
	}
	if newCount == 0 {
		info(fmt.Sprintf("All %d recipient(s) in this file are already saved. Nothing changed.", duplicateCount))
		return
	}
	if len(existing)+newCount > maxRecipients {
		showErr(fmt.Errorf("the address book can hold at most %d recipients; this import would exceed that limit", maxRecipients))
		return
	}
	question := fmt.Sprintf("Import %d new public-key contact(s)?", newCount)
	if duplicateCount > 0 {
		question += fmt.Sprintf("\n\n%d duplicate contact(s) will be skipped. Existing names and keys won't be changed.", duplicateCount)
	}
	question += "\n\nOnly public keys and contact names are imported. No private keys or passwords are included."
	if zenity.Question(question, dialogOptions(zenity.OKLabel("Import contacts"), zenity.CancelLabel("Cancel"), zenity.Width(600))...) != nil {
		return
	}
	added, duplicates, err := importRecipientRecords(configDir, records)
	if err != nil {
		showErr(err)
		return
	}
	info(fmt.Sprintf("Imported %d recipient(s). Skipped %d duplicate(s).", added, duplicates))
}

func exportRecipientFlow(configDir string) {
	contacts, err := listRecipientContacts(configDir)
	if err != nil {
		showErr(err)
		return
	}
	if len(contacts) == 0 {
		info("There are no saved recipients to export yet.")
		return
	}
	home, _ := os.UserHomeDir()
	path, err := zenity.SelectFileSave(dialogOptions(
		zenity.Filename(filepath.Join(home, "postlock-recipients.json")),
		zenity.FileFilters{{Name: "Postlock recipient address book", Patterns: []string{"*.json"}, CaseFold: true}},
		zenity.Width(600),
	)...)
	if err != nil {
		return
	}
	count, err := exportRecipientBook(configDir, path)
	if err != nil {
		showErr(err)
		return
	}
	info(fmt.Sprintf("Exported %d public-key contact(s) to:\n%s\n\nThis file contains public keys only. It does not contain your private Postlock key or its passphrase.", count, path))
}
