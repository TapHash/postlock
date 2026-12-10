package gui

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/ncruces/zenity"

	"postlock/internal/core"
)

const (
	maxRecipientName = 64
	maxRecipientFile = 8 * 1024
	maxRecipients    = 256
)

type recipientRecord struct {
	Name      string `json:"name"`
	PublicKey string `json:"public_key"`
}

type recipientContact struct {
	name        string
	publicKey   string
	key         *core.PublicKey
	fingerprint string
}

func recipientStoreDir(configDir string) string {
	return filepath.Join(configDir, "recipients")
}

func recipientRecordName(publicKey string) string {
	sum := sha256.Sum256([]byte(publicKey))
	return hex.EncodeToString(sum[:]) + ".json"
}

// recipientFingerprint is a verification fingerprint for the exact canonical
// public-key text. It is not a signature or proof of who owns the key.
func recipientFingerprint(publicKey string) string {
	sum := sha256.Sum256([]byte(publicKey))
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

func displayFingerprint(fingerprint string) string {
	var groups []string
	for i := 0; i < len(fingerprint); i += 8 {
		end := min(i+8, len(fingerprint))
		groups = append(groups, fingerprint[i:end])
	}
	return strings.Join(groups, " ")
}

func shortFingerprint(fingerprint string) string {
	if len(fingerprint) > 12 {
		return fingerprint[:12]
	}
	return fingerprint
}

func recipientLabel(contact recipientContact) string {
	return fmt.Sprintf("%s  (%s)", contact.name, shortFingerprint(contact.fingerprint))
}

func normalizeRecipientName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", errors.New("enter a name for this recipient")
	}
	if utf8.RuneCountInString(name) > maxRecipientName {
		return "", fmt.Errorf("recipient names must be %d characters or fewer", maxRecipientName)
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return "", errors.New("recipient names can't contain control characters")
		}
	}
	return name, nil
}

func saveRecipientContact(configDir, name, publicKey string) error {
	name, err := normalizeRecipientName(name)
	if err != nil {
		return err
	}
	key, err := core.ParsePublicKey(publicKey)
	if err != nil {
		return err
	}

	dir := recipientStoreDir(configDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.Marshal(recipientRecord{Name: name, PublicKey: key.String()})
	if err != nil {
		return err
	}
	if len(data) > maxRecipientFile {
		return errors.New("recipient record is unexpectedly large")
	}

	path := filepath.Join(dir, recipientRecordName(key.String()))
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return errors.New("that public key is already saved")
	}
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		_ = f.Close()
		if !ok {
			_ = os.Remove(path)
		}
	}()
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	ok = true
	return nil
}

func listRecipientContacts(configDir string) ([]recipientContact, error) {
	dir := recipientStoreDir(configDir)
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(entries) > maxRecipients {
		return nil, fmt.Errorf("the recipient list has more than %d entries; remove old contacts first", maxRecipients)
	}

	contacts := make([]recipientContact, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(strings.ToLower(entry.Name()), ".json") {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		fi, err := os.Lstat(path)
		if err != nil {
			return nil, err
		}
		if !fi.Mode().IsRegular() {
			continue
		}
		if fi.Size() < 1 || fi.Size() > maxRecipientFile {
			return nil, fmt.Errorf("%s: saved recipient record has an invalid size", entry.Name())
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		var record recipientRecord
		if err := json.Unmarshal(data, &record); err != nil {
			return nil, fmt.Errorf("%s: saved recipient record is damaged", entry.Name())
		}
		name, err := normalizeRecipientName(record.Name)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", entry.Name(), err)
		}
		key, err := core.ParsePublicKey(record.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("%s: saved public key is invalid: %w", entry.Name(), err)
		}
		canonical := key.String()
		if entry.Name() != recipientRecordName(canonical) {
			return nil, fmt.Errorf("%s: saved recipient record doesn't match its public key", entry.Name())
		}
		contacts = append(contacts, recipientContact{
			name:        name,
			publicKey:   canonical,
			key:         key,
			fingerprint: recipientFingerprint(canonical),
		})
	}
	sort.Slice(contacts, func(i, j int) bool {
		return strings.ToLower(contacts[i].name) < strings.ToLower(contacts[j].name)
	})
	return contacts, nil
}

func removeRecipientContact(configDir, publicKey string) error {
	key, err := core.ParsePublicKey(publicKey)
	if err != nil {
		return err
	}
	path := filepath.Join(recipientStoreDir(configDir), recipientRecordName(key.String()))
	if err := os.Remove(path); errors.Is(err, os.ErrNotExist) {
		return errors.New("that recipient isn't saved on this computer")
	} else if err != nil {
		return err
	}
	return nil
}

func confirmRecipientFingerprint(name, publicKey string) bool {
	return zenity.Question(
		fmt.Sprintf("Recipient: %s\n\nPublic-key fingerprint (SHA-256):\n%s\n\nCompare this complete fingerprint with the recipient using a separate trusted channel before sending sensitive files.", name, displayFingerprint(recipientFingerprint(publicKey))),
		dialogOptions(zenity.OKLabel("Continue"), zenity.CancelLabel("Cancel"), zenity.Width(620), zenity.Height(340))...,
	) == nil
}

func addRecipientFlow(configDir string) (*core.PublicKey, bool) {
	name, err := zenity.Entry("Give this recipient a recognizable name (for example, Alice or Finance team).", dialogOptions(zenity.Width(560))...)
	if err != nil {
		return nil, false
	}
	name, err = normalizeRecipientName(name)
	if err != nil {
		warn(err.Error())
		return nil, false
	}
	for {
		text, err := zenity.Entry("Paste the recipient's Postlock public key (it starts with plk1…). Never paste a private key here.", dialogOptions(zenity.Width(620))...)
		if err != nil {
			return nil, false
		}
		key, err := core.ParsePublicKey(text)
		if err != nil {
			showErr(err)
			continue
		}
		if !confirmRecipientFingerprint(name, key.String()) {
			return nil, false
		}
		if err := saveRecipientContact(configDir, name, key.String()); err != nil {
			showErr(err)
			return nil, false
		}
		info(fmt.Sprintf("Saved %s. Its public key is stored locally; no private key or password is saved.\n\nFingerprint:\n%s", name, displayFingerprint(recipientFingerprint(key.String()))))
		return key, true
	}
}

func chooseRecipient(ks core.KeyStore) (core.Secret, string, bool) {
	contacts, err := listRecipientContacts(ks.Dir)
	if err != nil {
		showErr(err)
		return core.Secret{}, "", false
	}
	const (
		useSaved = "Choose a saved recipient"
		useOwn   = "Include my own Postlock key"
		paste    = "Paste a public key once"
		add      = "Add and save a recipient"
	)
	choices := make([]string, 0, 4)
	if len(contacts) > 0 {
		choices = append(choices, useSaved)
	}
	choices = append(choices, useOwn, paste, add)
	choice, err := zenity.List("Choose who can unlock these files.", choices, dialogOptions(
		zenity.OKLabel("Continue"), zenity.CancelLabel("Back"), zenity.Width(560), zenity.Height(300), zenity.DisallowEmpty())...)
	if err != nil {
		return core.Secret{}, "", false
	}

	switch choice {
	case useOwn:
		if !ks.Exists() && !createKeyFlow(ks) {
			return core.Secret{}, "", false
		}
		key, err := ks.PublicKey()
		if err != nil {
			showErr(err)
			return core.Secret{}, "", false
		}
		return core.Secret{Keys: []*core.PublicKey{key}}, "for you", true
	case useSaved:
		labels := make([]string, len(contacts))
		for i, contact := range contacts {
			labels[i] = recipientLabel(contact)
		}
		selected, err := zenity.List("Choose a saved public key.", labels, dialogOptions(
			zenity.OKLabel("Next"), zenity.CancelLabel("Back"), zenity.Width(560), zenity.Height(400), zenity.DisallowEmpty())...)
		if err != nil {
			return core.Secret{}, "", false
		}
		for _, contact := range contacts {
			if recipientLabel(contact) == selected {
				if !confirmRecipientFingerprint(contact.name, contact.publicKey) {
					return core.Secret{}, "", false
				}
				return core.Secret{Keys: []*core.PublicKey{contact.key}}, "for " + contact.name, true
			}
		}
	case paste:
		for {
			text, err := zenity.Entry("Paste the recipient's Postlock public key (plk1…). Never paste a private key here.", dialogOptions(zenity.Width(620))...)
			if err != nil {
				return core.Secret{}, "", false
			}
			key, err := core.ParsePublicKey(text)
			if err != nil {
				showErr(err)
				continue
			}
			if !confirmRecipientFingerprint("One-time recipient", key.String()) {
				return core.Secret{}, "", false
			}
			return core.Secret{Keys: []*core.PublicKey{key}}, "for " + shortKey(key.String()), true
		}
	case add:
		key, ok := addRecipientFlow(ks.Dir)
		if !ok {
			return core.Secret{}, "", false
		}
		contacts, err := listRecipientContacts(ks.Dir)
		if err != nil {
			showErr(err)
			return core.Secret{}, "", false
		}
		for _, contact := range contacts {
			if contact.publicKey == key.String() {
				return core.Secret{Keys: []*core.PublicKey{key}}, "for " + contact.name, true
			}
		}
	}
	return core.Secret{}, "", false
}

func chooseRecipients(ks core.KeyStore) (core.Secret, string, bool) {
	const maxFileRecipients = 16
	var selected []*core.PublicKey
	seen := make(map[string]bool)
	for {
		one, _, ok := chooseRecipient(ks)
		if !ok {
			// Going back while adding another key keeps recipients already chosen.
			if len(selected) > 0 {
				break
			}
			return core.Secret{}, "", false
		}
		if len(one.Keys) != 1 {
			return core.Secret{}, "", false
		}
		key := one.Keys[0]
		fingerprint := key.String()
		if seen[fingerprint] {
			warn("That recipient is already selected.")
			continue
		}
		seen[fingerprint] = true
		selected = append(selected, key)
		if len(selected) == maxFileRecipients {
			break
		}
		err := zenity.Question(
			fmt.Sprintf("Add another recipient?\n\n%d of %d recipients selected. Each recipient will be able to unlock the same files.", len(selected), maxFileRecipients),
			dialogOptions(zenity.OKLabel("Add another"), zenity.ExtraButton("Use selected"), zenity.CancelLabel("Cancel"), zenity.Width(580))...,
		)
		if errors.Is(err, zenity.ErrExtraButton) {
			break
		}
		if err != nil {
			return core.Secret{}, "", false
		}
	}
	if len(selected) == 0 {
		return core.Secret{}, "", false
	}
	if len(selected) == 1 {
		return core.Secret{Keys: selected}, "for one recipient", true
	}
	return core.Secret{Keys: selected}, fmt.Sprintf("for %d recipients", len(selected)), true
}

func recipientMenu() {
	ks, err := core.DefaultKeyStore()
	if err != nil {
		showErr(err)
		return
	}
	for {
		contacts, err := listRecipientContacts(ks.Dir)
		if err != nil {
			showErr(err)
			return
		}
		const (
			addContact    = "Add a recipient"
			importContact = "Import recipients from a file"
			exportBook    = "Export recipient address book"
		)
		choices := []string{addContact, importContact, exportBook}
		for _, contact := range contacts {
			choices = append(choices, recipientLabel(contact))
		}
		choice, err := zenity.List(
			fmt.Sprintf("Saved recipients: %d of %d. These are public keys only; your private key is stored separately.", len(contacts), maxRecipients),
			choices,
			dialogOptions(zenity.OKLabel("Continue"), zenity.CancelLabel("Back"), zenity.Width(600), zenity.Height(460), zenity.DisallowEmpty())...,
		)
		if err != nil {
			return
		}
		switch choice {
		case addContact:
			addRecipientFlow(ks.Dir)
			continue
		case importContact:
			importRecipientFlow(ks.Dir)
			continue
		case exportBook:
			exportRecipientFlow(ks.Dir)
			continue
		}
		var selected *recipientContact
		for i := range contacts {
			if recipientLabel(contacts[i]) == choice {
				selected = &contacts[i]
				break
			}
		}
		if selected == nil {
			continue
		}
		action, err := zenity.List(
			fmt.Sprintf("Manage %s. Removing a saved contact never affects files already locked to this key.", selected.name),
			[]string{"Show fingerprint", "Show public key", "Rename contact", "Remove recipient"},
			dialogOptions(zenity.OKLabel("Continue"), zenity.CancelLabel("Back"), zenity.Width(560), zenity.Height(300), zenity.DisallowEmpty())...,
		)
		if err != nil {
			continue
		}
		switch action {
		case "Show fingerprint":
			info(fmt.Sprintf("Recipient: %s\n\nSHA-256 public-key fingerprint:\n%s\n\nVerify this fingerprint with the recipient over a separate trusted channel.", selected.name, displayFingerprint(selected.fingerprint)))
		case "Show public key":
			zenity.Entry("Public key for "+selected.name+". It is safe to share.", dialogOptions(zenity.EntryText(selected.publicKey), zenity.Width(640))...)
		case "Rename contact":
			name, err := zenity.Entry(
				"Change the local label for "+selected.name+". This does not change the public key.",
				dialogOptions(zenity.EntryText(selected.name), zenity.Width(560))...,
			)
			if err == nil {
				if err := renameRecipientContact(ks.Dir, selected.publicKey, name); err != nil {
					showErr(err)
				} else {
					info("Updated the saved recipient name.")
				}
			}
		case "Remove recipient":
			if zenity.Question(
				fmt.Sprintf("Remove %s from this computer's saved recipients?\n\nThis only removes the local contact. It does not affect the recipient's key or files already locked to it.", selected.name),
				dialogOptions(zenity.OKLabel("Remove"), zenity.CancelLabel("Keep"), zenity.Width(600))...,
			) == nil {
				if err := removeRecipientContact(ks.Dir, selected.publicKey); err != nil {
					showErr(err)
				} else {
					info("Removed " + selected.name + " from saved recipients.")
				}
			}
		}
	}
}

func confirmBatchSelection(action string, paths []string) bool {
	if len(paths) == 0 {
		return false
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s %d selected item(s).\n\n", action, len(paths))
	var files, folders, other int
	var total int64
	for _, path := range paths {
		fi, err := os.Lstat(path)
		if err != nil {
			other++
			continue
		}
		switch {
		case fi.IsDir():
			folders++
		case fi.Mode().IsRegular():
			files++
			total += fi.Size()
		default:
			other++
		}
	}
	fmt.Fprintf(&b, "Selection: %d file(s), %d folder(s)", files, folders)
	if other > 0 {
		fmt.Fprintf(&b, ", %d item(s) that may be skipped", other)
	}
	if total > 0 {
		if folders > 0 {
			fmt.Fprintf(&b, "\nKnown top-level file size: %s (folder contents not counted)", formatSelectionBytes(total))
		} else {
			fmt.Fprintf(&b, "\nCombined file size: %s", formatSelectionBytes(total))
		}
	}
	if folders > 0 {
		b.WriteString("\nFolder contents will be included; their sizes aren't included in this estimate.")
	}
	b.WriteString("\n\nItems:\n")
	for i, path := range paths {
		if i == 10 {
			fmt.Fprintf(&b, "…and %d more item(s)\n", len(paths)-10)
			break
		}
		label := filepath.Base(path)
		fi, err := os.Lstat(path)
		switch {
		case err != nil:
			fmt.Fprintf(&b, "• %s (unavailable)\n", label)
		case fi.IsDir():
			fmt.Fprintf(&b, "• %s (folder)\n", label)
		case fi.Mode().IsRegular():
			fmt.Fprintf(&b, "• %s (%s)\n", label, formatSelectionBytes(fi.Size()))
		default:
			fmt.Fprintf(&b, "• %s (special item)\n", label)
		}
	}
	return zenity.Question(
		b.String(),
		dialogOptions(zenity.OKLabel("Start"), zenity.CancelLabel("Cancel"), zenity.Width(600), zenity.Height(440))...,
	) == nil
}

func formatSelectionBytes(n int64) string {
	units := []string{"bytes", "KB", "MB", "GB", "TB"}
	value := float64(n)
	unit := 0
	for value >= 1024 && unit < len(units)-1 {
		value /= 1024
		unit++
	}
	if unit == 0 {
		return fmt.Sprintf("%d %s", n, units[unit])
	}
	return fmt.Sprintf("%.1f %s", value, units[unit])
}
