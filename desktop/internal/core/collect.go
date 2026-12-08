package core

import (
	"errors"
	"os"
	"strings"

	"filippo.io/age"
)

// Plan groups the identities needed to unlock a set of files.
type Plan struct {
	Password []string // files locked with a password
	PQKey    []string // files locked to post-quantum keys
	Bad      map[string]error
}

// PlanUnlock inspects files and sorts them by what's needed to open them.
func PlanUnlock(paths []string) Plan {
	p := Plan{Bad: map[string]error{}}
	for _, path := range paths {
		fi, err := os.Stat(path)
		if err != nil {
			p.Bad[path] = err
			continue
		}
		if !fi.Mode().IsRegular() {
			p.Bad[path] = errors.New("not a file")
			continue
		}
		k, err := Inspect(path)
		switch {
		case err != nil:
			p.Bad[path] = err
		case k == KindPassword:
			p.Password = append(p.Password, path)
		case k == KindPQKey:
			p.PQKey = append(p.PQKey, path)
		case k == KindNotAge:
			p.Bad[path] = errors.New("not a locked (.age) file")
		default:
			p.Bad[path] = errors.New("locked with a " + k.String() + "; open it with the age tool")
		}
	}
	return p
}

// ParsePublicKey accepts a single post-quantum public key (age1pq1…).
func ParsePublicKey(s string) (*age.HybridRecipient, error) {
	s = strings.TrimSpace(s)
	switch {
	case strings.HasPrefix(s, "age1pq1"):
		r, err := age.ParseHybridRecipient(s)
		if err != nil {
			return nil, errors.New("that public key is malformed (check it was copied completely)")
		}
		return r, nil
	case strings.HasPrefix(s, "age1"):
		return nil, errors.New("that's a classic age key, which isn't post-quantum; ask for their age1pq1… key")
	case strings.HasPrefix(s, "ssh-"):
		return nil, errors.New("SSH keys aren't post-quantum; ask for an age1pq1… key")
	}
	return nil, errors.New("a Postlock public key starts with age1pq1")
}

// PasswordRecipient builds the password recipient used for locking, with
// age's default scrypt work factor (2^18).
func PasswordRecipient(pass string) (age.Recipient, error) {
	if err := CheckPassword(pass); err != nil {
		return nil, err
	}
	return age.NewScryptRecipient(pass)
}

// PasswordIdentity builds the identity used to unlock password files.
func PasswordIdentity(pass string) (age.Identity, error) {
	return age.NewScryptIdentity(pass)
}
