package core

import (
	"errors"
	"os"
)

// Plan groups files by what's needed to unlock them.
type Plan struct {
	Password []string // files locked with a password
	Key      []string // files locked to post-quantum keys
	Dual     []string // files requiring a key and a separate password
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
		case k == KindKey:
			p.Key = append(p.Key, path)
		case k == KindDual:
			p.Dual = append(p.Dual, path)
		default:
			p.Bad[path] = ErrNotLocked
		}
	}
	return p
}
