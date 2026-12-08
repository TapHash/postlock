// Command postlock locks (encrypts) and unlocks files and folders with
// post-quantum encryption, using the standard age file format.
//
// Run without arguments to get simple dialogs; see `postlock help` for the
// command line.
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"postlock/internal/core"
	"postlock/internal/gui"
	"postlock/internal/integrate"
	"postlock/internal/version"
)

const usage = `Postlock — two-layer post-quantum file encryption

Usage:
  postlock                          open the Postlock dialogs
  postlock lock [options] PATH...   lock files and folders
      -p, --password                use a password (asked twice) [default]
      -m, --me                      lock to your own post-quantum key
      -r, --to KEY                  lock to someone's public key (plk1…), repeatable
      -R, --to-file FILE            lock to every public key listed in FILE
          --dual-factor             require a recipient key and a separate password
          --rm                      remove originals after the locked copy is verified
  postlock unlock [options] FILE...
      -i, --key FILE                use this key file instead of your Postlock key
          --no-extract              keep locked folders as .tar instead of unpacking
          --rm                      remove the .plk file after unlocking
  postlock key new                  create your post-quantum key pair
  postlock key show                 print your public key (safe to share)
  postlock key backup DEST          copy your passphrase-protected key file
  postlock key import FILE          use an existing key file (e.g. from the web app)
  postlock key path                 print where your key is stored
  postlock install | uninstall      add/remove right-click menu entries
  postlock version

Every file gets two independent layers: ML-KEM-1024 or Argon2id with AES-256-GCM
outside, X-Wing (ML-KEM-768 + X25519) or scrypt with ChaCha20-Poly1305 inside.
Dual-Factor requires a Postlock private key and a separate inner-layer password.
Nothing is ever overwritten; output is verified before originals are removed.
`

func main() {
	args := os.Args[1:]

	// The Windows GUI build has no console: anything that isn't a dialog
	// command goes through the dialogs too.
	if version.GUI == "1" {
		os.Exit(gui.Run(args))
	}
	if len(args) == 0 {
		os.Exit(gui.Run(nil))
	}

	var err error
	switch args[0] {
	case "gui", "gui-lock", "gui-unlock":
		os.Exit(gui.Run(args))
	case "lock", "encrypt", "e":
		err = cmdLock(args[1:])
	case "unlock", "decrypt", "d":
		err = cmdUnlock(args[1:])
	case "key", "keys":
		err = cmdKey(args[1:])
	case "install":
		err = integrate.Install()
		if err == nil {
			fmt.Println("Added Postlock to the right-click menu.")
		}
	case "uninstall":
		err = integrate.Uninstall()
		if err == nil {
			fmt.Println("Removed Postlock from the right-click menu.")
		}
	case "version", "--version", "-v":
		fmt.Println(version.String())
	case "help", "--help", "-h":
		fmt.Print(usage)
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "postlock:", err)
		os.Exit(1)
	}
}

// parseArgs splits flags from paths, allowing flags anywhere and "--".
// valued lists flags that take an argument.
func parseArgs(args []string, valued map[string]bool) (flags map[string][]string, paths []string, err error) {
	flags = map[string][]string{}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			paths = append(paths, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			paths = append(paths, a)
			continue
		}
		name, val, hasVal := strings.Cut(strings.TrimLeft(a, "-"), "=")
		if valued[name] && !hasVal {
			if i+1 >= len(args) {
				return nil, nil, fmt.Errorf("%s needs a value", a)
			}
			i++
			val, hasVal = args[i], true
		}
		if !valued[name] && hasVal {
			return nil, nil, fmt.Errorf("%s doesn't take a value", a)
		}
		flags[name] = append(flags[name], val)
	}
	return
}

func has(flags map[string][]string, names ...string) bool {
	for _, n := range names {
		if _, ok := flags[n]; ok {
			return true
		}
	}
	return false
}

func checkKnown(flags map[string][]string, known ...string) error {
	for f := range flags {
		ok := false
		for _, k := range known {
			ok = ok || f == k
		}
		if !ok {
			return fmt.Errorf("unknown option -%s (see postlock help)", f)
		}
	}
	return nil
}

func cmdLock(args []string) error {
	flags, paths, err := parseArgs(args, map[string]bool{"r": true, "to": true, "R": true, "to-file": true})
	if err != nil {
		return err
	}
	if err := checkKnown(flags, "p", "password", "m", "me", "r", "to", "R", "to-file", "dual-factor", "rm"); err != nil {
		return err
	}
	if len(paths) == 0 {
		return errors.New("nothing to lock (see postlock help)")
	}
	ks, err := core.DefaultKeyStore()
	if err != nil {
		return err
	}

	var secret core.Secret
	for _, k := range append(flags["r"], flags["to"]...) {
		pk, err := core.ParsePublicKey(k)
		if err != nil {
			return err
		}
		secret.Keys = append(secret.Keys, pk)
	}
	for _, f := range append(flags["R"], flags["to-file"]...) {
		data, err := readFileLimited(f, 1<<20)
		if err != nil {
			return err
		}
		found := 0
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			pk, err := core.ParsePublicKey(line)
			if err != nil {
				return fmt.Errorf("%s: %w", f, err)
			}
			secret.Keys = append(secret.Keys, pk)
			found++
		}
		if found == 0 {
			return fmt.Errorf("%s: no public keys found", f)
		}
	}
	if has(flags, "m", "me") {
		pub, err := ks.PublicKey()
		if err != nil {
			return fmt.Errorf("%w (create one with: postlock key new)", err)
		}
		secret.Keys = append(secret.Keys, pub)
	}
	if has(flags, "dual-factor") {
		if len(secret.Keys) == 0 {
			return errors.New("--dual-factor requires at least one recipient key (-m, --to or --to-file)")
		}
		if has(flags, "p", "password") {
			return errors.New("--dual-factor already asks for a separate password; don't combine it with -p")
		}
		if secret.Password, err = askNewSecret("Separate second-factor password (not the key-file passphrase)"); err != nil {
			return err
		}
	} else if has(flags, "p", "password") || len(secret.Keys) == 0 {
		if len(secret.Keys) > 0 {
			return errors.New("a password can't be combined with keys; use --dual-factor to require both")
		}
		if secret.Password, err = askNewSecret("Password"); err != nil {
			return err
		}
	}

	opts := core.LockOptions{RemoveOriginal: has(flags, "rm"), Protected: []string{ks.Dir}}
	failed := 0
	for _, p := range paths {
		fi, err := os.Lstat(p)
		var res core.Result
		if err == nil && fi.IsDir() {
			res, err = core.LockFolder(p, secret, opts)
		} else if err == nil {
			res, err = core.LockFile(p, secret, opts)
		}
		if err != nil {
			failed++
			fmt.Fprintf(os.Stderr, "failed   %s: %v\n", p, err)
			continue
		}
		report("locked  ", res)
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d failed", failed, len(paths))
	}
	return nil
}

func report(verb string, res core.Result) {
	extra := ""
	if res.Removed && strings.HasPrefix(verb, "unlocked") {
		extra = " (locked copy removed)"
	} else if res.Removed {
		extra = " (original removed)"
	}
	if res.Note != "" {
		extra += " — " + res.Note
	}
	fmt.Printf("%s %s → %s%s\n", verb, res.Src, filepath.Base(res.Dst), extra)
	for _, s := range res.Skipped {
		fmt.Printf("         skipped %s (links and special files aren't locked)\n", s)
	}
}

func cmdUnlock(args []string) error {
	flags, paths, err := parseArgs(args, map[string]bool{"i": true, "key": true})
	if err != nil {
		return err
	}
	if err := checkKnown(flags, "i", "key", "no-extract", "rm"); err != nil {
		return err
	}
	if len(paths) == 0 {
		return errors.New("nothing to unlock (see postlock help)")
	}
	plan := core.PlanUnlock(paths)
	for p, e := range plan.Bad {
		fmt.Fprintf(os.Stderr, "skipped  %s: %v\n", p, e)
	}

	var keyOpener core.Opener
	if len(plan.Key)+len(plan.Dual) > 0 {
		if keyFiles := append(flags["i"], flags["key"]...); len(keyFiles) > 0 {
			for _, kf := range keyFiles {
				id, err := loadKeyFile(kf)
				if err != nil {
					return err
				}
				keyOpener.Identities = append(keyOpener.Identities, id)
			}
		} else {
			ks, err := core.DefaultKeyStore()
			if err != nil {
				return err
			}
			pass, err := askSecret("Key passphrase: ")
			if err != nil {
				return err
			}
			id, err := ks.Unlock(pass)
			if err != nil {
				return err
			}
			keyOpener.Identities = append(keyOpener.Identities, id)
		}
	}

	type unlockGroup struct {
		paths  []string
		opener core.Opener
	}
	var groups []unlockGroup
	if len(plan.Key) > 0 {
		groups = append(groups, unlockGroup{paths: plan.Key, opener: keyOpener})
	}
	if len(plan.Dual) > 0 {
		pass, err := askSecret("Separate second-factor password: ")
		if err != nil {
			return err
		}
		dualOpener := keyOpener
		dualOpener.Password = pass
		groups = append(groups, unlockGroup{paths: plan.Dual, opener: dualOpener})
	}
	if len(plan.Password) > 0 {
		pass, err := askSecret("Password: ")
		if err != nil {
			return err
		}
		groups = append(groups, unlockGroup{paths: plan.Password, opener: core.Opener{Password: pass}})
	}

	opts := core.UnlockOptions{Extract: !has(flags, "no-extract"), RemoveEncrypted: has(flags, "rm")}
	failed := len(plan.Bad)
	for _, group := range groups {
		for _, path := range group.paths {
			res, err := core.Unlock(path, group.opener, opts)
			if err != nil {
				failed++
				fmt.Fprintf(os.Stderr, "failed   %s: %v\n", path, err)
				continue
			}
			report("unlocked", res)
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d failed", failed, len(paths))
	}
	return nil
}

func readFileLimited(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		clear(data)
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		clear(data)
		return nil, fmt.Errorf("%s exceeds the %d-byte limit", filepath.Base(path), maxBytes)
	}
	return data, nil
}

func loadKeyFile(path string) (*core.Identity, error) {
	data, err := readFileLimited(path, 1<<20)
	if err != nil {
		return nil, err
	}
	defer clear(data)
	pass := ""
	if core.IdentityFileIsSealed(data) {
		if pass, err = askSecret("Passphrase for " + filepath.Base(path) + ": "); err != nil {
			return nil, err
		}
	}
	return core.LoadIdentity(data, pass)
}

func cmdKey(args []string) error {
	ks, err := core.DefaultKeyStore()
	if err != nil {
		return err
	}
	if len(args) == 0 {
		args = []string{"show"}
	}
	switch args[0] {
	case "new", "create":
		if ks.Exists() {
			return fmt.Errorf("you already have a key in %s (back it up with: postlock key backup DEST)", ks.Dir)
		}
		fmt.Fprintln(os.Stderr, "Choose a passphrase to protect your key file. You'll need it to unlock files.")
		pass, err := askNewSecret("Key passphrase")
		if err != nil {
			return err
		}
		pub, err := ks.Create(pass)
		if err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "Created a two-layer post-quantum key (ML-KEM-1024, plus ML-KEM-768 + X25519) in %s\n", ks.Dir)
		fmt.Fprintln(os.Stderr, "Back it up now: if you lose the key file or its passphrase, files locked to it can't be recovered.")
		fmt.Fprintln(os.Stderr, "Your public key (share it so people can lock files only you can open):")
		fmt.Println(pub.String())
	case "show", "public":
		pub, err := ks.PublicKey()
		if err != nil {
			return fmt.Errorf("%w (create one with: postlock key new)", err)
		}
		fmt.Println(pub.String())
	case "backup", "export":
		if len(args) != 2 {
			return errors.New("usage: postlock key backup DEST")
		}
		if err := ks.Backup(args[1]); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "Copied your passphrase-protected key file to %s\n", args[1])
	case "import":
		if len(args) != 2 {
			return errors.New("usage: postlock key import FILE")
		}
		data, err := readFileLimited(args[1], 1<<20)
		if err != nil {
			return err
		}
		defer clear(data)
		pass := ""
		if core.IdentityFileIsSealed(data) {
			if pass, err = askSecret("Passphrase for " + filepath.Base(args[1]) + ": "); err != nil {
				return err
			}
		}
		id, err := core.LoadIdentity(data, pass)
		if err != nil {
			return err
		}
		if pass == "" || core.CheckPassword(pass) != nil {
			fmt.Fprintln(os.Stderr, "Choose a passphrase to protect the imported key.")
			if pass, err = askNewSecret("Key passphrase"); err != nil {
				return err
			}
		}
		if err := ks.Import(id, pass); err != nil {
			return err
		}
		fmt.Fprintln(os.Stderr, "Imported. Your public key:")
		fmt.Println(id.PublicKey().String())
	case "path":
		fmt.Println(ks.Dir)
	default:
		return errors.New("usage: postlock key new|show|backup DEST|import FILE|path")
	}
	return nil
}
