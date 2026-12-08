// Command postlock locks (encrypts) and unlocks files and folders with
// post-quantum encryption, using the standard age file format.
//
// Run without arguments to get simple dialogs; see `postlock help` for the
// command line.
package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"filippo.io/age"

	"postlock/internal/core"
	"postlock/internal/gui"
	"postlock/internal/integrate"
	"postlock/internal/version"
)

const usage = `Postlock — post-quantum file encryption (age format)

Usage:
  postlock                          open the Postlock dialogs
  postlock lock [options] PATH...   lock files and folders
      -p, --password                use a password (asked twice) [default]
      -m, --me                      lock to your own post-quantum key
      -r, --to KEY                  lock to someone's public key (age1pq1…), repeatable
      -R, --to-file FILE            lock to every public key listed in FILE
          --rm                      remove originals after the locked copy is verified
  postlock unlock [options] FILE...
      -i, --key FILE                use this key file instead of your Postlock key
          --no-extract              keep locked folders as .tar instead of unpacking
          --rm                      remove the .age file after unlocking
  postlock key new                  create your post-quantum key pair
  postlock key show                 print your public key (safe to share)
  postlock key backup DEST          copy your passphrase-protected key file
  postlock key import FILE          use an existing key file (e.g. from the web app)
  postlock key path                 print where your key is stored
  postlock install | uninstall      add/remove right-click menu entries
  postlock version

Locked files are standard age files: they also open with "age -d".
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
	if err := checkKnown(flags, "p", "password", "m", "me", "r", "to", "R", "to-file", "rm"); err != nil {
		return err
	}
	if len(paths) == 0 {
		return errors.New("nothing to lock (see postlock help)")
	}
	ks, err := core.DefaultKeyStore()
	if err != nil {
		return err
	}

	var recipients []age.Recipient
	for _, k := range append(flags["r"], flags["to"]...) {
		r, err := core.ParsePublicKey(k)
		if err != nil {
			return err
		}
		recipients = append(recipients, r)
	}
	for _, f := range append(flags["R"], flags["to-file"]...) {
		data, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		rs, err := age.ParsePostQuantumRecipients(strings.NewReader(string(data)))
		if err != nil {
			return fmt.Errorf("%s: %w (only post-quantum age1pq1… keys are accepted)", f, err)
		}
		recipients = append(recipients, rs...)
	}
	if has(flags, "m", "me") {
		pub, err := ks.PublicKey()
		if err != nil {
			return fmt.Errorf("%w (create one with: postlock key new)", err)
		}
		recipients = append(recipients, pub)
	}
	if has(flags, "p", "password") || len(recipients) == 0 {
		if len(recipients) > 0 {
			return errors.New("a password can't be combined with keys (age keeps password files password-only)")
		}
		pass, err := askNewSecret("Password")
		if err != nil {
			return err
		}
		r, err := core.PasswordRecipient(pass)
		if err != nil {
			return err
		}
		recipients = []age.Recipient{r}
	}

	opts := core.LockOptions{RemoveOriginal: has(flags, "rm"), Protected: []string{ks.Dir}}
	failed := 0
	for _, p := range paths {
		fi, err := os.Lstat(p)
		var res core.Result
		if err == nil && fi.IsDir() {
			res, err = core.LockFolder(p, recipients, opts)
		} else if err == nil {
			res, err = core.LockFile(p, recipients, opts)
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

	var ids []age.Identity
	if len(plan.Password) > 0 {
		pass, err := askSecret("Password: ")
		if err != nil {
			return err
		}
		id, err := core.PasswordIdentity(pass)
		if err != nil {
			return err
		}
		ids = append(ids, id)
	}
	if len(plan.PQKey) > 0 {
		var id *age.HybridIdentity
		if keyFiles := append(flags["i"], flags["key"]...); len(keyFiles) > 0 {
			for _, kf := range keyFiles {
				data, err := os.ReadFile(kf)
				if err != nil {
					return err
				}
				pass := ""
				if core.IdentityFileIsSealed(data) {
					if pass, err = askSecret("Passphrase for " + filepath.Base(kf) + ": "); err != nil {
						return err
					}
				}
				if id, err = core.LoadIdentity(data, pass); err != nil {
					return err
				}
				ids = append(ids, id)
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
			if id, err = ks.Unlock(pass); err != nil {
				return err
			}
			ids = append(ids, id)
		}
	}

	opts := core.UnlockOptions{Extract: !has(flags, "no-extract"), RemoveEncrypted: has(flags, "rm")}
	failed := len(plan.Bad)
	for _, p := range append(plan.Password, plan.PQKey...) {
		res, err := core.Unlock(p, ids, opts)
		if err != nil {
			failed++
			fmt.Fprintf(os.Stderr, "failed   %s: %v\n", p, err)
			continue
		}
		report("unlocked", res)
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d failed", failed, len(paths))
	}
	return nil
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
		fmt.Fprintf(os.Stderr, "Created a post-quantum key (ML-KEM-768 + X25519) in %s\n", ks.Dir)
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
		data, err := os.ReadFile(args[1])
		if err != nil {
			return err
		}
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
		fmt.Println(id.Recipient().String())
	case "path":
		fmt.Println(ks.Dir)
	default:
		return errors.New("usage: postlock key new|show|backup DEST|import FILE|path")
	}
	return nil
}
