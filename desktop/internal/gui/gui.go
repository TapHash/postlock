// Package gui is Postlock's point-and-click interface: native dialogs (via
// github.com/ncruces/zenity: Win32 on Windows, AppleScript on macOS, zenity or
// kdialog on Linux) around the same core used by the command line.
package gui

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/ncruces/zenity"

	"postlock/internal/core"
	"postlock/internal/integrate"
	"postlock/internal/version"
)

var (
	dialogOnce sync.Once
	dialogBase []zenity.Option
)

func dialogOptions(extra ...zenity.Option) []zenity.Option {
	dialogOnce.Do(func() {
		dialogBase = []zenity.Option{zenity.Title("Postlock")}
		if icon := appIconPath(); icon != "" {
			dialogBase = append(dialogBase, zenity.WindowIcon(icon))
		}
	})
	return append(append([]zenity.Option(nil), dialogBase...), extra...)
}

func appIconPath() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	dir := filepath.Dir(exe)
	var candidates []string
	switch runtime.GOOS {
	case "windows":
		return exe
	case "darwin":
		candidates = []string{
			filepath.Join(dir, "..", "Resources", "postlock.icns"),
			filepath.Join(dir, "..", "Resources", "postlock.png"),
		}
	case "linux":
		candidates = append(candidates,
			filepath.Join(dir, "postlock.png"),
			filepath.Join(dir, "postlock.svg"),
		)
		dataHome := os.Getenv("XDG_DATA_HOME")
		if !filepath.IsAbs(dataHome) {
			home, err := os.UserHomeDir()
			if err != nil {
				return ""
			}
			dataHome = filepath.Join(home, ".local", "share")
		}
		candidates = append(candidates,
			filepath.Join(dataHome, "icons", "hicolor", "scalable", "apps", "postlock.svg"),
			filepath.Join(dataHome, "icons", "hicolor", "256x256", "apps", "postlock.png"),
		)
	}
	for _, candidate := range candidates {
		if info, err := os.Stat(candidate); err == nil && info.Mode().IsRegular() {
			return candidate
		}
	}
	return ""
}

const (
	menuLockFiles  = "Lock files"
	menuLockFolder = "Lock a folder"
	menuUnlock     = "Unlock files"
	menuKey        = "Manage my keys"
	menuRecipients = "Manage saved recipients"
	menuInstall    = "Enable right-click actions"
	menuUninstall  = "Disable right-click actions"
	menuAbout      = "About Postlock"
)

// Run starts the dialogs. args may be nil (main menu), "gui-lock PATH…",
// "gui-unlock PATH…", or bare paths (files dropped on the app icon).
func Run(args []string) int {
	if !zenity.IsAvailable() {
		fmt.Fprintln(os.Stderr, "Postlock's dialogs need the zenity package on Linux (sudo apt install zenity).")
		fmt.Fprintln(os.Stderr, "The command line works without it: postlock help")
		return 1
	}
	if len(args) > 0 && args[0] == "gui" {
		args = args[1:]
	}
	if len(args) == 0 {
		mainMenu()
		return 0
	}
	switch args[0] {
	case "gui-lock":
		lockFlow(args[1:])
		return 0
	case "gui-unlock":
		unlockFlow(args[1:])
		return 0
	}
	// Files dropped onto the app icon arrive as bare paths.
	allLocked, allExist := true, true
	for _, a := range args {
		if _, err := os.Stat(a); err != nil {
			allExist = false
		}
		if !strings.HasSuffix(strings.ToLower(a), core.Ext) {
			allLocked = false
		}
	}
	if allExist {
		if allLocked {
			unlockFlow(args)
		} else {
			lockFlow(args)
		}
		return 0
	}
	zenity.Info("This is the Postlock app. For the command line, use postlock-cli.exe (Windows) or run postlock in a terminal.", dialogOptions()...)
	return 2
}

func mainMenu() {
	firstRun()
	for {
		items := []string{menuLockFiles, menuLockFolder, menuUnlock, menuKey, menuRecipients}
		if integrate.Supported() {
			if integrate.Installed() {
				items = append(items, menuUninstall)
			} else {
				items = append(items, menuInstall)
			}
		}
		items = append(items, menuAbout)
		choice, err := zenity.List("Choose an action", items, dialogOptions(
			zenity.OKLabel("Continue"), zenity.CancelLabel("Quit"), zenity.Height(420), zenity.Width(560), zenity.DisallowEmpty())...)
		if err != nil {
			return
		}
		switch choice {
		case menuLockFiles:
			files, err := zenity.SelectFileMultiple(dialogOptions()...)
			if err == nil && len(files) > 0 {
				lockFlow(files)
			}
		case menuLockFolder:
			dir, err := zenity.SelectFile(dialogOptions(zenity.Directory())...)
			if err == nil && dir != "" {
				lockFlow([]string{dir})
			}
		case menuUnlock:
			files, err := zenity.SelectFileMultiple(dialogOptions(
				zenity.FileFilters{{Name: "Postlock files", Patterns: []string{"*.plk"}, CaseFold: true}})...)
			if err == nil && len(files) > 0 {
				unlockFlow(files)
			}
		case menuKey:
			keyMenu()
		case menuRecipients:
			recipientMenu()
		case menuInstall:
			if err := integrate.Install(); err != nil {
				showErr(err)
			} else {
				info(integrate.InstalledMessage())
			}
		case menuUninstall:
			if err := integrate.Uninstall(); err != nil {
				showErr(err)
			} else {
				info("Removed Postlock from the right-click menu.")
			}
		case menuAbout:
			about()
		}
	}
}

// firstRun offers right-click integration once.
func firstRun() {
	ks, err := core.DefaultKeyStore()
	if err != nil || !integrate.Supported() || integrate.Installed() {
		return
	}
	marker := filepath.Join(ks.Dir, ".welcomed")
	if _, err := os.Stat(marker); err == nil {
		return
	}
	os.MkdirAll(ks.Dir, 0o700)
	os.WriteFile(marker, nil, 0o600)
	err = zenity.Question("Welcome to Postlock.\n\nAdd \"Lock with Postlock\" and \"Unlock with Postlock\" to your right-click menu? You can change this later from the main menu.",
		dialogOptions(zenity.OKLabel("Add to menu"), zenity.CancelLabel("Not now"))...)
	if err == nil {
		if err := integrate.Install(); err != nil {
			showErr(err)
		} else {
			info(integrate.InstalledMessage())
		}
	}
}

func about() {
	info(version.String() + "\n\n" +
		"Two-layer post-quantum encryption. Outer layer: ML-KEM-1024 or Argon2id, " +
		"with AES-256-GCM. Inner layer: X-Wing (ML-KEM-768 + X25519) or scrypt, " +
		"with ChaCha20-Poly1305. Each layer has its own keys.\n\n" +
		"Website: " + version.Website + "\n" +
		"Free and open source: " + version.Repo)
}

func info(msg string) { zenity.Info(msg, dialogOptions(zenity.InfoIcon, zenity.Width(620))...) }
func warn(msg string) { zenity.Warning(msg, dialogOptions(zenity.WarningIcon, zenity.Width(620))...) }
func showErr(err error) {
	zenity.Error(err.Error(), dialogOptions(zenity.ErrorIcon, zenity.Width(620))...)
}

// ---- locking --------------------------------------------------------------

func lockFlow(paths []string) {
	var targets []string
	var skipped []string
	for _, p := range paths {
		if strings.HasSuffix(strings.ToLower(p), core.Ext) {
			skipped = append(skipped, filepath.Base(p)+" (already locked)")
			continue
		}
		targets = append(targets, p)
	}
	if len(targets) == 0 {
		if len(skipped) > 0 {
			info("Those files are already locked. Use \"Unlock\" to open them.")
		}
		return
	}
	if !confirmBatchSelection("Lock", targets) {
		return
	}

	secret, how, ok := chooseSecret(describe(targets))
	if !ok {
		return
	}

	err := zenity.Question(
		"Remove the unlocked originals after locking?\n\n"+
			"Postlock only deletes an original after checking that its locked copy opens correctly, "+
			"and only if it didn't change in the meantime.\n\n"+
			"Note: deleted files can sometimes be recovered from a disk with special tools. "+
			"For full protection also turn on disk encryption (BitLocker, FileVault, LUKS).",
		dialogOptions(zenity.OKLabel("Keep originals"), zenity.ExtraButton("Remove originals"), zenity.CancelLabel("Cancel"))...)
	remove := false
	switch {
	case errors.Is(err, zenity.ErrExtraButton):
		remove = true
	case err != nil:
		return
	}

	ks, _ := core.DefaultKeyStore()
	opts := core.LockOptions{RemoveOriginal: remove, AutoRename: true, Protected: []string{ks.Dir}}
	results, failures := runBatch("Locking", targets, func(p string, progress func(int64, int64)) (core.Result, error) {
		o := opts
		o.Progress = progress
		if fi, err := os.Lstat(p); err == nil && fi.IsDir() {
			return core.LockFolder(p, secret, o)
		}
		return core.LockFile(p, secret, o)
	})
	summarize("Locked", how, results, failures, skipped)
}

func describe(paths []string) string {
	if len(paths) == 1 {
		return filepath.Base(paths[0])
	}
	return fmt.Sprintf("%d items", len(paths))
}

const (
	optPassword = "With a password"
	optMyKey    = "With my post-quantum key"
	optTheirKey = "For someone else (their public key)"
	optDual     = "Dual-Factor (key + separate password)"
)

// chooseSecret asks how to lock. It returns the secret and a short
// description of the method for the summary.
func chooseSecret(what string) (core.Secret, string, bool) {
	ks, err := core.DefaultKeyStore()
	if err != nil {
		showErr(err)
		return core.Secret{}, "", false
	}
	myKey := optMyKey
	if !ks.Exists() {
		myKey += " (create one)"
	}
	choice, err := zenity.List(
		"How should "+what+" be locked?\n\n"+
			"• Password: the password opens both encryption layers.\n"+
			"• My key: only your Postlock private key can unlock.\n"+
			"• Someone else: lock to their saved Postlock public key(s).\n"+
			"• Dual-Factor: a Postlock key and a separate password are both required.\n\n"+
			"Dual-Factor uses ML-KEM-1024 outside and age scrypt inside. Share the password separately from the key.",
		[]string{optPassword, myKey, optTheirKey, optDual}, dialogOptions(
			zenity.OKLabel("Continue"), zenity.Height(440), zenity.Width(640), zenity.DisallowEmpty())...)
	if err != nil {
		return core.Secret{}, "", false
	}
	switch choice {
	case optPassword:
		pass, ok := askNewPassword("Choose a password to lock " + what + ".")
		if !ok {
			return core.Secret{}, "", false
		}
		return core.Secret{Password: pass}, "with your password", true
	case optTheirKey:
		return chooseRecipients(ks)
	case optDual:
		who, err := zenity.List("Which Postlock key should be required?", []string{myKey, optTheirKey}, dialogOptions(
			zenity.OKLabel("Continue"), zenity.CancelLabel("Back"), zenity.Width(560), zenity.DisallowEmpty())...)
		if err != nil {
			return core.Secret{}, "", false
		}
		var secret core.Secret
		var how string
		if who == optTheirKey {
			var ok bool
			secret, how, ok = chooseRecipients(ks)
			if !ok {
				return core.Secret{}, "", false
			}
		} else {
			if !ks.Exists() && !createKeyFlow(ks) {
				return core.Secret{}, "", false
			}
			pub, err := ks.PublicKey()
			if err != nil {
				showErr(err)
				return core.Secret{}, "", false
			}
			secret.Keys = []*core.PublicKey{pub}
			how = "with your post-quantum key"
		}
		pass, ok := askNewPassword("Choose the separate second-factor password. Do not reuse the passphrase that protects the private key file.")
		if !ok {
			return core.Secret{}, "", false
		}
		secret.Password = pass
		return secret, how + " and a separate password", true
	default: // my key
		if !ks.Exists() {
			if !createKeyFlow(ks) {
				return core.Secret{}, "", false
			}
		}
		pub, err := ks.PublicKey()
		if err != nil {
			showErr(err)
			return core.Secret{}, "", false
		}
		return core.Secret{Keys: []*core.PublicKey{pub}}, "with your post-quantum key", true
	}
}

func shortKey(k string) string {
	if len(k) > 20 {
		return k[:12] + "…" + k[len(k)-6:]
	}
	return k
}

// askNewPassword asks for a new password twice, or generates one.
func askNewPassword(prompt string) (string, bool) {
	for {
		p, err := zenity.Entry(prompt+"\n\nUse at least 12 characters. A few random words work well.",
			dialogOptions(zenity.HideText(), zenity.ExtraButton("Generate one for me"), zenity.Width(560))...)
		if errors.Is(err, zenity.ErrExtraButton) {
			gen := core.GeneratePassword()
			_, err := zenity.Entry("Your new password is below. Copy it into your password manager or write it down now.\n\n"+
				"Postlock can't recover it: without it, the locked files are gone for good.",
				dialogOptions(zenity.EntryText(gen), zenity.OKLabel("I saved it"), zenity.Width(560))...)
			if err != nil {
				continue
			}
			return gen, true
		}
		if err != nil {
			return "", false
		}
		if err := core.CheckPassword(p); err != nil {
			warn(err.Error())
			continue
		}
		again, err := zenity.Entry("Type the password again to confirm.", dialogOptions(zenity.HideText(), zenity.Width(560))...)
		if err != nil {
			return "", false
		}
		if again != p {
			warn("The passwords don't match. Please try again.")
			continue
		}
		return p, true
	}
}

// ---- unlocking ------------------------------------------------------------

func unlockFlow(paths []string) {
	plan := core.PlanUnlock(paths)
	todo := append(append(append([]string{}, plan.Password...), plan.Key...), plan.Dual...)
	if len(todo) > 0 && !confirmBatchSelection("Unlock", todo) {
		return
	}
	var skipped []string
	for p, e := range plan.Bad {
		skipped = append(skipped, filepath.Base(p)+": "+e.Error())
	}

	var opener core.Opener
	keyPaths := append(append([]string{}, plan.Key...), plan.Dual...)
	if len(keyPaths) > 0 {
		id, ok := unlockMyKey(len(keyPaths))
		if !ok {
			return
		}
		if id != nil {
			opener.Identities = append(opener.Identities, id)
		}
	}

	opts := core.UnlockOptions{Extract: true, AutoRename: true}
	var results []core.Result
	var failures []failure
	process := func(paths []string, current core.Opener, retryPassword bool) {
		todo := append([]string(nil), paths...)
		for len(todo) > 0 {
			res, fails := runBatch("Unlocking", todo, func(p string, progress func(int64, int64)) (core.Result, error) {
				o := opts
				o.Progress = progress
				return core.Unlock(p, current, o)
			})
			results = append(results, res...)
			todo = nil
			if !retryPassword {
				failures = append(failures, fails...)
				break
			}
			var wrong []string
			for _, f := range fails {
				if errors.Is(f.err, core.ErrWrongSecret) {
					wrong = append(wrong, f.path)
				} else {
					failures = append(failures, f)
				}
			}
			if len(wrong) == 0 {
				break
			}
			p, err := zenity.Entry(fmt.Sprintf("That password didn't open %s. Try another password?", describe(wrong)),
				dialogOptions(zenity.HideText(), zenity.OKLabel("Try again"), zenity.Width(560))...)
			if err != nil {
				for _, path := range wrong {
					failures = append(failures, failure{path, errors.New("wrong password")})
				}
				break
			}
			current.Password = p
			todo = wrong
		}
	}

	process(plan.Key, opener, false)
	if len(plan.Dual) > 0 {
		p, err := zenity.Entry("Enter the separate second-factor password for "+describe(plan.Dual)+".",
			dialogOptions(zenity.HideText(), zenity.Width(560))...)
		if err != nil {
			return
		}
		dualOpener := opener
		dualOpener.Password = p
		process(plan.Dual, dualOpener, true)
	}
	if len(plan.Password) > 0 {
		p, err := zenity.Entry("Enter the password for "+describe(plan.Password)+".",
			dialogOptions(zenity.HideText(), zenity.Width(560))...)
		if err != nil {
			return
		}
		process(plan.Password, core.Opener{Password: p}, true)
	}
	summarize("Unlocked", "", results, failures, skipped)
}

// unlockMyKey asks for the key passphrase. If the user has no key here, it
// offers to open a key file instead. A nil identity with ok=true means
// "continue without a key" (key files will then fail with a clear error).
func unlockMyKey(n int) (*core.Identity, bool) {
	ks, err := core.DefaultKeyStore()
	if err != nil {
		showErr(err)
		return nil, false
	}
	if !ks.Exists() {
		err := zenity.Question(fmt.Sprintf("%d file(s) were locked to a post-quantum key, and there's no Postlock key on this computer.\n\nOpen your key file (for example a backup, or one made with the web app)?", n),
			dialogOptions(zenity.OKLabel("Choose key file"), zenity.CancelLabel("Skip those files"), zenity.Width(560))...)
		if err != nil {
			return nil, true
		}
		path, err := zenity.SelectFile(dialogOptions()...)
		if err != nil {
			return nil, true
		}
		data, err := readPrivateKeyFile(path)
		if err != nil {
			showErr(err)
			return nil, true
		}
		for {
			pass := ""
			if core.IdentityFileIsSealed(data) {
				if pass, err = zenity.Entry("Enter the passphrase for "+filepath.Base(path)+".", dialogOptions(zenity.HideText(), zenity.Width(560))...); err != nil {
					return nil, true
				}
			}
			id, err := core.LoadIdentity(data, pass)
			if err != nil {
				showErr(err)
				if pass == "" {
					return nil, true
				}
				continue
			}
			if zenity.Question("Use this key on this computer from now on? Its passphrase stays the same.",
				dialogOptions(zenity.OKLabel("Yes, keep it"), zenity.CancelLabel("Just this once"), zenity.Width(560))...) == nil && pass != "" {
				if err := ks.Import(id, pass); err != nil {
					showErr(err)
				}
			}
			return id, true
		}
	}
	for {
		pass, err := zenity.Entry("Enter your key passphrase to unlock "+fmt.Sprintf("%d file(s)", n)+".", dialogOptions(zenity.HideText(), zenity.Width(560))...)
		if err != nil {
			return nil, false
		}
		id, err := ks.Unlock(pass)
		if err != nil {
			showErr(err)
			continue
		}
		return id, true
	}
}

// ---- key management -------------------------------------------------------

func keyMenu() {
	ks, err := core.DefaultKeyStore()
	if err != nil {
		showErr(err)
		return
	}
	if !ks.Exists() {
		err := zenity.Question("You don't have a post-quantum key yet.\n\n"+
			"A key lets you lock files without typing a password each time, and lets other people lock files that only you can open. "+
			"It's two independent post-quantum key pairs: ML-KEM-1024, plus ML-KEM-768 + X25519.",
			dialogOptions(zenity.OKLabel("Create my key"), zenity.ExtraButton("Import a key file"), zenity.CancelLabel("Back"), zenity.Width(600))...)
		switch {
		case err == nil:
			createKeyFlow(ks)
		case errors.Is(err, zenity.ErrExtraButton):
			importKeyFlow(ks)
		}
		return
	}
	const (
		show   = "Show my public key"
		backup = "Back up my private key"
		where  = "Find my key storage location"
	)
	for {
		choice, err := zenity.List("Manage your Postlock key", []string{show, backup, where}, dialogOptions(
			zenity.OKLabel("Continue"), zenity.CancelLabel("Back"), zenity.Width(560), zenity.Height(340), zenity.DisallowEmpty())...)
		if err != nil {
			return
		}
		switch choice {
		case show:
			pub, err := ks.PublicKey()
			if err != nil {
				showErr(err)
				continue
			}
			zenity.Entry("Your public key. Share it so people can lock files that only you can open. It's safe to share.\n\nSHA-256 public-key fingerprint (verify it with people who send you files):\n"+displayFingerprint(recipientFingerprint(pub.String())),
				dialogOptions(zenity.EntryText(pub.String()), zenity.Width(640))...)
		case backup:
			backupFlow(ks)
		case where:
			info("Your key is stored in:\n" + ks.Dir + "\n\nidentity.plk is your private key, protected by your key passphrase. public-key.txt is your public key.\n\nKeep a backup somewhere else (USB stick, password manager). If you lose the key or its passphrase, files locked to it can't be recovered.")
		}
	}
}

func createKeyFlow(ks core.KeyStore) bool {
	pass, ok := askNewPassword("Choose a passphrase to protect your new key.\nYou'll type it whenever you unlock files.")
	if !ok {
		return false
	}
	var pub *core.PublicKey
	var err error
	done := make(chan struct{})
	go func() { pub, err = ks.Create(pass); close(done) }()
	waitWithPulse("Creating your post-quantum key…", done)
	if err != nil {
		showErr(err)
		return false
	}
	zenity.Entry("Your post-quantum key is ready.\n\nThis is your public key; share it freely so people can lock files only you can open:",
		dialogOptions(zenity.EntryText(pub.String()), zenity.Width(640), zenity.OKLabel("Continue"))...)
	err = zenity.Question("Back up your key now?\n\nIf this computer breaks or you lose the key, files locked to it can't be recovered by anyone, including us. "+
		"The backup is protected by your key passphrase.",
		dialogOptions(zenity.OKLabel("Back up now"), zenity.CancelLabel("Later"), zenity.Width(600))...)
	if err == nil {
		backupFlow(ks)
	}
	return true
}

func importKeyFlow(ks core.KeyStore) {
	path, err := zenity.SelectFile(dialogOptions(
		zenity.FileFilters{{Name: "Postlock private key", Patterns: []string{"*.plk", "*.txt"}, CaseFold: true}},
		zenity.Width(600),
	)...)
	if err != nil {
		return
	}
	data, err := readPrivateKeyFile(path)
	if err != nil {
		showErr(err)
		return
	}
	pass := ""
	if core.IdentityFileIsSealed(data) {
		if pass, err = zenity.Entry("Enter the passphrase for "+filepath.Base(path)+".", dialogOptions(zenity.HideText(), zenity.Width(560))...); err != nil {
			return
		}
	}
	id, err := core.LoadIdentity(data, pass)
	if err != nil {
		showErr(err)
		return
	}
	if core.CheckPassword(pass) != nil {
		var ok bool
		if pass, ok = askNewPassword("Choose a passphrase to protect this key on this computer."); !ok {
			return
		}
	}
	if err := ks.Import(id, pass); err != nil {
		showErr(err)
		return
	}
	info("Key imported. Your public key is " + shortKey(id.PublicKey().String()) + ".")
}

func backupFlow(ks core.KeyStore) {
	home, _ := os.UserHomeDir()
	for {
		dst, err := zenity.SelectFileSave(dialogOptions(
			zenity.Filename(filepath.Join(home, "postlock-key-backup.plk")),
			zenity.FileFilters{{Name: "Encrypted Postlock private-key backup", Patterns: []string{"*.plk"}, CaseFold: true}},
			zenity.Width(600),
		)...)
		if err != nil {
			return
		}
		if err := ks.Backup(dst); err != nil {
			if errors.Is(err, core.ErrExists) {
				warn("That file already exists. Choose a new filename; Postlock never overwrites an existing backup.")
				continue
			}
			showErr(err)
			return
		}
		info("Saved your encrypted private-key backup to:\n" + dst + "\n\nKeep it somewhere separate from this computer. It still requires your key passphrase. This backup is private; never send it to a recipient.")
		return
	}
}

const maxPrivateKeyFileBytes = 1 << 20

func readPrivateKeyFile(path string) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("the selected key path is not a regular file")
	}
	if fi.Size() < 1 || fi.Size() > maxPrivateKeyFileBytes {
		return nil, fmt.Errorf("a Postlock private-key file must be between 1 byte and %d KiB", maxPrivateKeyFileBytes/1024)
	}
	return os.ReadFile(path)
}

// ---- progress -------------------------------------------------------------

type op func(path string, progress func(done, total int64)) (core.Result, error)

// failure is an item that couldn't be processed.
type failure struct {
	path string
	err  error
}

func (f failure) String() string { return filepath.Base(f.path) + ": " + f.err.Error() }

// runBatch processes paths one at a time behind a progress dialog. Closing
// the dialog stops after the current item (which always finishes or is
// cleanly rolled back).
func runBatch(verb string, paths []string, fn op) ([]core.Result, []failure) {
	dlg, err := zenity.Progress(dialogOptions(zenity.MaxValue(1000), zenity.CancelLabel("Stop"), zenity.Width(520))...)
	if err != nil {
		dlg = nil
	}
	var mu sync.Mutex
	var results []core.Result
	var failures []failure
	done := make(chan struct{})
	var stoppedAt []string

	go func() {
		defer close(done)
		for i, p := range paths {
			if dlg != nil {
				select {
				case <-dlg.Done():
					mu.Lock()
					stoppedAt = paths[i:]
					mu.Unlock()
					return
				default:
				}
				dlg.Text(fmt.Sprintf("%s item %d of %d\n%s", verb, i+1, len(paths), filepath.Base(p)))
			}
			last := time.Time{}
			progress := func(d, t int64) {
				if dlg == nil || t <= 0 || time.Since(last) < 100*time.Millisecond {
					return
				}
				last = time.Now()
				dlg.Value(int((float64(i) + float64(d)/float64(t)) / float64(len(paths)) * 1000))
			}
			res, err := fn(p, progress)
			mu.Lock()
			if err != nil {
				failures = append(failures, failure{p, err})
			} else {
				results = append(results, res)
			}
			mu.Unlock()
		}
	}()
	<-done
	if dlg != nil {
		dlg.Complete()
		dlg.Close()
	}
	mu.Lock()
	defer mu.Unlock()
	for _, p := range stoppedAt {
		failures = append(failures, failure{p, errors.New("not processed (stopped)")})
	}
	return results, failures
}

func waitWithPulse(text string, done <-chan struct{}) {
	dlg, err := zenity.Progress(dialogOptions(zenity.Pulsate(), zenity.NoCancel(), zenity.Width(520))...)
	if err == nil {
		dlg.Text(text)
	}
	<-done
	if err == nil {
		dlg.Complete()
		dlg.Close()
	}
}

func summarize(verb, how string, results []core.Result, failures []failure, skipped []string) {
	var b strings.Builder
	if len(results) > 0 {
		fmt.Fprintf(&b, "%s %d item(s)", verb, len(results))
		if how != "" {
			b.WriteString(" " + how)
		}
		b.WriteString(".\n\n")
		for i, r := range results {
			if i == 8 {
				fmt.Fprintf(&b, "…and %d more\n", len(results)-8)
				break
			}
			line := fmt.Sprintf("• %s → %s", filepath.Base(r.Src), filepath.Base(r.Dst))
			if r.Removed {
				line += " (original removed)"
			}
			if r.Note != "" {
				line += " — " + r.Note
			}
			if len(r.Skipped) > 0 {
				line += fmt.Sprintf(" — %d link(s)/special file(s) left out", len(r.Skipped))
			}
			b.WriteString(line + "\n")
		}
	}
	if len(failures) > 0 {
		fmt.Fprintf(&b, "\nProblems (%d):\n", len(failures))
		for i, f := range failures {
			if i == 8 {
				fmt.Fprintf(&b, "…and %d more\n", len(failures)-8)
				break
			}
			b.WriteString("• " + f.String() + "\n")
		}
	}
	if len(skipped) > 0 {
		b.WriteString("\nSkipped:\n")
		for i, s := range skipped {
			if i == 8 {
				fmt.Fprintf(&b, "…and %d more\n", len(skipped)-8)
				break
			}
			b.WriteString("• " + s + "\n")
		}
	}
	msg := strings.TrimSpace(b.String())
	if msg == "" {
		return
	}
	if len(failures) > 0 && len(results) == 0 {
		zenity.Error(msg, dialogOptions(zenity.ErrorIcon, zenity.Width(620))...)
	} else if len(failures) > 0 {
		warn(msg)
	} else {
		info(msg)
	}
}
