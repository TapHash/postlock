package main

import (
	"errors"
	"fmt"
	"os"
	"runtime"

	"golang.org/x/term"

	"postlock/internal/core"
)

// openTTY opens the controlling terminal directly, so passwords are never read
// from a pipe or echoed, even when stdin/stdout are redirected.
func openTTY() (*os.File, error) {
	name := "/dev/tty"
	if runtime.GOOS == "windows" {
		name = "CONIN$"
	}
	f, err := os.OpenFile(name, os.O_RDWR, 0)
	if err != nil {
		return nil, errors.New("no terminal available to ask for the password (run postlock without arguments for dialogs)")
	}
	return f, nil
}

func askSecret(prompt string) (string, error) {
	tty, err := openTTY()
	if err != nil {
		return "", err
	}
	defer tty.Close()
	fmt.Fprint(os.Stderr, prompt)
	b, err := term.ReadPassword(int(tty.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		clear(b)
		return "", err
	}
	defer clear(b)
	return string(b), nil
}

// askNewSecret asks twice and enforces the password policy. An empty first
// answer generates a strong random password and shows it once.
func askNewSecret(what string) (string, error) {
	for attempt := 0; attempt < 3; attempt++ {
		p, err := askSecret(what + " (leave empty to generate one): ")
		if err != nil {
			return "", err
		}
		if p == "" {
			p = core.GeneratePassword()
			fmt.Fprintf(os.Stderr, "Generated: %s\nSave it in your password manager now. Without it, nothing can be recovered.\n", p)
			return p, nil
		}
		if err := core.CheckPassword(p); err != nil {
			fmt.Fprintln(os.Stderr, err)
			continue
		}
		again, err := askSecret("Repeat " + what + ": ")
		if err != nil {
			return "", err
		}
		if again != p {
			fmt.Fprintln(os.Stderr, "They don't match, try again.")
			continue
		}
		return p, nil
	}
	return "", errors.New("no password set")
}
