package core

import (
	"archive/tar"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestRenameDirNoReplacePreservesExistingDestination(t *testing.T) {
	for _, name := range []string{"empty", "non-empty"} {
		t.Run(name, func(t *testing.T) {
			base := t.TempDir()
			from := filepath.Join(base, "staged")
			dst := filepath.Join(base, "destination")
			if err := os.Mkdir(from, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(from, "payload.txt"), []byte("new plaintext"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(dst, 0o700); err != nil {
				t.Fatal(err)
			}
			if name == "non-empty" {
				if err := os.WriteFile(filepath.Join(dst, "keep.txt"), []byte("existing data"), 0o600); err != nil {
					t.Fatal(err)
				}
			}

			before, err := os.Stat(dst)
			if err != nil {
				t.Fatal(err)
			}
			if err := renameDirNoReplace(from, dst); !errors.Is(err, ErrExists) {
				t.Fatalf("renameDirNoReplace error = %v, want ErrExists", err)
			}
			after, err := os.Stat(dst)
			if err != nil {
				t.Fatalf("destination disappeared: %v", err)
			}
			if !os.SameFile(before, after) {
				t.Fatal("existing destination directory was replaced")
			}
			if name == "non-empty" {
				got, err := os.ReadFile(filepath.Join(dst, "keep.txt"))
				if err != nil || string(got) != "existing data" {
					t.Fatalf("existing destination data changed: %q, %v", got, err)
				}
			}
			if got, err := os.ReadFile(filepath.Join(from, "payload.txt")); err != nil || string(got) != "new plaintext" {
				t.Fatalf("staged source was moved or changed: %q, %v", got, err)
			}
		})
	}
}

func TestCommitDirAutoNameRetriesWithoutClobbering(t *testing.T) {
	base := t.TempDir()
	from := filepath.Join(base, "staged")
	dst := filepath.Join(base, "archive")
	if err := os.Mkdir(from, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(from, "payload.txt"), []byte("new plaintext"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dst, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dst, "keep.txt"), []byte("existing data"), 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := commitDirAutoName(from, dst)
	if err != nil {
		t.Fatal(err)
	}
	want := dst + " (1)"
	if got != want {
		t.Fatalf("commitDirAutoName path = %q, want %q", got, want)
	}
	if data, err := os.ReadFile(filepath.Join(dst, "keep.txt")); err != nil || string(data) != "existing data" {
		t.Fatalf("existing destination changed: %q, %v", data, err)
	}
	if data, err := os.ReadFile(filepath.Join(got, "payload.txt")); err != nil || string(data) != "new plaintext" {
		t.Fatalf("published directory missing payload: %q, %v", data, err)
	}
}

func TestConcurrentCommitDirAutoNameNeverOverwrites(t *testing.T) {
	base := t.TempDir()
	dst := filepath.Join(base, "shared")
	const contenders = 2
	from := make([]string, contenders)
	for i := range from {
		from[i] = filepath.Join(base, fmt.Sprintf("staged-%d", i))
		if err := os.Mkdir(from[i], 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(from[i], "owner.txt"), []byte(fmt.Sprintf("staged-%d", i)), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	start := make(chan struct{})
	type result struct {
		path string
		err  error
	}
	results := make(chan result, contenders)
	for i := range from {
		go func(source string) {
			<-start
			path, err := commitDirAutoName(source, dst)
			results <- result{path: path, err: err}
		}(from[i])
	}
	close(start)

	seen := make(map[string]bool, contenders)
	for range contenders {
		got := <-results
		if got.err != nil {
			t.Fatal(got.err)
		}
		if seen[got.path] {
			t.Fatalf("two commits published to the same path %q", got.path)
		}
		seen[got.path] = true
	}
	if len(seen) != contenders {
		t.Fatalf("published %d directories, want %d", len(seen), contenders)
	}
	for i := range from {
		data, err := os.ReadFile(filepath.Join(from[i], "owner.txt"))
		if err == nil {
			t.Fatalf("staging directory %q was not moved (contains %q)", from[i], data)
		}
	}
	for path := range seen {
		if _, err := os.Stat(filepath.Join(path, "owner.txt")); err != nil {
			t.Fatalf("published directory %q is incomplete: %v", path, err)
		}
	}
}

func TestRenameDirNoReplaceDoesNotReplaceSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows symlink creation may require elevated privileges")
	}
	base := t.TempDir()
	from := filepath.Join(base, "staged")
	dst := filepath.Join(base, "destination")
	outside := filepath.Join(base, "outside")
	if err := os.Mkdir(from, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(from, "payload.txt"), []byte("new plaintext"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, dst); err != nil {
		t.Fatal(err)
	}
	before, err := os.Lstat(dst)
	if err != nil {
		t.Fatal(err)
	}
	if err := renameDirNoReplace(from, dst); !errors.Is(err, ErrExists) {
		t.Fatalf("renameDirNoReplace error = %v, want ErrExists", err)
	}
	after, err := os.Lstat(dst)
	if err != nil {
		t.Fatalf("destination symlink disappeared: %v", err)
	}
	if !os.SameFile(before, after) || after.Mode()&os.ModeSymlink == 0 {
		t.Fatal("existing destination symlink was replaced or followed")
	}
	if _, err := os.Stat(filepath.Join(outside, "payload.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("wrote through destination symlink: %v", err)
	}
}

func TestExtractedArchiveDefaultsToPrivatePermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows ACLs are not represented by POSIX permission bits")
	}
	dir := t.TempDir()
	encrypted := filepath.Join(dir, "private.tar.plk")
	lockTar(t, encrypted, []tar.Header{
		{Name: "private/", Typeflag: tar.TypeDir, Mode: 0o755},
		{Name: "private/secret.txt", Typeflag: tar.TypeReg, Mode: 0o644},
		{Name: "private/run.sh", Typeflag: tar.TypeReg, Mode: 0o755},
		// No explicit tar.TypeDir entry for implicit/: extraction creates it
		// while processing this regular file.
		{Name: "implicit/secret.txt", Typeflag: tar.TypeReg, Mode: 0o644},
	}, "sensitive plaintext")

	result, err := Unlock(encrypted, pwOpen, UnlockOptions{Extract: true})
	if err != nil {
		t.Fatalf("extract archive: %v", err)
	}

	checks := []struct {
		path string
		want os.FileMode
	}{
		{result.Dst, 0o700},
		{filepath.Join(result.Dst, "private"), 0o700},
		{filepath.Join(result.Dst, "private", "secret.txt"), 0o600},
		{filepath.Join(result.Dst, "private", "run.sh"), 0o700},
		{filepath.Join(result.Dst, "implicit"), 0o700},
		{filepath.Join(result.Dst, "implicit", "secret.txt"), 0o600},
	}
	for _, check := range checks {
		info, err := os.Stat(check.path)
		if err != nil {
			t.Fatalf("stat %s: %v", check.path, err)
		}
		if got := info.Mode().Perm(); got != check.want {
			t.Errorf("%s permissions = %04o, want %04o", check.path, got, check.want)
		}
	}
}

func TestExtractArchivePreservesExistingDirectory(t *testing.T) {
	base := t.TempDir()
	work := filepath.Join(base, "work")
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	encrypted := filepath.Join(work, "archive.tar.plk")
	lockTar(t, encrypted, []tar.Header{
		{Name: "target/", Typeflag: tar.TypeDir, Mode: 0o755},
		{Name: "target/new.txt", Typeflag: tar.TypeReg, Mode: 0o644},
	}, "new data")

	dst := filepath.Join(work, "target")
	if err := os.Mkdir(dst, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dst, "keep.txt"), []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}

	result, err := Unlock(encrypted, pwOpen, UnlockOptions{Extract: true})
	if err != nil {
		t.Fatal(err)
	}
	if want := dst + " (1)"; result.Dst != want {
		t.Fatalf("extracted to %q, want %q", result.Dst, want)
	}
	if data, err := os.ReadFile(filepath.Join(dst, "keep.txt")); err != nil || string(data) != "keep me" {
		t.Fatalf("existing directory was changed: %q, %v", data, err)
	}
	if data, err := os.ReadFile(filepath.Join(result.Dst, "new.txt")); err != nil || string(data) != "new data" {
		t.Fatalf("new directory contents incorrect: %q, %v", data, err)
	}
	noTemps(t, base)
}
