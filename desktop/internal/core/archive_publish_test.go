package core

import (
	"archive/tar"
	"errors"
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
