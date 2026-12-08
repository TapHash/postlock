package core

import (
	"archive/tar"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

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
