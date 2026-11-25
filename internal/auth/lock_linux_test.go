package auth

import (
	"path/filepath"
	"testing"
)

func TestRotationRequiresExclusiveLockAndReleasesIt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lock")
	runs := 0
	count := func() error { runs++; return nil }
	err := withRotatorLock(path, func() error {
		if withRotatorLock(path, count) == nil || runs != 0 {
			t.Fatal("duplicate rotation writer was not fenced")
		}
		return nil
	})
	if err != nil || withRotatorLock(path, count) != nil || runs != 1 {
		t.Fatal("next rotation writer could not acquire lock")
	}
}
