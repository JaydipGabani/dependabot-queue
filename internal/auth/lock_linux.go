package auth

import (
	"context"
	"errors"
	"os"
	"syscall"
)

// Rotate reconciles the latest reviewer access envelope in a dedicated Azure
// Key Vault. This Linux operator entry point is not used by the polling worker.
func Rotate(ctx context.Context, configFile string) error {
	// All rotator Jobs must mount the same ReadWriteOncePod volume here.
	// CronJob's Forbid alone is insufficient (manual/duplicate Jobs).
	return withRotatorLock("/var/lib/dependabot-queue-rotator/rotate.lock", func() error {
		return newClient(nil).rotate(ctx, configFile, workloadIdentity{
			tenant: os.Getenv("AZURE_TENANT_ID"), clientID: os.Getenv("AZURE_CLIENT_ID"),
			assertionFile: os.Getenv("AZURE_FEDERATED_TOKEN_FILE"),
		})
	})
}

func withRotatorLock(path string, run func() error) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return errors.New("cannot open lock on the rotator volume")
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return errors.New("cannot acquire exclusive rotator lock")
	}
	return run()
}
