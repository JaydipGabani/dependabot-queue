// Command rotate reconciles one Key Vault device-flow authorization on AKS.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/JaydipGabani/dependabot-queue/internal/auth"
)

func run() error {
	if len(os.Args) != 2 {
		return errors.New("usage: rotate /absolute/path/to/rotator.json")
	}
	stopCtx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	ctx, cancel := context.WithTimeout(stopCtx, 2*time.Minute)
	defer cancel()
	return auth.Rotate(ctx, os.Args[1])
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
