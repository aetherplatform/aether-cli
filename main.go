package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/aetherplatform/aether-cli/internal/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	args := os.Args[1:]
	if err := cli.Run(ctx, args, cli.DefaultDeps()); err != nil {
		cli.FormatError(os.Stderr, err, cli.WantsJSON(args))
		os.Exit(cli.ExitCode(err))
	}
}
