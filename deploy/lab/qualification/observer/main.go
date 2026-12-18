package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	var cfg config
	var spent int64
	fs := flag.NewFlagSet("esf-lab-observer", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.StringVar(&cfg.SocketPath, "socket", "", "absolute Unix stream socket path (in an existing owner-only 0700 directory)")
	fs.StringVar(&cfg.KeyFile, "key-file", "", "owner-only PKCS#8 Ed25519 private key PEM")
	fs.StringVar(&cfg.PolicyDigest, "policy-digest", "", "expected policy digest sha256:<64 lowercase hex>")
	fs.StringVar(&cfg.ControlAddr, "control-addr", "0.0.0.0:18081", "HTTP control listener address")
	fs.Int64Var(&spent, "spent-micros", 17, "positive signed final spend in micros (capped at each request limit)")
	fs.StringVar(&cfg.LookupPath, "lookup-path", "", "optional owner-only JSON ledger for completed signed usage lookup pairs")
	fs.StringVar(&cfg.AuditLog, "audit-log", "", "optional owner-only audit log receiving bounded counts only")
	fs.BoolVar(&cfg.PacketObserve, "packet-observe", true, "best-effort Linux AF_PACKET TCP SYN observation for denied isolation targets")
	if err := fs.Parse(os.Args[1:]); err != nil {
		os.Exit(2)
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "esf-lab-observer: positional arguments are not supported")
		os.Exit(2)
	}
	cfg.SpentMicros = spent
	if err := run(cfg); err != nil {
		fmt.Fprintf(os.Stderr, "esf-lab-observer: %v\n", err)
		os.Exit(1)
	}
}

func run(cfg config) error {
	srv, err := startObserver(cfg)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()
	srv.shutdown()
	return nil
}

var errNoObserver = errors.New("observer is not running")
