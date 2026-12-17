// Command cutover-sign produces one observer-signed V2 opening balance using
// the lab observer's key. It is local signer tooling, not part of the
// coordinator; the private key stays in the operator service's owner-only
// key file and the signed statement is written to stdout.
package main

import (
	"encoding/json"
	"flag"
	"os"
	"time"

	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/factory"
)

func main() {
	keyFile := flag.String("key-file", "", "observer PKCS#8 Ed25519 private key")
	project := flag.String("project", "power", "project")
	account := flag.String("account", "lab-budget", "billable account")
	opening := flag.Int64("opening-micros", 5000, "opening balance in micros")
	flag.Parse()
	if *keyFile == "" {
		os.Exit(2)
	}
	key, err := evidence.LoadSigningKey(*keyFile)
	if err != nil {
		os.Exit(3)
	}
	cutover := factory.V2Cutover{
		Schema:        "esf/order/budget/cutover/v2",
		Project:       *project,
		Account:       *account,
		At:            time.Now().UTC(),
		OpeningMicros: *opening,
	}
	if err := cutover.Sign(key); err != nil {
		os.Exit(4)
	}
	raw, err := json.Marshal(cutover)
	if err != nil {
		os.Exit(5)
	}
	if _, err := os.Stdout.Write(append(raw, '\n')); err != nil {
		os.Exit(6)
	}
}
