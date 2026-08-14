package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/arqbound/out-of-band-secret-proxy/internal/certs"
)

func main() {
	certOut := flag.String("cert", "certs/ca.crt", "CA certificate output path")
	keyOut := flag.String("key", "certs/ca.key", "CA private key output path")
	flag.Parse()

	a, err := certs.LoadOrGenerate(*certOut, *keyOut)
	if err != nil {
		fmt.Fprintf(os.Stderr, "genca: %v\n", err)
		os.Exit(1)
	}
	_ = a
	fmt.Printf("wrote %s and %s\n", *certOut, *keyOut)
}
