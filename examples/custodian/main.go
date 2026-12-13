// The custodian example derives an address pool for the IceRoot chain offline, signs a message
// with the key of one address in an isolated runtime, and checks the signature in a second
// runtime that holds no key. It contacts no node. The chain is the network description
// (network.json) the operator gives it.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	sdk "github.com/iceroot-network/sdk-go"
)

// run is the example: args are the command line without the program name, env reads an
// environment variable, and the results are written to out as one JSON object per line.
func run(args []string, env func(string) string, out io.Writer) error {
	flags := flag.NewFlagSet("custodian", flag.ContinueOnError)
	network := flags.String("network", "", "path of the network description (network.json) of the chain")
	count := flags.Uint("count", 3, "address pool size, at most 10000")
	index := flags.Uint("index", 0, "address index of the key that signs")
	message := flags.String("sign", "", "text to sign with the key at -index, and to verify in a second runtime")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *network == "" {
		return fmt.Errorf("give the network description with -network")
	}
	if *count > 10000 {
		return fmt.Errorf("count exceeds 10000")
	}
	if *index > 1<<31-1 {
		return fmt.Errorf("index exceeds 2^31 - 1")
	}
	phrase := env("ICEROOT_PHRASE")
	if phrase == "" {
		return fmt.Errorf("set ICEROOT_PHRASE to an existing recovery phrase")
	}
	description, err := os.ReadFile(*network)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	encode := json.NewEncoder(out).Encode

	// The offline runtime holds the phrase and the keys.
	offline, err := sdk.New(ctx)
	if err != nil {
		return err
	}
	defer offline.Close(context.Background())
	p := sdk.IDDevnet()
	chain, err := offline.LoadIDChain(ctx, p, description)
	if err != nil {
		return err
	}
	defer chain.Release(context.Background())
	addresses, err := offline.IDAddressPool(ctx, chain, phrase, sdk.AccountOptions{}, uint32(*count))
	if err != nil {
		return err
	}
	if err = encode(map[string]any{"network": chain.Name, "chainId": chain.ChainID, "addresses": addresses}); err != nil {
		return err
	}
	if *message == "" {
		return nil
	}
	// A service applies its approval policy to this exact text before it signs. The core wipes the
	// bytes it is given, but []byte(phrase) is a copy: the Go string read from the environment stays in
	// memory (see IDAccountFromPhrase). A service that must not keep the phrase reads it as bytes from
	// a file or standard input and passes those.
	signer, err := offline.IDAccountFromPhraseBytes(ctx, chain, []byte(phrase), sdk.AccountOptions{Index: uint32(*index)})
	if err != nil {
		return err
	}
	defer signer.Release(context.Background())
	signature, err := signer.SignMessage(ctx, chain, []byte(*message))
	if err != nil {
		return err
	}
	if err = encode(map[string]any{"address": signer.Address, "signature": signature}); err != nil {
		return err
	}

	// The verifying runtime holds no key and no phrase.
	online, err := sdk.New(ctx)
	if err != nil {
		return err
	}
	defer online.Close(context.Background())
	verifying, err := online.LoadIDChain(ctx, p, description)
	if err != nil {
		return err
	}
	defer verifying.Release(context.Background())
	ok, err := verifying.VerifyMessage(ctx, []byte(*message), signature)
	if err != nil {
		return err
	}
	if err = encode(map[string]any{"verified": ok}); err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("the signature does not verify")
	}
	return nil
}

func main() {
	if err := run(os.Args[1:], os.Getenv, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
