// Command payout rehearses the bundled synthetic Programs statement offline.
// All keys are public test vectors. Never fund these accounts.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"fmt"
	"log"
	"math/big"
	"os"
	"strings"

	iceroot "github.com/iceroot-network/sdk-go"
)

//go:embed testdata/payments.json
var export []byte

const network = `{"name":"offline-payout","chainId":70101,"hrp":"ice","genesisHash":"abababababababababababababababababababababababababababababababab","epoch":"2026-01-01T00:00:00Z","slip44":1,"token":{"symbol":"ROOT","decimals":18}}`

type instruction struct {
	Entry       string `json:"entry"`
	Pool        string `json:"pool"`
	Amount      string `json:"amount"`
	Related     bool   `json:"related_party"`
	Fingerprint string `json:"fingerprint"`
	Memo        string `json:"memo"`
	Payment     struct {
		Sender     string                `json:"pool_address"`
		Recipients []iceroot.IDRecipient `json:"recipients"`
	} `json:"payment"`
}

func (tx instruction) check() error {
	var lines []string
	total := new(big.Int)
	for _, recipient := range tx.Payment.Recipients {
		amount, ok := new(big.Int).SetString(recipient.Amount, 10)
		if !ok || amount.Sign() <= 0 || amount.String() != recipient.Amount {
			return fmt.Errorf("%s has an invalid amount", tx.Entry)
		}
		total.Add(total, amount)
		lines = append(lines, recipient.Address+"="+recipient.Amount)
	}
	related := 0
	if tx.Related {
		related = 1
	}
	line := fmt.Sprintf("iceroot-entry:v1|%s|%s|%s|%d", tx.Entry, tx.Payment.Sender, strings.Join(lines, ","), related)
	fp := fmt.Sprintf("%x", sha256.Sum256([]byte(line)))
	if total.String() != tx.Amount || tx.Fingerprint != fp || tx.Memo != "iceroot:pay:v1 "+tx.Entry+" "+fp {
		return fmt.Errorf("%s does not match its allocation or memo", tx.Entry)
	}
	return nil
}

func rehearse(ctx context.Context, data []byte) ([]iceroot.IDTransactionSummary, error) {
	// Pin the complete reviewed example, including its statement and ordered entry set.
	if !bytes.Equal(data, export) {
		return nil, fmt.Errorf("the Programs export has changed")
	}
	var statement struct {
		Format       string        `json:"format"`
		Statement    string        `json:"statement"`
		Transactions []instruction `json:"transactions"`
	}
	if err := json.Unmarshal(data, &statement); err != nil {
		return nil, err
	}
	if statement.Format != "iceroot-unsigned-payments-v1" || statement.Statement != "MONTH-2030-04" {
		return nil, fmt.Errorf("unexpected statement")
	}
	for _, tx := range statement.Transactions {
		if err := tx.check(); err != nil {
			return nil, err
		}
	}

	sdk, err := iceroot.New(ctx)
	if err != nil {
		return nil, err
	}
	defer sdk.Close(context.Background())
	pin := iceroot.ChainIdentity{ChainID: "70101", GenesisHash: strings.Repeat("ab", 32), Hrp: "ice"}
	chain, err := sdk.LoadIDOfflineChain(ctx, pin, json.RawMessage(network))
	if err != nil {
		return nil, err
	}
	defer chain.Release(context.Background())

	// One transfer per entry. Fees and account nonces are local rehearsal inputs.
	labels := map[string]string{"campaigns": "alice", "community": "carol"}
	nonces := make(map[string]uint64)
	var results []iceroot.IDTransactionSummary
	for _, tx := range statement.Transactions {
		label, ok := labels[tx.Pool]
		if !ok {
			return nil, fmt.Errorf("%s names an unknown pool", tx.Entry)
		}
		seed := sha256.Sum256([]byte("heartwood ac vector seed/account/" + label))
		nonces[tx.Payment.Sender]++
		summary, err := chain.RehearseTransfer(ctx, iceroot.IDOfflineTransfer{
			Sender: tx.Payment.Sender, Nonce: nonces[tx.Payment.Sender],
			Outputs: tx.Payment.Recipients, Memo: tx.Memo,
		}, seed[:])
		if err != nil {
			return nil, fmt.Errorf("%s: %w", tx.Entry, err)
		}
		results = append(results, summary)
	}
	return results, nil
}

func main() {
	data := export
	if len(os.Args) > 2 {
		log.Fatal("usage: payout [payments.json]")
	}
	if len(os.Args) == 2 {
		var err error
		data, err = os.ReadFile(os.Args[1])
		if err != nil {
			log.Fatal(err)
		}
	}
	rows, err := rehearse(context.Background(), data)
	if err != nil {
		log.Fatal(err)
	}
	for _, row := range rows {
		fmt.Printf("Verified %s (nonce %d, fee %s base units)\n", row.ID, row.Nonce, row.Fee)
	}
}
