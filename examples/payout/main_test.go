package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"slices"
	"testing"

	iceroot "github.com/iceroot-network/sdk-go"
)

func TestProgramsExport(t *testing.T) {
	data, err := os.ReadFile("testdata/payments-expected.json")
	if err != nil {
		t.Fatal(err)
	}
	var want struct {
		Transfers []struct {
			Entry, Pool, Sender, Amount, Memo string
			Recipients                        []iceroot.IDRecipient
		}
		Debits map[string]string `json:"pool_debits"`
	}
	if err := json.Unmarshal(data, &want); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile("testdata/payments.json")
	if err != nil {
		t.Fatal(err)
	}
	// Keep the reference file identical to the public Programs fixture.
	if fmt.Sprintf("%x", sha256.Sum256(original)) != "2ce0babb20000820629f03e074e1cde91b0a060354f5a1ab8d5d800a06a96a8e" {
		t.Fatal("the bundled fixture differs from the Programs export")
	}
	rows, err := rehearse(context.Background(), original)
	if err != nil {
		t.Fatal(err)
	}
	// Independent native SDK results for the same synthetic chain, accounts and fees.
	ids := []string{
		"643e7a41184e661e07633d6411962266cdee5ff1eea6affc545e4dc406e5fa55",
		"dfbc6fba9633280e309390bd81c9a5d519b08b4491d8879ceb7ca185542775ae",
		"70cd77aba39d9759d4e595d85c7d6c4ff375389d59dcff5bbfc9c3e3c653cdbc",
	}
	fees := []string{"42500000000000000", "41750000000000000", "11250000000000000"}
	if len(rows) != len(ids) || len(rows) != len(want.Transfers) {
		t.Fatal("incomplete statement")
	}
	totals := map[string]*big.Int{}
	nonces := map[string]uint64{}
	for i, tx := range want.Transfers {
		r := rows[i]
		nonces[tx.Sender]++
		if r.ID != ids[i] || r.Sender != tx.Sender || r.Kind != "transfer" || r.Memo != tx.Memo || r.Fee != fees[i] || r.Nonce != nonces[tx.Sender] || r.CarriedKey != (r.Nonce == 1) || r.SignatureCount != 1 {
			t.Fatalf("%s has different transaction fields", tx.Entry)
		}
		var op struct{ Outputs []iceroot.IDRecipient }
		if err := json.Unmarshal(r.Operation, &op); err != nil || !slices.Equal(op.Outputs, tx.Recipients) {
			t.Fatalf("%s outputs differ", tx.Entry)
		}
		if totals[tx.Pool] == nil {
			totals[tx.Pool] = new(big.Int)
		}
		for _, out := range op.Outputs {
			n, ok := new(big.Int).SetString(out.Amount, 10)
			if !ok {
				t.Fatal("invalid decoded amount")
			}
			totals[tx.Pool].Add(totals[tx.Pool], n)
		}
		t.Logf("%s verified %s nonce %d fee %s", tx.Entry, r.ID, r.Nonce, r.Fee)
	}
	if len(totals) != len(want.Debits) {
		t.Fatal("different pools")
	}
	for pool, total := range totals {
		if total.String() != want.Debits[pool] {
			t.Fatalf("%s principal differs", pool)
		}
	}
}

func TestChangesRefusedBeforeSigning(t *testing.T) {
	for _, edit := range []func(*instruction){
		func(tx *instruction) { slices.Reverse(tx.Payment.Recipients) },
		func(tx *instruction) { tx.Payment.Recipients[0].Amount = "1" },
		func(tx *instruction) { tx.Payment.Sender = tx.Payment.Recipients[0].Address },
		func(tx *instruction) { tx.Related = !tx.Related },
		func(tx *instruction) { tx.Fingerprint = "" },
		func(tx *instruction) { tx.Memo += " " },
		func(tx *instruction) { tx.Amount = "1" },
	} {
		var doc struct{ Transactions []instruction }
		if err := json.Unmarshal(export, &doc); err != nil {
			t.Fatal(err)
		}
		tx := doc.Transactions[0]
		edit(&tx)
		if tx.check() == nil {
			t.Fatal("accepted a changed allocation")
		}
	}
	for _, bad := range [][]byte{
		bytes.ReplaceAll(export, []byte("ART-0002"), []byte("ART-0001")),
		bytes.ReplaceAll(export, []byte("campaigns"), []byte("unknown")),
		append(bytes.Clone(export), ' '),
		append(bytes.Clone(export), ' ', '{', '}'),
		export[:len(export)/2],
	} {
		if _, err := rehearse(context.Background(), bad); err == nil {
			t.Fatal("accepted a changed export")
		}
	}
}
