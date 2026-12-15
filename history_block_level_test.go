package iceroot

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

// The indexer lists a block's own credits (the producer's payout and the donations) in an account's history
// next to its transactions. The page here is the shared devnet's real answer for a validator (public data
// only: addresses, hashes, heights, amounts).
func TestHistoryPageOfAValidatorHoldsBlockLevelEntries(t *testing.T) {
	raw, err := os.ReadFile("testdata/v2/live-devnet-validator-history.answer.json")
	if err != nil {
		t.Fatal(err)
	}
	var page struct {
		Transactions []struct {
			BlockIdentifier struct {
				Index uint64 `json:"index"`
				Hash  string `json:"hash"`
			} `json:"block_identifier"`
			Transaction json.RawMessage `json:"transaction"`
		} `json:"transactions"`
	}
	if err := json.Unmarshal(raw, &page); err != nil {
		t.Fatal(err)
	}
	if len(page.Transactions) != 25 {
		t.Fatalf("%d entries", len(page.Transactions))
	}
	blocks, transactions := 0, 0
	for _, found := range page.Transactions {
		node, err := ParseNodeTransaction(found.Transaction)
		if err != nil {
			t.Fatalf("an entry of the page is refused: %v", err)
		}
		if !node.IsBlockLevel() {
			transactions++
			if node.Metadata.Kind != "transaction" || node.Metadata.TypeName == "" || node.Metadata.Sender == "" {
				t.Fatalf("%+v", node.Metadata)
			}
			continue
		}
		blocks++
		// The identifier of a block's own entry is the block's.
		if node.TransactionIdentifier.Hash != found.BlockIdentifier.Hash || node.Metadata.Sender != "" || node.Metadata.TypeName != "" {
			t.Fatalf("%+v", node)
		}
		rewards := 0
		for _, operation := range node.Operations {
			if operation.Type == "REWARD" && operation.Amount != nil && !strings.HasPrefix(operation.Amount.Value, "-") && operation.Amount.Value != "0" {
				rewards++
			}
		}
		if rewards != 1 {
			t.Fatalf("%d payouts in %+v", rewards, node.Operations)
		}
		// It is not a transaction: the decoder says so instead of asking for bytes it does not have.
		var chain *IDChain
		if _, err := chain.DecodeNodeTransaction(t.Context(), node, nil); err == nil || !strings.Contains(err.Error(), "not a transaction") {
			t.Fatalf("%v", err)
		}
	}
	if blocks < 10 || transactions == 0 {
		t.Fatalf("%d block-level entries, %d transactions", blocks, transactions)
	}
}

func historyBlock(t testing.TB, name string) (BlockIdentifier, []IDNodeTransaction) {
	t.Helper()
	var answer struct {
		Block struct {
			Identifier   BlockIdentifier     `json:"block_identifier"`
			Transactions []IDNodeTransaction `json:"transactions"`
		} `json:"block"`
	}
	if err := json.Unmarshal(historyFixture(t, "block."+name), &answer); err != nil {
		t.Fatal(err)
	}
	return answer.Block.Identifier, answer.Block.Transactions
}

func TestSealedBlockPreservesCredits(t *testing.T) {
	id, rows := historyBlock(t, "sealed")
	_, full := historyBlock(t, "full-negotiated")
	if len(rows) != 2 || len(full) != 2 || !rows[1].IsBlockLevel() ||
		rows[1].TransactionIdentifier.Hash != id.Hash || rows[1].Metadata.WitnessStatus != "" ||
		len(rows[1].Operations) == 0 || !reflect.DeepEqual(rows[1], full[1]) {
		t.Fatal("the block credit changed")
	}
	var chain *IDChain
	if _, err := chain.NodeActivity(t.Context(), rows[1], nil, ""); errorCode(err) != "InvalidArgument" {
		t.Fatalf("block credit read as a transaction: %v", err)
	}
}
