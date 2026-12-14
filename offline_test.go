package iceroot

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"
)

func offlineNetwork() (ChainIdentity, json.RawMessage) {
	pin := ChainIdentity{Hrp: "ice", ChainID: "70101", GenesisHash: strings.Repeat("ab", 32)}
	network := json.RawMessage(`{"name":"offline-payout","chainId":70101,"hrp":"ice","genesisHash":"` + pin.GenesisHash + `","epoch":"2026-01-01T00:00:00Z","slip44":1,"token":{"symbol":"ROOT","decimals":18}}`)
	return pin, network
}

func TestOfflineChainRequiresIndependentPins(t *testing.T) {
	ctx := context.Background()
	s := testSDK(t)
	pin, network := offlineNetwork()
	c, err := s.LoadIDOfflineChain(ctx, pin, network)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Release(ctx)
	if _, err := s.LoadIDChain(ctx, IDDevnet(), network); err == nil {
		t.Fatal("devnet accepted ice")
	}
	ordinary := testChain(t, s)
	if ordinary.Hrp != "tice" {
		t.Fatal("the devnet prefix changed")
	}
	if _, err := NetworkPresets()["mainnet"].Profile(); err == nil {
		t.Fatal("the mainnet preset must stay unavailable")
	}
	for _, edit := range []func(*ChainIdentity){
		func(p *ChainIdentity) { p.ChainID = "" },
		func(p *ChainIdentity) { p.GenesisHash = "" },
		func(p *ChainIdentity) { p.Hrp = "" },
		func(p *ChainIdentity) { p.ChainID = "70102" },
		func(p *ChainIdentity) { p.GenesisHash = idGenesis },
		func(p *ChainIdentity) { p.Hrp = "tice" },
	} {
		bad := pin
		edit(&bad)
		if _, err := s.LoadIDOfflineChain(ctx, bad, network); err == nil {
			t.Fatalf("accepted pin %+v", bad)
		}
	}
	for _, file := range []json.RawMessage{
		nil,
		append(bytes.Clone(network), ' ', '{', '}'),
		bytes.Replace(network, []byte(`"ice"`), []byte(`"tice"`), 1),
		bytes.Replace(network, []byte(`"genesisHash"`), []byte(`"missing"`), 1),
		bytes.Replace(network, []byte("{"), []byte(`{"chainId":70102,`), 1),
		bytes.Replace(network, []byte("{"), []byte(`{"genesisHash":"`+idGenesis+`",`), 1),
		bytes.Replace(network, []byte("{"), []byte(`{"hr\u0070":"tice",`), 1),
		bytes.Replace(network, []byte("{"), []byte(`{"relays":["https://relay.example"],`), 1),
		bytes.Replace(network, []byte("{"), []byte(`{"indexer":"https://indexer.example",`), 1),
	} {
		if _, err := s.LoadIDOfflineChain(ctx, pin, file); err == nil {
			t.Fatalf("accepted file %s", file)
		}
	}
}

func TestOfflineTransferChecksSenderAndRecipient(t *testing.T) {
	ctx := context.Background()
	s := testSDK(t)
	pin, network := offlineNetwork()
	c, err := s.LoadIDOfflineChain(ctx, pin, network)
	if err != nil {
		t.Fatal(err)
	}
	const label = "heartwood ac vector seed/account/alice"
	const pool = "ice1lmuvnjt6f7v7a527zyrt43nj3d4m9u248nnwcjktj0tkn3xfk47qx6wc85"
	tx := IDOfflineTransfer{Sender: pool, Nonce: 1, Outputs: []IDRecipient{{Address: pool, Amount: "1"}}}
	refuse := func(tx IDOfflineTransfer, label string) {
		t.Helper()
		seed := sha256.Sum256([]byte(label))
		if _, err := c.RehearseTransfer(ctx, tx, seed[:]); err == nil {
			t.Fatal("unexpected success")
		}
		if seed != [32]byte{} {
			t.Fatal("seed retained")
		}
	}
	refuse(tx, "wrong pool")
	bad := tx
	bad.Fee = &IDFee{Kind: "unchecked", Amount: "1"}
	refuse(bad, label)
	for _, recipient := range []IDRecipient{
		{Address: idGoldenAddress, Amount: "1"},
		{Address: pool + "x", Amount: "1"},
		{Address: pool, Amount: "0"},
		{Address: pool, Amount: strings.Repeat("9", 80)},
	} {
		bad = tx
		bad.Outputs = []IDRecipient{recipient}
		refuse(bad, label)
	}
	seed := sha256.Sum256([]byte(label))
	if _, err := c.RehearseTransfer(ctx, tx, seed[:]); err != nil {
		t.Fatal(err)
	}
	if seed != [32]byte{} {
		t.Fatal("seed retained after success")
	}
	if err := c.Release(ctx); err != nil {
		t.Fatal(err)
	}
	refuse(tx, label)
}
