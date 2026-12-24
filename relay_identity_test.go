package iceroot

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// identityRelay is a relay with its own answers; an answer that is not set is an HTTP 503. It counts
// what it was asked.
type identityRelay struct {
	*httptest.Server
	mu      sync.Mutex
	answers map[string][]byte
	asked   map[string]int
}

func newIdentityRelay(t *testing.T, answers map[string][]byte) *identityRelay {
	t.Helper()
	relay := &identityRelay{answers: answers, asked: map[string]int{}}
	relay.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, "/api")
		relay.mu.Lock()
		relay.asked[path]++
		answer, ok := relay.answers[path]
		relay.mu.Unlock()
		if !ok {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(answer)
	}))
	t.Cleanup(relay.Close)
	return relay
}

func (r *identityRelay) count(path string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.asked[path]
}

const otherGenesis = "7777777777777777777777777777777777777777777777777777777777777777"

// testnetConfiguration is the recorded configuration answer with its genesis hash replaced.
func testnetConfiguration(t *testing.T, genesis string) []byte {
	t.Helper()
	var parsed map[string]any
	if err := json.Unmarshal(tnFile(t, "network-configuration.testnet.answer.json"), &parsed); err != nil {
		t.Fatal(err)
	}
	parsed["genesis_hash"] = genesis
	out, err := json.Marshal(parsed)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func testnetNetwork(t *testing.T) json.RawMessage {
	t.Helper()
	network, err := json.Marshal(map[string]any{
		"name": "testnet", "chainId": 17668, "hrp": "tice", "genesisHash": tnGenesis,
		"epoch": "2026-12-11T18:00:00Z", "token": map[string]any{"symbol": "ROOT", "decimals": 18}, "slip44": 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	return network
}

// A profile that pins only the chain id and loads the network file takes the file's genesis: the
// first relay is held to it, not trusted to name it.
func TestAChainLoadedFromAFileHoldsTheFirstRelayToItsGenesis(t *testing.T) {
	s := testSDK(t)
	ctx := context.Background()
	fees := tnFile(t, "network-fees.testnet.answer.json")
	wrong := newIdentityRelay(t, map[string][]byte{"/network/configuration": testnetConfiguration(t, otherGenesis), "/network/fees": fees})
	right := newIdentityRelay(t, map[string][]byte{"/network/configuration": testnetConfiguration(t, tnGenesis), "/network/fees": fees})

	for _, c := range []struct {
		relay *identityRelay
		ok    bool
	}{{wrong, false}, {right, true}} {
		profile := NewIDDevnet(IDDevnetOptions{Relays: []string{c.relay.URL + "/api"}, ChainID: "17668"})
		chain, err := s.LoadIDChain(ctx, profile, testnetNetwork(t))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = chain.Release(context.Background()) })
		if chain.profile.Chain.GenesisHash != tnGenesis || chain.profile.Chain.ChainID != "17668" {
			t.Fatalf("the chain's profile pins %+v, want the file's identity", chain.profile.Chain)
		}
		transport := transportOf(t, s, TransportOptions{}, c.relay.URL+"/api")
		relay, err := chain.ConnectRelay(ctx, transport)
		if c.ok {
			if err != nil {
				t.Fatalf("the relay of the file's genesis: %v", err)
			}
			_ = relay.Release(ctx)
		} else if errorCode(err) != "WrongChain" {
			t.Fatalf("a relay of another genesis than the file's: %v", err)
		}
		if !c.ok {
			_, err = chain.WaitFinal(ctx, transport, finGenTx, FinalityWaitOptions{Block: &finGenesisBlock})
			if errorCode(err) != "WrongChain" || c.relay.count("/block/transaction") != 0 {
				t.Fatalf("finality must check the file's genesis before reading the transaction: %v", err)
			}
		}
	}
}

// Reads that fail over to a second relay are held to that relay's own identity check: a relay that
// serves another chain's configuration is skipped, and its answers are never used.
func TestFailoverChecksTheIdentityOfEachRelayItUses(t *testing.T) {
	s := testSDK(t)
	ctx := context.Background()
	fees := tnFile(t, "network-fees.testnet.answer.json")
	good := testnetConfiguration(t, tnGenesis)
	profileOf := func(relays ...*identityRelay) Profile {
		urls := make([]string, len(relays))
		for i, relay := range relays {
			urls[i] = relay.URL + "/api"
		}
		return NewIDDevnet(IDDevnetOptions{Relays: urls, ChainID: "17668", GenesisHash: tnGenesis})
	}
	connect := func(profile Profile) (*IDRelay, *Transport) {
		chain, err := s.LoadIDChain(ctx, profile, testnetNetwork(t))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = chain.Release(context.Background()) })
		transport := transportOf(t, s, TransportOptions{HTTP: nil}, profile.API.Relays...)
		relay, err := chain.ConnectRelay(ctx, transport)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = relay.Release(context.Background()) })
		return relay, transport
	}

	// The first relay checks out and then stops answering reads; the second serves another chain's
	// configuration under the same network name.
	first := newIdentityRelay(t, map[string][]byte{"/network/configuration": good})
	impostor := newIdentityRelay(t, map[string][]byte{"/network/configuration": testnetConfiguration(t, otherGenesis), "/network/fees": fees})
	relay, transport := connect(profileOf(first, impostor))
	if _, _, err := relay.Raw(ctx, transport, "networkFees", nil); errorCode(err) != "WrongChain" {
		t.Fatalf("a read that failed over to a relay of another chain: %v", err)
	}
	if impostor.count("/network/configuration") == 0 {
		t.Fatal("the second relay was used without its identity being read")
	}

	// A second relay of the same chain is checked once, then used.
	first = newIdentityRelay(t, map[string][]byte{"/network/configuration": good})
	second := newIdentityRelay(t, map[string][]byte{"/network/configuration": good, "/network/fees": fees})
	relay, transport = connect(profileOf(first, second))
	for range 2 {
		decoded, body, err := relay.Raw(ctx, transport, "networkFees", nil)
		if err != nil || len(decoded) == 0 || string(body) != string(fees) {
			t.Fatalf("a read of the second relay: %v", err)
		}
	}
	if second.count("/network/configuration") != 1 || second.count("/network/fees") != 2 {
		t.Fatalf("the second relay was asked for its configuration %d times and for fees %d times", second.count("/network/configuration"), second.count("/network/fees"))
	}
}

func TestReadOnReleasedRelayReturnsError(t *testing.T) {
	s := testSDK(t)
	ctx := t.Context()
	fees := tnFile(t, "network-fees.testnet.answer.json")
	good := testnetConfiguration(t, tnGenesis)

	connect := func(urls ...string) (*IDRelay, *Transport) {
		t.Helper()
		profile := NewIDDevnet(IDDevnetOptions{Relays: urls, ChainID: "17668", GenesisHash: tnGenesis})
		chain, err := s.LoadIDChain(ctx, profile, testnetNetwork(t))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = chain.Release(context.Background()) })
		transport := transportOf(t, s, TransportOptions{MinInterval: -1}, urls...)
		relay, err := chain.ConnectRelay(ctx, transport)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = relay.Release(context.Background()) })
		return relay, transport
	}

	t.Run("after release", func(t *testing.T) {
		server := newIdentityRelay(t, map[string][]byte{"/network/configuration": good, "/network/fees": fees})
		relay, transport := connect(server.URL + "/api")
		if _, err := relay.Read(ctx, transport, "networkFees", nil); err != nil {
			t.Fatalf("read before release: %v", err)
		}
		cfgBefore, feesBefore := server.count("/network/configuration"), server.count("/network/fees")
		if err := relay.Release(ctx); err != nil {
			t.Fatalf("first release: %v", err)
		}
		if err := relay.Release(ctx); err != nil {
			t.Fatalf("second release: %v", err)
		}
		if _, err := relay.Read(ctx, transport, "networkFees", nil); errorCode(err) != "InvalidArgument" {
			t.Fatalf("read after release: got %v, want InvalidArgument", err)
		}
		if server.count("/network/configuration") != cfgBefore || server.count("/network/fees") != feesBefore {
			t.Fatalf("released relay sent requests: cfg %d->%d, fees %d->%d",
				cfgBefore, server.count("/network/configuration"), feesBefore, server.count("/network/fees"))
		}
	})

	t.Run("released during failover", func(t *testing.T) {
		first := newIdentityRelay(t, map[string][]byte{"/network/configuration": good})
		var target atomic.Pointer[IDRelay]
		var secondFees atomic.Int32
		second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			path := strings.TrimPrefix(r.URL.Path, "/api")
			if path == "/network/configuration" {
				if r := target.Load(); r != nil {
					_ = r.Release(context.Background())
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(good)
				return
			}
			secondFees.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(fees)
		}))
		t.Cleanup(second.Close)
		third := newIdentityRelay(t, map[string][]byte{"/network/configuration": good, "/network/fees": fees})

		relay, transport := connect(first.URL+"/api", second.URL+"/api", third.URL+"/api")
		target.Store(relay)

		if _, err := relay.Read(ctx, transport, "networkFees", nil); errorCode(err) != "InvalidArgument" {
			t.Fatalf("read released during failover: got %v, want InvalidArgument", err)
		}
		if secondFees.Load() != 0 {
			t.Fatalf("second relay answered %d fee requests after release", secondFees.Load())
		}
		if third.count("/network/configuration") != 0 || third.count("/network/fees") != 0 {
			t.Fatalf("third relay was contacted after release")
		}
	})
}

func TestReleasedRelayConcurrentReads(t *testing.T) {
	s := testSDK(t)
	ctx := t.Context()
	fees := tnFile(t, "network-fees.testnet.answer.json")
	good := testnetConfiguration(t, tnGenesis)

	for _, failover := range []bool{false, true} {
		name := "primary"
		if failover {
			name = "failover"
		}
		t.Run(name, func(t *testing.T) {
			for range 6 {
				var urls []string
				if failover {
					first := newIdentityRelay(t, map[string][]byte{"/network/configuration": good})
					second := newIdentityRelay(t, map[string][]byte{"/network/configuration": good, "/network/fees": fees})
					urls = []string{first.URL + "/api", second.URL + "/api"}
				} else {
					first := newIdentityRelay(t, map[string][]byte{"/network/configuration": good, "/network/fees": fees})
					urls = []string{first.URL + "/api"}
				}
				profile := NewIDDevnet(IDDevnetOptions{Relays: urls, ChainID: "17668", GenesisHash: tnGenesis})
				chain, err := s.LoadIDChain(ctx, profile, testnetNetwork(t))
				if err != nil {
					t.Fatal(err)
				}
				transport := transportOf(t, s, TransportOptions{MinInterval: -1}, urls...)
				relay, err := chain.ConnectRelay(ctx, transport)
				if err != nil {
					_ = chain.Release(context.Background())
					t.Fatal(err)
				}

				start := make(chan struct{})
				var wg sync.WaitGroup
				for range 6 {
					wg.Add(1)
					go func() {
						defer wg.Done()
						<-start
						for range 3 {
							_, err := relay.Read(ctx, transport, "networkFees", nil)
							if err != nil && errorCode(err) != "InvalidArgument" {
								t.Errorf("concurrent read returned unexpected error: %v", err)
							}
						}
					}()
				}
				for range 2 {
					wg.Add(1)
					go func() {
						defer wg.Done()
						<-start
						if err := relay.Release(ctx); err != nil {
							t.Errorf("concurrent release: %v", err)
						}
					}()
				}
				close(start)
				wg.Wait()
				_ = chain.Release(context.Background())
			}
		})
	}
}

func TestConnectRelaySkipsAFirstRelayOfAnotherChain(t *testing.T) {
	s := testSDK(t)
	ctx := t.Context()
	fees := tnFile(t, "network-fees.testnet.answer.json")
	good := testnetConfiguration(t, tnGenesis)
	other := testnetConfiguration(t, strings.Repeat("0", 64))
	wrong := newIdentityRelay(t, map[string][]byte{"/network/configuration": other, "/network/fees": fees})
	right := newIdentityRelay(t, map[string][]byte{"/network/configuration": good, "/network/fees": fees})
	chainOf := func(urls ...string) (*IDChain, *Transport) {
		t.Helper()
		profile := NewIDDevnet(IDDevnetOptions{Relays: urls, ChainID: "17668", GenesisHash: tnGenesis})
		chain, err := s.LoadIDChain(ctx, profile, testnetNetwork(t))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = chain.Release(context.Background()) })
		return chain, transportOf(t, s, TransportOptions{MinInterval: -1}, urls...)
	}
	chain, transport := chainOf(wrong.URL+"/api", right.URL+"/api")
	relay, err := chain.ConnectRelay(ctx, transport)
	if err != nil {
		t.Fatalf("connect past a relay of another chain: %v", err)
	}
	t.Cleanup(func() { _ = relay.Release(context.Background()) })
	if string(relay.Configuration) != string(good) {
		t.Fatalf("configuration %s, want the serving relay's", relay.Configuration)
	}
	if _, err := relay.Read(ctx, transport, "networkFees", nil); err != nil {
		t.Fatalf("a read past a relay of another chain: %v", err)
	}
	if wrong.count("/network/fees") != 0 {
		t.Fatalf("the relay of another chain was asked for fees %d times", wrong.count("/network/fees"))
	}
	wrong2 := newIdentityRelay(t, map[string][]byte{"/network/configuration": other, "/network/fees": fees})
	chain, transport = chainOf(wrong.URL+"/api", wrong2.URL+"/api")
	if _, err := chain.ConnectRelay(ctx, transport); errorCode(err) != "WrongChain" {
		t.Fatalf("no relay serving the chain: got %v, want WrongChain", err)
	}
	if wrong.count("/network/fees") != 0 || wrong2.count("/network/fees") != 0 {
		t.Fatal("a relay of another chain was asked for fees")
	}
}

func TestWaitFinalSkipsAFirstRelayOfAnotherChain(t *testing.T) {
	s := testSDK(t)
	ctx := t.Context()
	good := finFixture(t, "network-configuration.answer.json")
	other := finFixture(t, "network-configuration.other-genesis.answer.json")
	view := finFixture(t, "block-transaction.enforced.answer.json")
	wrong := newIdentityRelay(t, map[string][]byte{"/network/configuration": other, "/block/transaction": view})
	right := newIdentityRelay(t, map[string][]byte{"/network/configuration": good, "/block/transaction": view})
	chainOf := func(urls ...string) (*IDChain, *Transport) {
		t.Helper()
		profile := NewIDDevnet(IDDevnetOptions{Relays: urls, ChainID: "27668", GenesisHash: finGenesis})
		chain, err := s.LoadIDChain(ctx, profile, idNetwork(t, "iceroot-devnet", finGenesis))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = chain.Release(context.Background()) })
		return chain, transportOf(t, s, TransportOptions{MinInterval: -1}, urls...)
	}
	var sleeps finSleeps
	chain, transport := chainOf(wrong.URL+"/api", right.URL+"/api")
	result, err := chain.WaitFinal(ctx, transport, finGenTx, FinalityWaitOptions{Block: &finGenesisBlock, Sleep: sleeps.sleep})
	if err != nil || !result.Final || result.Block != finGenesisBlock {
		t.Fatalf("a wait past a relay of another chain: %+v %v", result, err)
	}
	if wrong.count("/block/transaction") != 0 {
		t.Fatalf("the relay of another chain was asked for the transaction %d times", wrong.count("/block/transaction"))
	}
	wrong2 := newIdentityRelay(t, map[string][]byte{"/network/configuration": other, "/block/transaction": view})
	chain, transport = chainOf(wrong.URL+"/api", wrong2.URL+"/api")
	if _, err := chain.WaitFinal(ctx, transport, finGenTx, FinalityWaitOptions{Block: &finGenesisBlock, Sleep: sleeps.sleep}); errorCode(err) != "WrongChain" {
		t.Fatalf("no relay serving the chain: got %v, want WrongChain", err)
	}
	if wrong.count("/block/transaction") != 0 || wrong2.count("/block/transaction") != 0 {
		t.Fatal("a relay of another chain was asked for the transaction")
	}
}
