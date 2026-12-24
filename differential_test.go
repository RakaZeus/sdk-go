package iceroot

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestDifferential(t *testing.T) {
	native := os.Getenv("SDK_NATIVE_JSON")
	if native == "" {
		t.Skip("run scripts/test-cross-language.sh")
	}
	wasm, err := os.ReadFile(os.Getenv("SDK_TEST_WASM"))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	s, err := newSDK(ctx, wasm)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close(ctx)
	cmd := exec.Command(native)
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = input.Close(); _ = cmd.Wait() }()
	scanner := bufio.NewScanner(output)
	scanner.Buffer(make([]byte, 4096), maxJSON)
	calls := 0
	compare := func(op string, args map[string]any) json.RawMessage {
		t.Helper()
		args["op"] = op
		request, err := json.Marshal(args)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = input.Write(append(request, '\n')); err != nil {
			t.Fatal(err)
		}
		if !scanner.Scan() {
			t.Fatalf("native response: %v", scanner.Err())
		}
		var expected struct {
			Result json.RawMessage `json:"result"`
			Error  *Error          `json:"error"`
		}
		if err = json.Unmarshal(scanner.Bytes(), &expected); err != nil {
			t.Fatal(err)
		}
		var got json.RawMessage
		actualErr := s.call(ctx, op, args, &got)
		if expected.Error != nil {
			e, ok := actualErr.(*Error)
			if !ok || e.Code != expected.Error.Code || e.Message != expected.Error.Message || !bytes.Equal(e.Details, expected.Error.Details) {
				t.Fatalf("call %d %s: %v != %s", calls, op, actualErr, scanner.Text())
			}
		} else {
			if actualErr != nil || !bytes.Equal(got, expected.Result) {
				t.Fatalf("call %d %s: %s %v != %s", calls, op, got, actualErr, expected.Result)
			}
		}
		calls++
		return got
	}
	// nativeOnly runs a request on the native session only, for the cases whose answers differ by
	// design (a hedged signature is different at every call).
	nativeOnly := func(op string, args map[string]any) json.RawMessage {
		t.Helper()
		args["op"] = op
		request, err := json.Marshal(args)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = input.Write(append(request, '\n')); err != nil {
			t.Fatal(err)
		}
		if !scanner.Scan() {
			t.Fatalf("native response: %v", scanner.Err())
		}
		var answer struct {
			Result json.RawMessage `json:"result"`
			Error  *Error          `json:"error"`
		}
		if err = json.Unmarshal(scanner.Bytes(), &answer); err != nil || answer.Error != nil {
			t.Fatalf("native %s: %s", op, scanner.Text())
		}
		return answer.Result
	}
	rng := rand.New(rand.NewPCG(0x1ce, 0x1234))
	network := idNetwork(t, "iceroot-devnet", idGenesis)
	other := idNetwork(t, "iceroot-testnet", idOtherGenesis)
	p := IDDevnet("http://127.0.0.1:4003/api")
	var chain struct {
		Handle uint32 `json:"handle"`
	}
	_ = json.Unmarshal(compare("idChainLoad", map[string]any{"profile": p, "network": network}), &chain)
	var foreign struct {
		Handle uint32 `json:"handle"`
	}
	_ = json.Unmarshal(compare("idChainLoad", map[string]any{"profile": p, "network": other}), &foreign)
	// A chain that is not the one the profile pins is refused alike.
	compare("idChainLoad", map[string]any{"profile": NewIDDevnet(IDDevnetOptions{Relays: p.API.Relays, ChainID: "1"}), "network": network})
	compare("profile", map[string]any{"profile": p})
	compareHistoryWait(t, p, compare)
	type keyAnswer struct {
		Handle    uint32 `json:"handle"`
		PublicKey string `json:"publicKey"`
		Address   string `json:"address"`
	}
	var initial keyAnswer
	seed := sha256.Sum256([]byte("differential signer"))
	_ = json.Unmarshal(compare("idKeySeed", map[string]any{"hrp": "tice", "seed": hex.EncodeToString(seed[:])}), &initial)
	for i := 0; i < 600; i++ {
		switch i % 6 {
		case 0:
			words := phrase
			if i%24 == 0 {
				words = strings.Replace(words, "art", "abandon", 1)
			}
			compare("phraseCheck", map[string]any{"phrase": words})
			compare("relay", map[string]any{"url": fmt.Sprintf("http://127.0.0.1:%d/api/", 1024+rng.IntN(60000))})
			compare("backoffDelay", map[string]any{"attempt": rng.IntN(5), "retryAfterMs": rng.Uint64() % 100000})
		case 1:
			var k keyAnswer
			material := sha256.Sum256([]byte(fmt.Sprintf("case %d %x", i, rng.Uint64())))
			_ = json.Unmarshal(compare("idKeySeed", map[string]any{"hrp": "tice", "seed": hex.EncodeToString(material[:])}), &k)
			if k.Handle != 0 {
				// A hedged signature differs at every call: each side's signature is checked by
				// the other, and by itself.
				message := hex.EncodeToString([]byte(fmt.Sprintf("message %x", rng.Uint64())))
				var mine, theirs MessageSignature
				if err := s.call(ctx, "idSignMessage", map[string]any{"key": k.Handle, "chain": chain.Handle, "message": message}, &mine); err != nil {
					t.Fatal(err)
				}
				_ = json.Unmarshal(nativeOnly("idSignMessage", map[string]any{"key": k.Handle, "chain": chain.Handle, "message": message}), &theirs)
				for _, signature := range []MessageSignature{mine, theirs} {
					args := map[string]any{"chain": chain.Handle, "message": message, "publicKey": signature.PublicKey, "signature": signature.Signature}
					var ok bool
					if err := s.call(ctx, "idVerifyMessage", args, &ok); err != nil || !ok {
						t.Fatalf("module did not verify a signature: %v", err)
					}
					var theirOK bool
					_ = json.Unmarshal(nativeOnly("idVerifyMessage", args), &theirOK)
					if !theirOK {
						t.Fatal("native did not verify a signature")
					}
					calls += 2
				}
				// Another chain's verdict on the same signature is false on both sides.
				compare("idVerifyMessage", map[string]any{"chain": foreign.Handle, "message": message, "publicKey": mine.PublicKey, "signature": mine.Signature})
			}
			compare("idKeyRelease", map[string]any{"key": k.Handle})
		case 2:
			words := phrase
			if i%24 == 2 {
				words = strings.Replace(words, "art", "abandon", 1)
			}
			result := compare("idKeyPhrase", map[string]any{"profile": p, "hrp": "tice", "phrase": words, "account": rng.Uint32() % 4, "index": rng.Uint32() % 1000, "passphrase": fmt.Sprintf("%x", rng.Uint32())})
			if len(result) > 0 {
				var k keyAnswer
				_ = json.Unmarshal(result, &k)
				compare("idKeyRelease", map[string]any{"key": k.Handle})
			}
		case 3:
			// The sign-in message and its checks: a valid request, and the same message judged
			// for another origin, another time and another network.
			issued := idIssued + int64(rng.IntN(100000))
			request := SignInRequest{Origin: idOrigin, PublicKey: initial.PublicKey, Nonce: fmt.Sprintf("%016x%016x%016x%016x", rng.Uint64(), rng.Uint64(), rng.Uint64(), rng.Uint64()), IssuedAt: issued, ExpiresAt: issued + 1 + int64(rng.IntN(300))}
			result := compare("idSignInBuild", map[string]any{"chain": chain.Handle, "request": request})
			var message string
			_ = json.Unmarshal(result, &message)
			expected := SignInExpected{Origin: idOrigin, PublicKey: initial.PublicKey, Address: initial.Address}
			if i%12 == 3 {
				expected.Origin = "https://other.example"
			}
			now := float64(issued*1000 + int64(rng.IntN(400000)))
			compare("idSignInParse", map[string]any{"chain": chain.Handle, "message": message, "expected": expected, "now": now})
			compare("idSignInParse", map[string]any{"chain": foreign.Handle, "message": message, "expected": expected, "now": now})
		case 4:
			// The plain path refuses sign-in text alike, and signs other text.
			var message string
			_ = json.Unmarshal(compare("idSignInBuild", map[string]any{"chain": chain.Handle, "request": SignInRequest{Origin: idOrigin, PublicKey: initial.PublicKey, Nonce: idNonce, IssuedAt: idIssued, ExpiresAt: idIssued + 300}}), &message)
			compare("idSignMessage", map[string]any{"key": initial.Handle, "chain": chain.Handle, "message": hex.EncodeToString([]byte(message))})
		default:
			compare("transportLimits", map[string]any{})
			compare("idKeyRelease", map[string]any{"key": 4_000_000})
		}
	}
	t.Logf("600 ID cases, %d calls checked", calls)
	fixture, err := os.ReadFile(filepath.Join(os.Getenv("SDK_RUST_DIR"), "crates/iceroot-vote/tests/data/synthetic-80.json"))
	if err != nil {
		t.Fatal(err)
	}
	var base map[string]any
	if err = DecodeJSON(fixture, &base); err != nil {
		t.Fatal(err)
	}
	rules := map[string]any{"minEntries": 20, "maxEntries": 53, "maxEntryBasisPoints": 500, "maxBytes": 1280, "names": "lowercase-letters", "validatorsMayVote": false}
	modes := []string{"diversity", "reliability", "maximum-rewards", "support-newcomers"}
	successes := 0
	for i := 0; i < 10000; i++ {
		var snapshot map[string]any
		_ = DecodeJSON(fixture, &snapshot)
		records := snapshot["records"].([]any)
		records = records[:1+rng.IntN(len(records))]
		snapshot["records"] = records
		snapshot["height"] = fmt.Sprint(5000000 + rng.IntN(1000000))
		ranks := rng.Perm(max(110, len(records)))
		for j, item := range records {
			r := item.(map[string]any)
			r["rank"] = 1 + ranks[j]
			r["seatedDaysInWindow"] = rng.IntN(31)
			assigned := 1 + rng.IntN(10000)
			r["production"] = map[string]any{"forged": assigned - rng.IntN(assigned/10+1), "assigned": assigned}
			r["payouts"] = map[string]any{"perUnitWeight": fmt.Sprint(1 + rng.Uint64()%100000000000), "intervals": 30}
			r["penalties"] = map[string]any{"jailedInWindow": rng.IntN(50) == 0, "equivocationInWindow": rng.IntN(70) == 0, "ever": rng.IntN(15) == 0}
		}
		if i%50 == 0 && len(records) >= 2 {
			records[1].(map[string]any)["rank"] = records[0].(map[string]any)["rank"]
		}
		snap, _ := json.Marshal(snapshot)
		mode := modes[rng.IntN(4)]
		request, _ := json.Marshal(map[string]any{"mode": mode, "account": fmt.Sprintf("holder-%x", rng.Uint64()), "count": 20 + rng.IntN(34), "draw": rng.Uint32(), "rules": rules})
		result := compare("vote", map[string]any{"operation": "select", "first": string(snap), "second": string(request), "third": ""})
		compare("vote", map[string]any{"operation": "evaluate", "first": string(snap), "second": mode, "third": ""})
		if len(result) > 0 {
			successes++
			compare("vote", map[string]any{"operation": "check", "first": string(result), "second": string(snap), "third": ""})
		}
	}
	if successes == 0 {
		t.Fatal("all random vote requests failed")
	}
	t.Logf("10000 vote snapshots, %d selections, %d total byte-identical calls", successes, calls)
}

// Drive the native and WASI handles through the same options refresh. Compare
// every request and transition, including the sealed transaction's result.
func compareHistoryWait(t *testing.T, profile Profile, compare func(string, map[string]any) json.RawMessage) {
	t.Helper()
	block, rows := historyBlock(t, "mixed")
	start := compare("idFinalityWaitStart", map[string]any{
		"profile": profile, "network": "iceroot-devnet", "block": block, "transaction": rows[1].TransactionIdentifier.Hash,
	})
	var wait struct{ Handle uint32 }
	if err := json.Unmarshal(start, &wait); err != nil || wait.Handle == 0 {
		t.Fatalf("wait: %s %v", start, err)
	}
	compare("idFinalityWaitConfigure", answerArgs(wait.Handle, NodeResponse{Status: 200, Body: string(finFixture(t, "network-configuration.answer.json"))}))
	var result finalityStep
	for _, step := range []struct {
		path, fixture string
		status        uint16
	}{
		{"/block/transaction", "error-history-version-required", 400},
		{"/network/options", "options.history.relay", 200},
		{"/block/transaction", "block-transaction.sealed-unknown-size", 200},
	} {
		var request NodeRequest
		raw := compare("idFinalityWaitRequest", map[string]any{"wait": wait.Handle})
		if err := json.Unmarshal(raw, &request); err != nil || request.Target != step.path {
			t.Fatalf("expected %s, got %s", step.path, raw)
		}
		response := NodeResponse{Status: step.status, Body: string(historyFixture(t, step.fixture))}
		if err := json.Unmarshal(compare("idFinalityWaitFeed", answerArgs(wait.Handle, response)), &result); err != nil {
			t.Fatal(err)
		}
	}
	if result.Next != "final" || result.Block == nil || *result.Block != block {
		t.Fatalf("sealed result %+v", result)
	}
	compare("idFinalityWaitRelease", map[string]any{"wait": wait.Handle})
	t.Log("sealed history requests and finality transitions match native Rust")
}
