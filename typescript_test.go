package iceroot

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"reflect"
	"testing"
)

// The TypeScript package and the Go host make the same keys and the same sign-in message, and the
// Go host verifies the message signatures the TypeScript package makes.
func TestTypeScriptParity(t *testing.T) {
	if os.Getenv("SDK_TYPESCRIPT_DIR") == "" {
		t.Skip("set SDK_TYPESCRIPT_DIR and run scripts/test-cross-language.sh")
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
	chain := idChain(t, s, "iceroot-devnet", idGenesis)
	cmd := exec.Command("node", "scripts/typescript-cases.mjs")
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if t.Failed() {
			_ = cmd.Process.Kill()
		}
		if err := cmd.Wait(); err != nil {
			t.Error(err)
		}
	}()
	scanner := bufio.NewScanner(out)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	counts := map[string]int{}
	var page struct {
		Transactions []struct {
			Transaction IDNodeTransaction `json:"transaction"`
		} `json:"transactions"`
	}
	if err := json.Unmarshal(historyFixture(t, "search.mixed"), &page); err != nil {
		t.Fatal(err)
	}
	views := []IDNodeTransaction{historyTransaction(t, "sealed")}
	for _, entry := range page.Transactions {
		views = append(views, entry.Transaction)
	}
	for scanner.Scan() {
		var c struct {
			Kind                                     string
			Phrase                                   string
			Passphrase                               string
			Message                                  string
			Address                                  string
			PublicKey                                string
			Path                                     string
			Account                                  uint32
			Index                                    uint32
			Seed                                     string
			Origin                                   string
			Nonce                                    string
			IssuedAt                                 int64
			ExpiresAt                                int64
			Signed                                   MessageSignature
			Activity                                 IDActivity
			Size                                     *int
			WitnessStatus, WitnessDigest, CarriedKey string
		}
		if err = json.Unmarshal(scanner.Bytes(), &c); err != nil {
			t.Fatal(err)
		}
		switch c.Kind {
		case "activity":
			if counts[c.Kind] >= len(views) {
				t.Fatal("unexpected activity")
			}
			view := views[counts[c.Kind]]
			m := view.Metadata
			if !reflect.DeepEqual(m.Size, c.Size) || m.WitnessStatus != c.WitnessStatus ||
				m.WitnessDigest != c.WitnessDigest || m.CarriedKey != c.CarriedKey {
				t.Fatalf("history fields differ for %s", c.Activity.ID)
			}
			got, err := chain.NodeActivity(ctx, view, nil, "")
			if err != nil || !reflect.DeepEqual(got, c.Activity) {
				t.Fatalf("activity: Go %+v (%v), TypeScript %+v", got, err, c.Activity)
			}
		case "phrase":
			a, err := s.IDAccountFromPhrase(ctx, chain, c.Phrase, AccountOptions{Account: c.Account, Index: c.Index, Passphrase: c.Passphrase})
			if err != nil {
				t.Fatal(err)
			}
			if a.Address != c.Address || a.PublicKey != c.PublicKey || a.Path != c.Path {
				t.Fatalf("phrase case %d differs", counts[c.Kind])
			}
			_ = a.Release(ctx)
		case "signature", "signin":
			seed, err := hex.DecodeString(c.Seed)
			if err != nil {
				t.Fatal(err)
			}
			a, err := s.IDAccountFromSeed(ctx, chain, seed)
			if err != nil {
				t.Fatal(err)
			}
			if c.Kind == "signature" {
				if a.Address != c.Address || a.PublicKey != c.PublicKey || c.Signed.PublicKey != a.PublicKey {
					t.Fatalf("signature case %d differs", counts[c.Kind])
				}
				if ok, err := chain.VerifyMessage(ctx, []byte(c.Message), c.Signed); err != nil || !ok {
					t.Fatalf("signature case %d does not verify: %v", counts[c.Kind], err)
				}
			} else {
				message, err := chain.BuildSignIn(ctx, SignInRequest{Origin: c.Origin, PublicKey: a.PublicKey, Nonce: c.Nonce, IssuedAt: c.IssuedAt, ExpiresAt: c.ExpiresAt})
				if err != nil {
					t.Fatal(err)
				}
				if message != c.Message {
					t.Fatalf("sign-in case %d differs", counts[c.Kind])
				}
			}
			_ = a.Release(ctx)
		default:
			t.Fatalf("unknown case kind %q", c.Kind)
		}
		counts[c.Kind]++
	}
	if err = scanner.Err(); err != nil {
		t.Fatal(err)
	}
	if counts["activity"] != 5 {
		t.Fatalf("expected five history rows, got %d", counts["activity"])
	}
	t.Log("sealed transfer and mixed page match TypeScript")
	if counts["phrase"] != 200 || counts["signature"] != 200 || counts["signin"] != 200 {
		t.Fatalf("expected 200 cases of each kind, got %v", counts)
	}
	t.Log("200 phrase keys and 200 sign-in messages match TypeScript, and its 200 message signatures verify")
}
