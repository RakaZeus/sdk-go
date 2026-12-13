package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art"

// networkFile writes a network description to a file of the test's own directory.
func networkFile(t *testing.T) string {
	t.Helper()
	data, err := json.Marshal(map[string]any{
		"name": "iceroot-devnet", "chainId": 27668, "hrp": "tice",
		"genesisHash": "5c97bf2648551e10290801149f85a3fdd5c874d9dc2b1522e834152fb2e6b0f5",
		"epoch":       "2026-01-01T00:00:00Z", "token": map[string]any{"symbol": "ROOT", "decimals": 18}, "slip44": 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "network.json")
	if err = os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func environment(values map[string]string) func(string) string {
	return func(name string) string { return values[name] }
}

func lines(t *testing.T, out *bytes.Buffer) []map[string]json.RawMessage {
	t.Helper()
	var all []map[string]json.RawMessage
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var object map[string]json.RawMessage
		if err := json.Unmarshal([]byte(line), &object); err != nil {
			t.Fatalf("%q: %v", line, err)
		}
		all = append(all, object)
	}
	return all
}

func TestTheExampleDerivesAPoolAndChecksASignatureInASecondRuntime(t *testing.T) {
	var out bytes.Buffer
	args := []string{"-network", networkFile(t), "-count", "4", "-index", "2", "-sign", "withdrawal approval 7"}
	if err := run(args, environment(map[string]string{"ICEROOT_PHRASE": phrase}), &out); err != nil {
		t.Fatal(err)
	}
	all := lines(t, &out)
	if len(all) != 3 {
		t.Fatalf("expected three lines, got %s", out.String())
	}
	var pool []string
	if err := json.Unmarshal(all[0]["addresses"], &pool); err != nil || len(pool) != 4 {
		t.Fatal(pool, err)
	}
	var signer string
	if err := json.Unmarshal(all[1]["address"], &signer); err != nil || signer != pool[2] {
		t.Fatalf("the key at index 2 is not the pool's third address: %s %v", signer, pool)
	}
	if string(all[2]["verified"]) != "true" {
		t.Fatal(out.String())
	}
	if strings.Contains(out.String(), phrase) {
		t.Fatal("the output holds the phrase")
	}
}

func TestTheExampleOnlyDerivesAnOfflinePoolWithoutAMessage(t *testing.T) {
	var out bytes.Buffer
	if err := run([]string{"-network", networkFile(t)}, environment(map[string]string{"ICEROOT_PHRASE": phrase}), &out); err != nil {
		t.Fatal(err)
	}
	all := lines(t, &out)
	var pool []string
	if len(all) != 1 || json.Unmarshal(all[0]["addresses"], &pool) != nil || len(pool) != 3 {
		t.Fatal(out.String())
	}
}

func TestTheExampleAsksForItsInputs(t *testing.T) {
	network := networkFile(t)
	for name, c := range map[string]struct {
		args []string
		env  map[string]string
	}{
		"no network":   {nil, map[string]string{"ICEROOT_PHRASE": phrase}},
		"no phrase":    {[]string{"-network", network}, nil},
		"huge pool":    {[]string{"-network", network, "-count", "10001"}, map[string]string{"ICEROOT_PHRASE": phrase}},
		"huge index":   {[]string{"-network", network, "-index", "2147483648", "-sign", "x"}, map[string]string{"ICEROOT_PHRASE": phrase}},
		"no such file": {[]string{"-network", filepath.Join(t.TempDir(), "missing.json")}, map[string]string{"ICEROOT_PHRASE": phrase}},
	} {
		var out bytes.Buffer
		if err := run(c.args, environment(c.env), &out); err == nil {
			t.Errorf("%s: no error", name)
		}
		if out.Len() != 0 {
			t.Errorf("%s: wrote %q", name, out.String())
		}
	}
}
