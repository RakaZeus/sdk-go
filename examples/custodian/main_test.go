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

// A pool larger than one run's deadline is derived in ranges: a range from -first is the same
// addresses the whole pool has at those indexes, and the deadline is the caller's.
func TestThePoolIsDerivedInRangesWithinTheCallersDeadline(t *testing.T) {
	network := networkFile(t)
	env := environment(map[string]string{"ICEROOT_PHRASE": phrase})
	poolOf := func(args ...string) []string {
		t.Helper()
		var out bytes.Buffer
		if err := run(append([]string{"-network", network}, args...), env, &out); err != nil {
			t.Fatal(err)
		}
		var pool []string
		if err := json.Unmarshal(lines(t, &out)[0]["addresses"], &pool); err != nil {
			t.Fatal(err)
		}
		return pool
	}
	whole := poolOf("-count", "5")
	tail := poolOf("-first", "3", "-count", "2")
	if len(whole) != 5 || len(tail) != 2 || tail[0] != whole[3] || tail[1] != whole[4] {
		t.Fatalf("the range from index 3 is not the whole pool's tail:\n%v\n%v", tail, whole)
	}
	if first := poolOf("-first", "0", "-count", "2"); first[0] != whole[0] || first[1] != whole[1] {
		t.Fatal("the first range differs from the whole pool's head")
	}
	var out bytes.Buffer
	err := run([]string{"-network", network, "-count", "50", "-timeout", "20ms"}, env, &out)
	if err == nil || !strings.Contains(err.Error(), "-first") || out.Len() != 0 {
		t.Fatalf("a pool that does not fit its deadline: %v %q", err, out.String())
	}
	for name, args := range map[string][]string{
		"zero timeout":  {"-timeout", "0s"},
		"first too big": {"-first", "2147483648"},
		"range too big": {"-first", "2147483000", "-count", "1000"},
	} {
		if err := run(append([]string{"-network", network}, args...), env, &bytes.Buffer{}); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}
