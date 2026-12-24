package iceroot

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"testing"
)

// The captures cover the original relay, including its refusal of an
// unsupported history field. Keep their JSON bytes exactly as recorded.
func historyCapture(t testing.TB, number string) []byte {
	t.Helper()
	_, body, ok := bytes.Cut(finFixture(t, "sealed-v1/unchanged-off/api-"+number), []byte("\n"))
	if !ok {
		t.Fatal("missing capture header")
	}
	return body
}

type historyExchange struct {
	host, path string
	version    bool
	status     int
	body       []byte
}

type historyReplay struct {
	t      *testing.T
	steps  []historyExchange
	bodies []string
}

func (h *historyReplay) Do(r *http.Request) (*http.Response, error) {
	h.t.Helper()
	if len(h.steps) == 0 {
		h.t.Fatalf("unexpected %s", r.URL)
	}
	step := h.steps[0]
	h.steps = h.steps[1:]
	if r.URL.Host != step.host || r.URL.Path != "/api"+step.path || r.Method != "POST" {
		h.t.Fatalf("got %s %s, want POST %s/api%s", r.Method, r.URL, step.host, step.path)
	}
	data, err := io.ReadAll(r.Body)
	_ = r.Body.Close()
	var fields map[string]json.RawMessage
	if err != nil || json.Unmarshal(data, &fields) != nil {
		h.t.Fatalf("%s request: %s %v", step.path, data, err)
	}
	h.bodies = append(h.bodies, string(data))
	version, sent := fields["history_version"]
	if sent != step.version || (sent && string(version) != "1") || fields["historyVersion"] != nil {
		h.t.Fatalf("wrong history version on %s: %s", r.URL, data)
	}
	return &http.Response{StatusCode: step.status, Body: io.NopCloser(bytes.NewReader(step.body))}, nil
}

func newHistoryReplay(t *testing.T, steps ...historyExchange) (*IDChain, *Transport, *historyReplay) {
	t.Helper()
	h := &historyReplay{t: t, steps: steps}
	t.Cleanup(func() {
		if len(h.steps) != 0 {
			t.Errorf("%d requests missing, next %s", len(h.steps), h.steps[0].path)
		}
	})
	s := testSDK(t)
	chain := idChain(t, s, "iceroot-devnet", finGenesis)
	urls := []string{"https://one.example/api"}
	for _, step := range steps {
		if step.host == "two.example" {
			urls = append(urls, "https://two.example/api")
			break
		}
	}
	return chain, transportOf(t, s, TransportOptions{HTTP: h}, urls...), h
}

func connectHistory(t *testing.T, steps ...historyExchange) (*IDRelay, *Transport, *historyReplay) {
	t.Helper()
	steps = append([]historyExchange{{"one.example", "/network/configuration", false, 200, finFixture(t, "network-configuration.answer.json")}}, steps...)
	chain, transport, replay := newHistoryReplay(t, steps...)
	relay, err := chain.ConnectRelay(t.Context(), transport)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = relay.Release(context.Background()) })
	return relay, transport, replay
}

func historyQuery(id BlockIdentifier, row IDNodeTransaction) map[string]any {
	return map[string]any{"block": id, "transaction": row.TransactionIdentifier.Hash, "includeRaw": true}
}
