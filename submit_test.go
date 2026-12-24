package iceroot

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	neturl "net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func submitTestSetup(t *testing.T) (*tnEnv, IDSignedTransaction, []byte, []byte, []byte) {
	t.Helper()
	e := newTNEnv(t)
	ctx := t.Context()
	alice, bob := e.account("submit failover alice"), e.account("submit failover bob")
	draft := e.mustDraft(e.chain.DraftTransfer(ctx, alice.Address, 8, []IDRecipient{{Address: bob.Address, Amount: "1"}}, e.opts()))
	signed, err := draft.Sign(ctx, IDSigner{Account: alice})
	if err != nil {
		t.Fatal(err)
	}
	cfg := testnetConfiguration(t, tnGenesis)
	fees := tnFile(t, "network-fees.testnet.answer.json")
	verdict, err := json.Marshal(map[string]any{
		"accepted":  []any{},
		"broadcast": []any{},
		"excess":    []any{},
		"invalid": []any{map[string]any{
			"index":                  0,
			"transaction_identifier": map[string]any{"hash": signed.ID},
			"error": map[string]any{
				"code":      3000,
				"message":   "transaction_refused",
				"retriable": false,
				"details":   map[string]any{"refusal": "already_in_pool"},
			},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return e, signed, cfg, fees, verdict
}

func startSubmitRelay(t *testing.T, cfg, fees []byte, submitCount *atomic.Int32, submitHandler http.HandlerFunc) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch strings.TrimPrefix(r.URL.Path, "/api") {
		case "/network/configuration":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(cfg)
		case "/network/fees":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(fees)
		case "/transaction/submit":
			submitCount.Add(1)
			submitHandler(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	return server
}

func connectMultiRelay(t *testing.T, s *SDK, opts TransportOptions, urls ...string) (*IDRelay, *Transport) {
	t.Helper()
	ctx := t.Context()
	profile := NewIDDevnet(IDDevnetOptions{Relays: urls, ChainID: "17668", GenesisHash: tnGenesis})
	chain, err := s.LoadIDChain(ctx, profile, testnetNetwork(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = chain.Release(context.Background()) })
	transport := transportOf(t, s, opts, urls...)
	relay, err := chain.ConnectRelay(ctx, transport)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = relay.Release(context.Background()) })
	return relay, transport
}

// Submit asks the next relay only when the first certainly did not take the transactions
// (no connection could be made, another chain, or persistent HTTP 429). Any uncertain failure
// is returned at once without asking another relay, while reads keep their failover.
func TestSubmitFailoverPolicy(t *testing.T) {
	e, signed, cfg, fees, alreadyInPool := submitTestSetup(t)
	ctx := t.Context()

	writeReply := func(status int, contentType, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", contentType)
			if status == http.StatusTooManyRequests {
				w.Header().Set("Retry-After", "3600")
			}
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		}
	}

	gatewayHTML := "<html><h1>504 Gateway Timeout</h1></html>"
	unavailable503 := `{"code":6001,"message":"unavailable","retriable":true}`

	t.Run("uncertain failures return immediately without asking next relay", func(t *testing.T) {
		deadTarget := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		deadURL := deadTarget.URL + "/api/transaction/submit"
		deadTarget.Close()

		unblockTimeout := make(chan struct{})
		cases := []struct {
			name        string
			handler     http.HandlerFunc
			opts        TransportOptions
			wantCode    string
			wantNode    uint32
			fastBackoff bool
		}{
			{
				name: "dropped connection after request",
				handler: func(w http.ResponseWriter, _ *http.Request) {
					conn, _, err := w.(http.Hijacker).Hijack()
					if err == nil {
						_ = conn.Close()
					}
				},
				wantCode: "NodeUnavailable",
			},
			{
				name: "dropped connection mid-body",
				handler: func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					w.Header().Set("Content-Length", "100")
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte(`{"accepted":`))
					if f, ok := w.(http.Flusher); ok {
						f.Flush()
					}
					conn, _, err := w.(http.Hijacker).Hijack()
					if err == nil {
						_ = conn.Close()
					}
				},
				wantCode: "NodeUnavailable",
			},
			{
				name: "client timeout waiting for answer",
				handler: func(w http.ResponseWriter, r *http.Request) {
					select {
					case <-r.Context().Done():
					case <-unblockTimeout:
					}
				},
				opts:     TransportOptions{HTTP: &http.Client{Timeout: 80 * time.Millisecond}},
				wantCode: "NodeUnavailable",
			},
			{
				name:     "node 503 unavailable",
				handler:  writeReply(http.StatusServiceUnavailable, "application/json", unavailable503),
				wantCode: "Node",
				wantNode: 6001,
			},
			{
				name:     "proxy 504 HTML",
				handler:  writeReply(http.StatusGatewayTimeout, "text/html", gatewayHTML),
				wantCode: "BadResponse",
			},
			{
				name:     "truncated 200 JSON",
				handler:  writeReply(http.StatusOK, "application/json", `{"accepted":`),
				wantCode: "BadResponse",
			},
			{
				name:     "empty 422 missing verdicts",
				handler:  writeReply(http.StatusUnprocessableEntity, "application/json", `{"accepted":[],"broadcast":[],"excess":[],"invalid":[]}`),
				wantCode: "BadResponse",
			},
			{
				name:     "non-UTF-8 200 body",
				handler:  writeReply(http.StatusOK, "application/json", string([]byte{0xff, 0xfe})),
				wantCode: "BadResponse",
			},
			{
				name: "HTTP 302 redirect",
				handler: func(w http.ResponseWriter, r *http.Request) {
					http.Redirect(w, r, deadURL, http.StatusFound)
				},
				wantCode: "NodeUnavailable",
			},
			{
				name: "custom doer follows 307 redirect to closed port",
				handler: func(w http.ResponseWriter, r *http.Request) {
					http.Redirect(w, r, deadURL, http.StatusTemporaryRedirect)
				},
				opts: TransportOptions{HTTP: doerFunc(func(req *http.Request) (*http.Response, error) {
					return http.DefaultClient.Do(req)
				})},
				wantCode: "NodeUnavailable",
			},
			{
				name: "oversized response body",
				handler: func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Length", strconv.FormatInt((8<<20)+1, 10))
					w.WriteHeader(http.StatusOK)
				},
				wantCode: "NodeUnavailable",
			},
			{
				name: "opaque custom doer error",
				handler: func(w http.ResponseWriter, _ *http.Request) {
					t.Errorf("opaque doer should not have reached relay one")
				},
				opts: TransportOptions{HTTP: func() HTTPDoer {
					var submits atomic.Int32
					return doerFunc(func(req *http.Request) (*http.Response, error) {
						if strings.HasSuffix(req.URL.Path, "/transaction/submit") && submits.Add(1) == 1 {
							return nil, errors.New("custom transport failure")
						}
						return http.DefaultClient.Do(req)
					})
				}()},
				wantCode: "NodeUnavailable",
			},
			{
				name: "429 retry then dropped connection on same relay",
				handler: func() http.HandlerFunc {
					var calls atomic.Int32
					return func(w http.ResponseWriter, _ *http.Request) {
						if calls.Add(1) == 1 {
							w.Header().Set("Retry-After", "1")
							w.WriteHeader(http.StatusTooManyRequests)
							return
						}
						conn, _, err := w.(http.Hijacker).Hijack()
						if err == nil {
							_ = conn.Close()
						}
					}
				}(),
				wantCode:    "NodeUnavailable",
				fastBackoff: true,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var firstAsked, secondAsked atomic.Int32
				one := startSubmitRelay(t, cfg, fees, &firstAsked, tc.handler)
				if tc.name == "client timeout waiting for answer" {
					t.Cleanup(func() { close(unblockTimeout) })
				}
				two := startSubmitRelay(t, cfg, fees, &secondAsked, writeReply(http.StatusUnprocessableEntity, "application/json", string(alreadyInPool)))
				relay, transport := connectMultiRelay(t, e.s, tc.opts, one.URL+"/api", two.URL+"/api")
				if tc.fastBackoff {
					transport.pause = func(context.Context, time.Duration) error { return nil }
				}

				answer, err := relay.Submit(ctx, transport, signed)
				if errorCode(err) != tc.wantCode {
					t.Fatalf("Submit error = %v (code %q), want code %q (answer %s)", err, errorCode(err), tc.wantCode, answer)
				}
				if tc.wantNode != 0 {
					var sdkErr *Error
					if !errors.As(err, &sdkErr) {
						t.Fatalf("expected *Error, got %v", err)
					}
					details, ok := sdkErr.NodeDetails()
					if !ok || details.Code != tc.wantNode {
						t.Fatalf("NodeDetails = (%v, %+v), want code %d", ok, details, tc.wantNode)
					}
				}
				if secondAsked.Load() != 0 {
					t.Fatalf("second relay was asked %d times, want 0", secondAsked.Load())
				}
			})
		}
	})

	t.Run("direct Raw and Read submit follow the same rule", func(t *testing.T) {
		var firstAsked, secondAsked atomic.Int32
		one := startSubmitRelay(t, cfg, fees, &firstAsked, writeReply(http.StatusServiceUnavailable, "application/json", unavailable503))
		two := startSubmitRelay(t, cfg, fees, &secondAsked, writeReply(http.StatusUnprocessableEntity, "application/json", string(alreadyInPool)))
		relay, transport := connectMultiRelay(t, e.s, TransportOptions{}, one.URL+"/api", two.URL+"/api")
		args := map[string]any{"transactions": []string{hexOf(signed.Bytes)}}

		if _, body, err := relay.Raw(ctx, transport, "submit", args); errorCode(err) != "Node" || string(body) != unavailable503 {
			t.Fatalf("Raw submit: err=%v body=%s", err, body)
		}
		if _, err := relay.Read(ctx, transport, "submit", args); errorCode(err) != "Node" {
			t.Fatalf("Read submit: err=%v", err)
		}
		if secondAsked.Load() != 0 {
			t.Fatalf("second relay asked %d times on direct Raw/Read submit, want 0", secondAsked.Load())
		}
	})

	t.Run("certain unsent failures still move to the next relay", func(t *testing.T) {
		t.Run("first relay unreachable", func(t *testing.T) {
			var firstAsked, secondAsked atomic.Int32
			one := startSubmitRelay(t, cfg, fees, &firstAsked, writeReply(http.StatusOK, "application/json", `{}`))
			two := startSubmitRelay(t, cfg, fees, &secondAsked, writeReply(http.StatusUnprocessableEntity, "application/json", string(alreadyInPool)))
			relay, transport := connectMultiRelay(t, e.s, TransportOptions{}, one.URL+"/api", two.URL+"/api")
			one.Close()

			answer, err := relay.Submit(ctx, transport, signed)
			if err != nil || secondAsked.Load() != 1 || !strings.Contains(string(answer), "already_in_pool") {
				t.Fatalf("unreachable first relay: err=%v second=%d answer=%s", err, secondAsked.Load(), answer)
			}
		})

		t.Run("first relay stays rate limited with long Retry-After", func(t *testing.T) {
			var firstAsked, secondAsked atomic.Int32
			one := startSubmitRelay(t, cfg, fees, &firstAsked, writeReply(http.StatusTooManyRequests, "text/html", gatewayHTML))
			two := startSubmitRelay(t, cfg, fees, &secondAsked, writeReply(http.StatusUnprocessableEntity, "application/json", string(alreadyInPool)))
			relay, transport := connectMultiRelay(t, e.s, TransportOptions{}, one.URL+"/api", two.URL+"/api")

			answer, err := relay.Submit(ctx, transport, signed)
			if err != nil || firstAsked.Load() != 1 || secondAsked.Load() != 1 || !strings.Contains(string(answer), "already_in_pool") {
				t.Fatalf("rate-limited first relay: err=%v first=%d second=%d answer=%s", err, firstAsked.Load(), secondAsked.Load(), answer)
			}
		})

		t.Run("first relay exhausts 429 retries", func(t *testing.T) {
			var firstAsked, secondAsked atomic.Int32
			one := startSubmitRelay(t, cfg, fees, &firstAsked, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(http.StatusTooManyRequests)
			})
			two := startSubmitRelay(t, cfg, fees, &secondAsked, writeReply(http.StatusUnprocessableEntity, "application/json", string(alreadyInPool)))
			relay, transport := connectMultiRelay(t, e.s, TransportOptions{}, one.URL+"/api", two.URL+"/api")
			transport.pause = func(context.Context, time.Duration) error { return nil }

			answer, err := relay.Submit(ctx, transport, signed)
			if err != nil || firstAsked.Load() != 4 || secondAsked.Load() != 1 || !strings.Contains(string(answer), "already_in_pool") {
				t.Fatalf("exhausted 429 retries: err=%v first=%d second=%d answer=%s", err, firstAsked.Load(), secondAsked.Load(), answer)
			}
		})

		t.Run("wrong-chain relay is skipped without submitting to it", func(t *testing.T) {
			var firstAsked, impostorAsked, thirdAsked atomic.Int32
			one := startSubmitRelay(t, cfg, fees, &firstAsked, writeReply(http.StatusOK, "application/json", `{}`))
			impostor := startSubmitRelay(t, testnetConfiguration(t, otherGenesis), fees, &impostorAsked, writeReply(http.StatusOK, "application/json", `{}`))
			three := startSubmitRelay(t, cfg, fees, &thirdAsked, writeReply(http.StatusUnprocessableEntity, "application/json", string(alreadyInPool)))
			relay, transport := connectMultiRelay(t, e.s, TransportOptions{}, one.URL+"/api", impostor.URL+"/api", three.URL+"/api")
			one.Close()

			answer, err := relay.Submit(ctx, transport, signed)
			if err != nil || impostorAsked.Load() != 0 || thirdAsked.Load() != 1 || !strings.Contains(string(answer), "already_in_pool") {
				t.Fatalf("wrong-chain skip: err=%v impostor=%d third=%d answer=%s", err, impostorAsked.Load(), thirdAsked.Load(), answer)
			}
		})

		t.Run("first relay returns 429 then closes before retry", func(t *testing.T) {
			var firstAsked, secondAsked atomic.Int32
			var one *httptest.Server
			one = startSubmitRelay(t, cfg, fees, &firstAsked, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(http.StatusTooManyRequests)
			})
			two := startSubmitRelay(t, cfg, fees, &secondAsked, writeReply(http.StatusUnprocessableEntity, "application/json", string(alreadyInPool)))
			relay, transport := connectMultiRelay(t, e.s, TransportOptions{}, one.URL+"/api", two.URL+"/api")
			transport.pause = func(context.Context, time.Duration) error {
				one.Close()
				return nil
			}

			answer, err := relay.Submit(ctx, transport, signed)
			if err != nil || firstAsked.Load() != 1 || secondAsked.Load() != 1 || !strings.Contains(string(answer), "already_in_pool") {
				t.Fatalf("429 then close: err=%v first=%d second=%d answer=%s", err, firstAsked.Load(), secondAsked.Load(), answer)
			}
		})
	})

	t.Run("reads keep failing over on the same relay", func(t *testing.T) {
		var mode atomic.Value
		mode.Store("503")
		var secondFees atomic.Int32
		one := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch strings.TrimPrefix(r.URL.Path, "/api") {
			case "/network/configuration":
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(cfg)
			case "/network/fees":
				switch mode.Load().(string) {
				case "drop":
					conn, _, err := w.(http.Hijacker).Hijack()
					if err == nil {
						_ = conn.Close()
					}
				case "503":
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusServiceUnavailable)
					_, _ = w.Write([]byte(unavailable503))
				case "redirect":
					http.Redirect(w, r, "http://127.0.0.1:1/elsewhere", http.StatusFound)
				}
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(one.Close)
		two := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch strings.TrimPrefix(r.URL.Path, "/api") {
			case "/network/configuration":
				_, _ = w.Write(cfg)
			case "/network/fees":
				secondFees.Add(1)
				_, _ = w.Write(fees)
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(two.Close)

		relay, transport := connectMultiRelay(t, e.s, TransportOptions{}, one.URL+"/api", two.URL+"/api")
		for i, kind := range []string{"drop", "503", "redirect"} {
			mode.Store(kind)
			if _, err := relay.Read(ctx, transport, "networkFees", nil); err != nil {
				t.Fatalf("read failover on %s: %v", kind, err)
			}
			if secondFees.Load() != int32(i+1) {
				t.Fatalf("read failover on %s: second relay fees=%d, want %d", kind, secondFees.Load(), i+1)
			}
		}
	})
}

func TestSubmitConcurrentWithRelease(t *testing.T) {
	e, signed, cfg, fees, _ := submitTestSetup(t)
	ctx := t.Context()
	accepted, err := json.Marshal(map[string]any{
		"accepted":  []any{map[string]any{"hash": signed.ID}},
		"broadcast": []any{map[string]any{"hash": signed.ID}},
		"excess":    []any{},
		"invalid":   []any{},
	})
	if err != nil {
		t.Fatal(err)
	}

	var firstAsked, secondAsked atomic.Int32
	one := startSubmitRelay(t, cfg, fees, &firstAsked, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(accepted)
	})
	two := startSubmitRelay(t, cfg, fees, &secondAsked, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(accepted)
	})

	// After release, Submit returns InvalidArgument without contacting any relay.
	relay, transport := connectMultiRelay(t, e.s, TransportOptions{}, one.URL+"/api", two.URL+"/api")
	if err := relay.Release(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := relay.Submit(ctx, transport, signed); errorCode(err) != "InvalidArgument" {
		t.Fatalf("Submit after release = %v, want InvalidArgument", err)
	}
	if firstAsked.Load() != 0 || secondAsked.Load() != 0 {
		t.Fatalf("released relay sent submit requests: first=%d second=%d", firstAsked.Load(), secondAsked.Load())
	}

	// Concurrent Submit and Release calls stay race-free.
	for range 4 {
		relay, transport := connectMultiRelay(t, e.s, TransportOptions{}, one.URL+"/api", two.URL+"/api")
		start := make(chan struct{})
		var wg sync.WaitGroup
		for range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				if _, err := relay.Submit(ctx, transport, signed); err != nil && errorCode(err) != "InvalidArgument" {
					t.Errorf("concurrent Submit returned unexpected error: %v", err)
				}
			}()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if err := relay.Release(ctx); err != nil {
				t.Errorf("concurrent Release: %v", err)
			}
		}()
		close(start)
		wg.Wait()
	}
}

// Low-level Transport.Send follows the same rule for /transaction/submit: uncertain outcomes
// return the first relay's error or 5xx answer immediately without asking the next relay, while
// unreachable dial failures and persistent HTTP 429 still move to the next relay, and reads keep
// normal failover.
func TestSubmitViaTransportSendFollowsSameRule(t *testing.T) {
	s := testSDK(t)
	ctx := t.Context()
	body := `{"network_identifier":{"blockchain":"iceroot","network":"testnet"},"transactions":["00"]}`
	submitReq := NodeRequest{
		Method:  http.MethodPost,
		Target:  "/transaction/submit",
		Body:    &body,
		Headers: [][2]string{{"Content-Type", "application/json"}},
	}
	alreadyInPool := `{"accepted":[],"broadcast":[],"excess":[],"invalid":[{"index":0,"error":{"code":3000,"message":"transaction_refused","retriable":false,"details":{"refusal":"already_in_pool"}}}]}`

	t.Run("uncertain failures do not ask the second relay", func(t *testing.T) {
		for _, tc := range []struct {
			name       string
			target     string
			handler    http.HandlerFunc
			wantStatus uint16
			wantCode   string
		}{
			{
				name:   "dropped connection",
				target: "/transaction/submit",
				handler: func(w http.ResponseWriter, _ *http.Request) {
					conn, _, err := w.(http.Hijacker).Hijack()
					if err == nil {
						_ = conn.Close()
					}
				},
				wantCode: "NodeUnavailable",
			},
			{
				name:   "HTTP 503 server error",
				target: "/transaction/submit",
				handler: func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusServiceUnavailable)
					_, _ = w.Write([]byte(`{"code":6001,"message":"unavailable","retriable":true}`))
				},
				wantStatus: http.StatusServiceUnavailable,
			},
			{
				name:   "HTTP 504 with query string",
				target: "/transaction/submit?retry=0",
				handler: func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "text/html")
					w.WriteHeader(http.StatusGatewayTimeout)
					_, _ = w.Write([]byte("<html>504</html>"))
				},
				wantStatus: http.StatusGatewayTimeout,
			},
			{
				name:   "HTTP 302 redirect",
				target: "/transaction/submit",
				handler: func(w http.ResponseWriter, r *http.Request) {
					http.Redirect(w, r, "http://127.0.0.1:1/elsewhere", http.StatusFound)
				},
				wantCode: "NodeUnavailable",
			},
			{
				name:   "oversized body",
				target: "/transaction/submit",
				handler: func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Length", strconv.FormatInt((8<<20)+1, 10))
					w.WriteHeader(http.StatusOK)
				},
				wantCode: "NodeUnavailable",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var secondAsked atomic.Int32
				one := httptest.NewServer(tc.handler)
				t.Cleanup(one.Close)
				two := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					secondAsked.Add(1)
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusUnprocessableEntity)
					_, _ = w.Write([]byte(alreadyInPool))
				}))
				t.Cleanup(two.Close)

				transport := transportOf(t, s, TransportOptions{}, one.URL+"/api", two.URL+"/api")
				req := submitReq
				req.Target = tc.target
				res, err := transport.Send(ctx, req)
				if tc.wantCode != "" {
					if errorCode(err) != tc.wantCode {
						t.Fatalf("Send error = %v (code %q), want %q (status %d body %s)", err, errorCode(err), tc.wantCode, res.Status, res.Body)
					}
				} else if err != nil || res.Status != tc.wantStatus {
					t.Fatalf("Send = (status %d, err %v), want status %d, nil", res.Status, err, tc.wantStatus)
				}
				if secondAsked.Load() != 0 {
					t.Fatalf("second relay was asked %d times, want 0", secondAsked.Load())
				}
			})
		}
	})

	t.Run("unreachable or rate-limited relay still moves to the second relay", func(t *testing.T) {
		for _, mode := range []string{"unreachable", "rate-limited"} {
			t.Run(mode, func(t *testing.T) {
				var secondAsked atomic.Int32
				one := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Retry-After", "3600")
					w.WriteHeader(http.StatusTooManyRequests)
				}))
				t.Cleanup(one.Close)
				two := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					secondAsked.Add(1)
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusUnprocessableEntity)
					_, _ = w.Write([]byte(alreadyInPool))
				}))
				t.Cleanup(two.Close)

				transport := transportOf(t, s, TransportOptions{}, one.URL+"/api", two.URL+"/api")
				if mode == "unreachable" {
					one.Close()
				}
				res, err := transport.Send(ctx, submitReq)
				if err != nil || res.Status != http.StatusUnprocessableEntity || secondAsked.Load() != 1 {
					t.Fatalf("%s: status=%d err=%v second=%d", mode, res.Status, err, secondAsked.Load())
				}
			})
		}
	})

	t.Run("non-submit POST read still fails over on 503", func(t *testing.T) {
		var secondAsked atomic.Int32
		one := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		t.Cleanup(one.Close)
		two := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			secondAsked.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		}))
		t.Cleanup(two.Close)

		transport := transportOf(t, s, TransportOptions{}, one.URL+"/api", two.URL+"/api")
		readBody := `{}`
		res, err := transport.Send(ctx, NodeRequest{Method: http.MethodPost, Target: "/finality/status", Body: &readBody})
		if err != nil || res.Status != http.StatusOK || secondAsked.Load() != 1 {
			t.Fatalf("read failover: status=%d err=%v second=%d", res.Status, err, secondAsked.Load())
		}
	})
}

// switchableTLSRelay serves an HTTPS relay on 127.0.0.1 whose TLS handshake behavior can be
// switched after ConnectRelay has checked the relay:
//   - "tls": valid TLS using a certificate trusted by rootCAs
//   - "bad-cert": TLS using a different, untrusted self-signed certificate
//   - "plain-http": writes a plain HTTP response instead of TLS
//   - "hang-tls": accepts TCP and holds the connection open without answering TLS
type switchableTLSRelay struct {
	url     string
	rootCAs *x509.CertPool
	mode    atomic.Value
	closeOn atomic.Bool
}

type switchableListener struct {
	net.Listener
	trusted   *tls.Config
	untrusted *tls.Config
	expired   *tls.Config
	mode      *atomic.Value
	closed    chan struct{}
	mu        sync.Mutex
	held      []net.Conn
}

func (l *switchableListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		switch l.mode.Load().(string) {
		case "tls":
			return tls.Server(conn, l.trusted), nil
		case "bad-cert":
			return tls.Server(conn, l.untrusted), nil
		case "expired-cert":
			return tls.Server(conn, l.expired), nil
		case "plain-http":
			_, _ = conn.Write([]byte("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"))
			_ = conn.Close()
		case "hang-tls":
			l.mu.Lock()
			select {
			case <-l.closed:
				l.mu.Unlock()
				_ = conn.Close()
				continue
			default:
				l.held = append(l.held, conn)
				l.mu.Unlock()
			}
		default:
			_ = conn.Close()
		}
	}
}

func (l *switchableListener) releaseHeld() {
	l.mu.Lock()
	select {
	case <-l.closed:
	default:
		close(l.closed)
	}
	held := l.held
	l.held = nil
	l.mu.Unlock()
	for _, conn := range held {
		_ = conn.Close()
	}
}

func generateLoopbackCert(t *testing.T, notBefore, notAfter time.Time) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, parsed
}

func startSwitchableTLSRelay(t *testing.T, cfg, fees []byte, submitCount *atomic.Int32, submitHandler http.HandlerFunc) *switchableTLSRelay {
	t.Helper()
	now := time.Now()
	trustedCert, trustedParsed := generateLoopbackCert(t, now.Add(-time.Hour), now.Add(time.Hour))
	rootCAs := x509.NewCertPool()
	rootCAs.AddCert(trustedParsed)

	untrustedCert, _ := generateLoopbackCert(t, now.Add(-time.Hour), now.Add(time.Hour))
	expiredCert, expiredParsed := generateLoopbackCert(t, now.Add(-2*time.Hour), now.Add(-time.Hour))
	rootCAs.AddCert(expiredParsed)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &switchableTLSRelay{
		url:     "https://" + ln.Addr().String(),
		rootCAs: rootCAs,
	}
	r.mode.Store("tls")

	sl := &switchableListener{
		Listener:  ln,
		trusted:   &tls.Config{Certificates: []tls.Certificate{trustedCert}},
		untrusted: &tls.Config{Certificates: []tls.Certificate{untrustedCert}},
		expired:   &tls.Config{Certificates: []tls.Certificate{expiredCert}},
		mode:      &r.mode,
		closed:    make(chan struct{}),
	}
	srv := &http.Server{
		ErrorLog: log.New(io.Discard, "", 0),
		Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			switch strings.TrimPrefix(req.URL.Path, "/api") {
			case "/network/configuration":
				if r.closeOn.Load() {
					w.Header().Set("Connection", "close")
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(cfg)
			case "/network/fees":
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(fees)
			case "/transaction/submit":
				submitCount.Add(1)
				submitHandler(w, req)
			default:
				http.NotFound(w, req)
			}
		}),
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(sl)
	}()
	t.Cleanup(func() {
		sl.releaseHeld()
		_ = srv.Close()
		<-done
	})
	return r
}

// runSubmitThrough invokes Submit, Read("submit"), Raw("submit"), or Transport.Send for /transaction/submit.
func runSubmitThrough(
	t *testing.T,
	ctx context.Context,
	method string,
	relay *IDRelay,
	transport *Transport,
	signed IDSignedTransaction,
) (status uint16, body []byte, err error) {
	t.Helper()
	switch method {
	case "Submit":
		ans, err := relay.Submit(ctx, transport, signed)
		return 0, ans, err
	case "Read":
		ans, err := relay.Read(ctx, transport, "submit", map[string]any{"transactions": []string{hexOf(signed.Bytes)}})
		return 0, ans, err
	case "Raw":
		_, raw, err := relay.Raw(ctx, transport, "submit", map[string]any{"transactions": []string{hexOf(signed.Bytes)}})
		return 0, raw, err
	case "Transport.Send":
		payload := `{"network_identifier":{"blockchain":"iceroot","network":"testnet"},"transactions":["` + hexOf(signed.Bytes) + `"]}`
		res, err := transport.Send(ctx, NodeRequest{
			Method:  http.MethodPost,
			Target:  "/transaction/submit",
			Body:    &payload,
			Headers: [][2]string{{"Content-Type", "application/json"}},
		})
		return res.Status, []byte(res.Body), err
	default:
		t.Fatalf("unknown submit entry point %q", method)
		return 0, nil, nil
	}
}

// Every certain-not-taken case moves to the next relay across Submit, Read, Raw, and Transport.Send.
func TestSubmitCertainUnsentMovesToNextRelay(t *testing.T) {
	e, signed, cfg, fees, alreadyInPool := submitTestSetup(t)
	ctx := t.Context()

	syncingBody := string(finFixture(t, "error-node-syncing.answer.json"))
	notSupportedBody := string(finFixture(t, "error-not-supported.answer.json"))
	notSupportedPlain := `{"code":5003,"message":"not_supported","retriable":false}`

	writeJSON := func(status int, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		}
	}

	entryPoints := []string{"Submit", "Read", "Raw", "Transport.Send"}

	for _, method := range entryPoints {
		t.Run(method, func(t *testing.T) {
			t.Run("node_syncing 4000 HTTP 503", func(t *testing.T) {
				var firstAsked, secondAsked atomic.Int32
				one := startSubmitRelay(t, cfg, fees, &firstAsked, writeJSON(http.StatusServiceUnavailable, syncingBody))
				two := startSubmitRelay(t, cfg, fees, &secondAsked, writeJSON(http.StatusUnprocessableEntity, string(alreadyInPool)))
				var relay *IDRelay
				var transport *Transport
				if method == "Transport.Send" {
					transport = transportOf(t, e.s, TransportOptions{}, one.URL+"/api", two.URL+"/api")
				} else {
					relay, transport = connectMultiRelay(t, e.s, TransportOptions{}, one.URL+"/api", two.URL+"/api")
				}

				status, body, err := runSubmitThrough(t, ctx, method, relay, transport, signed)
				if err != nil || firstAsked.Load() != 1 || secondAsked.Load() != 1 || !strings.Contains(string(body), "already_in_pool") {
					t.Fatalf("node_syncing: status=%d err=%v first=%d second=%d body=%s", status, err, firstAsked.Load(), secondAsked.Load(), body)
				}
			})

			for _, tc := range []struct {
				name string
				body string
			}{
				{name: "not_supported 5003 HTTP 501 with details", body: notSupportedBody},
				{name: "not_supported 5003 HTTP 501 without details", body: notSupportedPlain},
			} {
				t.Run(tc.name, func(t *testing.T) {
					var firstAsked, secondAsked atomic.Int32
					one := startSubmitRelay(t, cfg, fees, &firstAsked, writeJSON(http.StatusNotImplemented, tc.body))
					two := startSubmitRelay(t, cfg, fees, &secondAsked, writeJSON(http.StatusUnprocessableEntity, string(alreadyInPool)))
					var relay *IDRelay
					var transport *Transport
					if method == "Transport.Send" {
						transport = transportOf(t, e.s, TransportOptions{}, one.URL+"/api", two.URL+"/api")
					} else {
						relay, transport = connectMultiRelay(t, e.s, TransportOptions{}, one.URL+"/api", two.URL+"/api")
					}

					status, body, err := runSubmitThrough(t, ctx, method, relay, transport, signed)
					if err != nil || firstAsked.Load() != 1 || secondAsked.Load() != 1 || !strings.Contains(string(body), "already_in_pool") {
						t.Fatalf("%s: status=%d err=%v first=%d second=%d body=%s", tc.name, status, err, firstAsked.Load(), secondAsked.Load(), body)
					}
				})
			}

			for _, tc := range []struct {
				name string
				mode string
			}{
				{name: "untrusted TLS certificate", mode: "bad-cert"},
				{name: "expired TLS certificate", mode: "expired-cert"},
			} {
				t.Run(tc.name, func(t *testing.T) {
					var firstAsked, secondAsked atomic.Int32
					one := startSwitchableTLSRelay(t, cfg, fees, &firstAsked, writeJSON(http.StatusOK, `{}`))
					one.closeOn.Store(true)
					two := startSubmitRelay(t, cfg, fees, &secondAsked, writeJSON(http.StatusUnprocessableEntity, string(alreadyInPool)))
					client := &http.Client{
						Timeout:   5 * time.Second,
						Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: one.rootCAs}},
					}
					var relay *IDRelay
					var transport *Transport
					if method == "Transport.Send" {
						transport = transportOf(t, e.s, TransportOptions{HTTP: client}, one.url+"/api", two.URL+"/api")
					} else {
						relay, transport = connectMultiRelay(t, e.s, TransportOptions{HTTP: client}, one.url+"/api", two.URL+"/api")
					}
					one.mode.Store(tc.mode)

					status, body, err := runSubmitThrough(t, ctx, method, relay, transport, signed)
					if err != nil || firstAsked.Load() != 0 || secondAsked.Load() != 1 || !strings.Contains(string(body), "already_in_pool") {
						t.Fatalf("%s: status=%d err=%v first=%d second=%d body=%s", tc.name, status, err, firstAsked.Load(), secondAsked.Load(), body)
					}
				})
			}

			t.Run("HTTPS answered with plain HTTP", func(t *testing.T) {
				var firstAsked, secondAsked atomic.Int32
				one := startSwitchableTLSRelay(t, cfg, fees, &firstAsked, writeJSON(http.StatusOK, `{}`))
				one.closeOn.Store(true)
				two := startSubmitRelay(t, cfg, fees, &secondAsked, writeJSON(http.StatusUnprocessableEntity, string(alreadyInPool)))
				client := &http.Client{
					Timeout:   5 * time.Second,
					Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: one.rootCAs}},
				}
				var relay *IDRelay
				var transport *Transport
				if method == "Transport.Send" {
					transport = transportOf(t, e.s, TransportOptions{HTTP: client}, one.url+"/api", two.URL+"/api")
				} else {
					relay, transport = connectMultiRelay(t, e.s, TransportOptions{HTTP: client}, one.url+"/api", two.URL+"/api")
				}
				one.mode.Store("plain-http")

				status, body, err := runSubmitThrough(t, ctx, method, relay, transport, signed)
				if err != nil || firstAsked.Load() != 0 || secondAsked.Load() != 1 || !strings.Contains(string(body), "already_in_pool") {
					t.Fatalf("non-TLS https: status=%d err=%v first=%d second=%d body=%s", status, err, firstAsked.Load(), secondAsked.Load(), body)
				}
			})

			for _, tc := range []struct {
				name          string
				tlsTimeout    time.Duration
				clientTimeout time.Duration
			}{
				{name: "TLS handshake timeout", tlsTimeout: 80 * time.Millisecond, clientTimeout: 5 * time.Second},
				{name: "TLS handshake client timeout", tlsTimeout: 5 * time.Second, clientTimeout: 80 * time.Millisecond},
			} {
				t.Run(tc.name, func(t *testing.T) {
					var firstAsked, secondAsked atomic.Int32
					one := startSwitchableTLSRelay(t, cfg, fees, &firstAsked, writeJSON(http.StatusOK, `{}`))
					one.closeOn.Store(true)
					two := startSubmitRelay(t, cfg, fees, &secondAsked, writeJSON(http.StatusUnprocessableEntity, string(alreadyInPool)))
					client := &http.Client{
						Timeout: tc.clientTimeout,
						Transport: &http.Transport{
							TLSClientConfig:     &tls.Config{RootCAs: one.rootCAs},
							TLSHandshakeTimeout: tc.tlsTimeout,
						},
					}
					var relay *IDRelay
					var transport *Transport
					if method == "Transport.Send" {
						transport = transportOf(t, e.s, TransportOptions{HTTP: client}, one.url+"/api", two.URL+"/api")
					} else {
						relay, transport = connectMultiRelay(t, e.s, TransportOptions{HTTP: client}, one.url+"/api", two.URL+"/api")
					}
					one.mode.Store("hang-tls")

					status, body, err := runSubmitThrough(t, ctx, method, relay, transport, signed)
					if err != nil || firstAsked.Load() != 0 || secondAsked.Load() != 1 || !strings.Contains(string(body), "already_in_pool") {
						t.Fatalf("%s: status=%d err=%v first=%d second=%d body=%s", tc.name, status, err, firstAsked.Load(), secondAsked.Load(), body)
					}
				})
			}

			t.Run("switched off host packets dropped hits client timeout during dial", func(t *testing.T) {
				var firstAsked, secondAsked atomic.Int32
				var dropFirst atomic.Bool
				one := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch strings.TrimPrefix(r.URL.Path, "/api") {
					case "/network/configuration":
						w.Header().Set("Connection", "close")
						w.Header().Set("Content-Type", "application/json")
						_, _ = w.Write(cfg)
					case "/transaction/submit":
						firstAsked.Add(1)
						w.WriteHeader(http.StatusOK)
					default:
						http.NotFound(w, r)
					}
				}))
				t.Cleanup(one.Close)
				two := startSubmitRelay(t, cfg, fees, &secondAsked, writeJSON(http.StatusUnprocessableEntity, string(alreadyInPool)))

				oneURL, err := neturl.Parse(one.URL)
				if err != nil {
					t.Fatal(err)
				}
				client := &http.Client{
					Timeout: 80 * time.Millisecond,
					Transport: &http.Transport{
						DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
							if addr == oneURL.Host && dropFirst.Load() {
								<-dctx.Done()
								return nil, &net.OpError{Op: "dial", Net: network, Err: dctx.Err()}
							}
							var d net.Dialer
							return d.DialContext(dctx, network, addr)
						},
					},
				}
				var relay *IDRelay
				var transport *Transport
				if method == "Transport.Send" {
					transport = transportOf(t, e.s, TransportOptions{HTTP: client}, one.URL+"/api", two.URL+"/api")
				} else {
					relay, transport = connectMultiRelay(t, e.s, TransportOptions{HTTP: client}, one.URL+"/api", two.URL+"/api")
				}
				dropFirst.Store(true)

				status, body, err := runSubmitThrough(t, ctx, method, relay, transport, signed)
				if err != nil || firstAsked.Load() != 0 || secondAsked.Load() != 1 || !strings.Contains(string(body), "already_in_pool") {
					t.Fatalf("dropped packets dial timeout: status=%d err=%v first=%d second=%d body=%s", status, err, firstAsked.Load(), secondAsked.Load(), body)
				}
			})

			t.Run("DNS lookup fails before connecting", func(t *testing.T) {
				var firstAsked, secondAsked atomic.Int32
				var failDNS atomic.Bool
				one := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch strings.TrimPrefix(r.URL.Path, "/api") {
					case "/network/configuration":
						w.Header().Set("Connection", "close")
						w.Header().Set("Content-Type", "application/json")
						_, _ = w.Write(cfg)
					case "/transaction/submit":
						firstAsked.Add(1)
						w.WriteHeader(http.StatusOK)
					default:
						http.NotFound(w, r)
					}
				}))
				t.Cleanup(one.Close)
				two := startSubmitRelay(t, cfg, fees, &secondAsked, writeJSON(http.StatusUnprocessableEntity, string(alreadyInPool)))

				oneURL, err := neturl.Parse(one.URL)
				if err != nil {
					t.Fatal(err)
				}
				client := &http.Client{
					Timeout: 5 * time.Second,
					Transport: &http.Transport{
						DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
							if addr == oneURL.Host && failDNS.Load() {
								return nil, &net.OpError{Op: "dial", Net: network, Err: &net.DNSError{Err: "no such host", Name: "relay1.invalid", IsNotFound: true}}
							}
							var d net.Dialer
							return d.DialContext(dctx, network, addr)
						},
					},
				}
				var relay *IDRelay
				var transport *Transport
				if method == "Transport.Send" {
					transport = transportOf(t, e.s, TransportOptions{HTTP: client}, one.URL+"/api", two.URL+"/api")
				} else {
					relay, transport = connectMultiRelay(t, e.s, TransportOptions{HTTP: client}, one.URL+"/api", two.URL+"/api")
				}
				failDNS.Store(true)

				status, body, err := runSubmitThrough(t, ctx, method, relay, transport, signed)
				if err != nil || firstAsked.Load() != 0 || secondAsked.Load() != 1 || !strings.Contains(string(body), "already_in_pool") {
					t.Fatalf("DNS failure: status=%d err=%v first=%d second=%d body=%s", status, err, firstAsked.Load(), secondAsked.Load(), body)
				}
			})

			t.Run("connection refused", func(t *testing.T) {
				var firstAsked, secondAsked atomic.Int32
				one := startSubmitRelay(t, cfg, fees, &firstAsked, writeJSON(http.StatusOK, `{}`))
				two := startSubmitRelay(t, cfg, fees, &secondAsked, writeJSON(http.StatusUnprocessableEntity, string(alreadyInPool)))
				var relay *IDRelay
				var transport *Transport
				if method == "Transport.Send" {
					transport = transportOf(t, e.s, TransportOptions{}, one.URL+"/api", two.URL+"/api")
				} else {
					relay, transport = connectMultiRelay(t, e.s, TransportOptions{}, one.URL+"/api", two.URL+"/api")
				}
				one.Close()

				status, body, err := runSubmitThrough(t, ctx, method, relay, transport, signed)
				if err != nil || firstAsked.Load() != 0 || secondAsked.Load() != 1 || !strings.Contains(string(body), "already_in_pool") {
					t.Fatalf("connection refused: status=%d err=%v first=%d second=%d body=%s", status, err, firstAsked.Load(), secondAsked.Load(), body)
				}
			})

			t.Run("persistent HTTP 429", func(t *testing.T) {
				var firstAsked, secondAsked atomic.Int32
				one := startSubmitRelay(t, cfg, fees, &firstAsked, func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Retry-After", "3600")
					w.WriteHeader(http.StatusTooManyRequests)
				})
				two := startSubmitRelay(t, cfg, fees, &secondAsked, writeJSON(http.StatusUnprocessableEntity, string(alreadyInPool)))
				var relay *IDRelay
				var transport *Transport
				if method == "Transport.Send" {
					transport = transportOf(t, e.s, TransportOptions{}, one.URL+"/api", two.URL+"/api")
				} else {
					relay, transport = connectMultiRelay(t, e.s, TransportOptions{}, one.URL+"/api", two.URL+"/api")
				}

				status, body, err := runSubmitThrough(t, ctx, method, relay, transport, signed)
				if err != nil || firstAsked.Load() != 1 || secondAsked.Load() != 1 || !strings.Contains(string(body), "already_in_pool") {
					t.Fatalf("persistent 429: status=%d err=%v first=%d second=%d body=%s", status, err, firstAsked.Load(), secondAsked.Load(), body)
				}
			})

			if method != "Transport.Send" {
				t.Run("wrong chain relay skipped before submit", func(t *testing.T) {
					var firstAsked, impostorAsked, thirdAsked atomic.Int32
					one := startSubmitRelay(t, cfg, fees, &firstAsked, writeJSON(http.StatusServiceUnavailable, syncingBody))
					impostor := startSubmitRelay(t, testnetConfiguration(t, otherGenesis), fees, &impostorAsked, writeJSON(http.StatusOK, `{}`))
					three := startSubmitRelay(t, cfg, fees, &thirdAsked, writeJSON(http.StatusUnprocessableEntity, string(alreadyInPool)))
					relay, transport := connectMultiRelay(t, e.s, TransportOptions{}, one.URL+"/api", impostor.URL+"/api", three.URL+"/api")

					_, body, err := runSubmitThrough(t, ctx, method, relay, transport, signed)
					if err != nil || firstAsked.Load() != 1 || impostorAsked.Load() != 0 || thirdAsked.Load() != 1 || !strings.Contains(string(body), "already_in_pool") {
						t.Fatalf("wrong chain skip: err=%v first=%d impostor=%d third=%d body=%s", err, firstAsked.Load(), impostorAsked.Load(), thirdAsked.Load(), body)
					}
				})
			}
		})
	}
}

// warmIdleConn ensures a keep-alive connection to relay 1 is sitting in transport's idle pool.
func warmIdleConn(t *testing.T, ctx context.Context, transport *Transport) {
	t.Helper()
	idleReady := make(chan struct{})
	var idleOnce sync.Once
	warmCtx := httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		PutIdleConn: func(err error) {
			if err == nil {
				idleOnce.Do(func() { close(idleReady) })
			}
		},
	})
	if _, err := transport.Send(warmCtx, NodeRequest{Method: http.MethodGet, Target: "/network/configuration"}); err != nil {
		t.Fatal(err)
	}
	<-idleReady
}

// Every unknown or settled outcome stops at the first relay without asking the next relay.
func TestSubmitUnknownOutcomesStopAtFirstRelay(t *testing.T) {
	e, signed, cfg, fees, alreadyInPool := submitTestSetup(t)
	ctx := t.Context()

	syncingBody := string(finFixture(t, "error-node-syncing.answer.json"))
	notSupportedBody := string(finFixture(t, "error-not-supported.answer.json"))
	unavailable503 := `{"code":6001,"message":"unavailable","retriable":true}`
	invalidReq400 := `{"code":1000,"message":"invalid_request","retriable":false}`

	writeReply := func(status int, contentType, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			if contentType != "" {
				w.Header().Set("Content-Type", contentType)
			}
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		}
	}

	entryPoints := []string{"Submit", "Read", "Raw", "Transport.Send"}

	for _, method := range entryPoints {
		t.Run(method, func(t *testing.T) {
			for _, tc := range []struct {
				name       string
				status     int
				ctype      string
				body       string
				wantCode   string
				wantNode   uint32
				wantStatus uint16
			}{
				{name: "node unavailable 6001 HTTP 503", status: http.StatusServiceUnavailable, ctype: "application/json", body: unavailable503, wantCode: "Node", wantNode: 6001, wantStatus: http.StatusServiceUnavailable},
				{name: "empty HTTP 503", status: http.StatusServiceUnavailable, ctype: "text/plain", body: "", wantCode: "BadResponse", wantStatus: http.StatusServiceUnavailable},
				{name: "empty HTTP 501", status: http.StatusNotImplemented, ctype: "text/plain", body: "", wantCode: "BadResponse", wantStatus: http.StatusNotImplemented},
				{name: "proxy HTML 502", status: http.StatusBadGateway, ctype: "text/html", body: "<html>502</html>", wantCode: "BadResponse", wantStatus: http.StatusBadGateway},
				{name: "proxy HTML 503", status: http.StatusServiceUnavailable, ctype: "text/html", body: "<html>503</html>", wantCode: "BadResponse", wantStatus: http.StatusServiceUnavailable},
				{name: "proxy HTML 504", status: http.StatusGatewayTimeout, ctype: "text/html", body: "<html>504</html>", wantCode: "BadResponse", wantStatus: http.StatusGatewayTimeout},
				{name: "status mismatch HTTP 500 with code 4000", status: http.StatusInternalServerError, ctype: "application/json", body: syncingBody, wantCode: "BadResponse", wantStatus: http.StatusInternalServerError},
				{name: "status mismatch HTTP 503 with code 5003", status: http.StatusServiceUnavailable, ctype: "application/json", body: notSupportedBody, wantCode: "BadResponse", wantStatus: http.StatusServiceUnavailable},
				{name: "status mismatch HTTP 501 with code 4000", status: http.StatusNotImplemented, ctype: "application/json", body: syncingBody, wantCode: "BadResponse", wantStatus: http.StatusNotImplemented},
				{name: "malformed 503 missing message and retriable", status: http.StatusServiceUnavailable, ctype: "application/json", body: `{"code":4000}`, wantCode: "BadResponse", wantStatus: http.StatusServiceUnavailable},
				{name: "malformed 503 trailing JSON", status: http.StatusServiceUnavailable, ctype: "application/json", body: syncingBody + `{}`, wantCode: "BadResponse", wantStatus: http.StatusServiceUnavailable},
				{name: "HTTP 400 node refusal", status: http.StatusBadRequest, ctype: "application/json", body: invalidReq400, wantCode: "Node", wantNode: 1000, wantStatus: http.StatusBadRequest},
			} {
				t.Run(tc.name, func(t *testing.T) {
					var firstAsked, secondAsked atomic.Int32
					one := startSubmitRelay(t, cfg, fees, &firstAsked, writeReply(tc.status, tc.ctype, tc.body))
					two := startSubmitRelay(t, cfg, fees, &secondAsked, writeReply(http.StatusUnprocessableEntity, "application/json", string(alreadyInPool)))
					var relay *IDRelay
					var transport *Transport
					if method == "Transport.Send" {
						transport = transportOf(t, e.s, TransportOptions{}, one.URL+"/api", two.URL+"/api")
					} else {
						relay, transport = connectMultiRelay(t, e.s, TransportOptions{}, one.URL+"/api", two.URL+"/api")
					}

					status, _, err := runSubmitThrough(t, ctx, method, relay, transport, signed)
					if method == "Transport.Send" {
						if err != nil || status != tc.wantStatus {
							t.Fatalf("%s: status=%d err=%v, want status=%d nil", tc.name, status, err, tc.wantStatus)
						}
					} else {
						if errorCode(err) != tc.wantCode {
							t.Fatalf("%s: err=%v (code %q), want %q", tc.name, err, errorCode(err), tc.wantCode)
						}
						if tc.wantNode != 0 {
							var sdkErr *Error
							if !errors.As(err, &sdkErr) {
								t.Fatalf("expected *Error, got %v", err)
							}
							details, ok := sdkErr.NodeDetails()
							if !ok || details.Code != tc.wantNode {
								t.Fatalf("NodeDetails=(%v, %+v), want code %d", ok, details, tc.wantNode)
							}
						}
					}
					if firstAsked.Load() != 1 || secondAsked.Load() != 0 {
						t.Fatalf("%s: first=%d second=%d, want 1 and 0", tc.name, firstAsked.Load(), secondAsked.Load())
					}
				})
			}

			t.Run("lost answer with TLS", func(t *testing.T) {
				var firstAsked, secondAsked atomic.Int32
				one := startSwitchableTLSRelay(t, cfg, fees, &firstAsked, func(w http.ResponseWriter, _ *http.Request) {
					conn, _, err := w.(http.Hijacker).Hijack()
					if err == nil {
						_ = conn.Close()
					}
				})
				two := startSubmitRelay(t, cfg, fees, &secondAsked, writeReply(http.StatusUnprocessableEntity, "application/json", string(alreadyInPool)))
				client := &http.Client{
					Timeout:   5 * time.Second,
					Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: one.rootCAs}},
				}
				var relay *IDRelay
				var transport *Transport
				if method == "Transport.Send" {
					transport = transportOf(t, e.s, TransportOptions{HTTP: client}, one.url+"/api", two.URL+"/api")
				} else {
					relay, transport = connectMultiRelay(t, e.s, TransportOptions{HTTP: client}, one.url+"/api", two.URL+"/api")
				}

				_, _, err := runSubmitThrough(t, ctx, method, relay, transport, signed)
				if errorCode(err) != "NodeUnavailable" || firstAsked.Load() != 1 || secondAsked.Load() != 0 {
					t.Fatalf("lost TLS answer: err=%v first=%d second=%d", err, firstAsked.Load(), secondAsked.Load())
				}
			})

			t.Run("caller context canceled during dial", func(t *testing.T) {
				var firstAsked, secondAsked atomic.Int32
				var blockFirst atomic.Bool
				one := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch strings.TrimPrefix(r.URL.Path, "/api") {
					case "/network/configuration":
						w.Header().Set("Connection", "close")
						w.Header().Set("Content-Type", "application/json")
						_, _ = w.Write(cfg)
					case "/transaction/submit":
						firstAsked.Add(1)
						w.WriteHeader(http.StatusOK)
					default:
						http.NotFound(w, r)
					}
				}))
				t.Cleanup(one.Close)
				two := startSubmitRelay(t, cfg, fees, &secondAsked, writeReply(http.StatusUnprocessableEntity, "application/json", string(alreadyInPool)))

				oneURL, err := neturl.Parse(one.URL)
				if err != nil {
					t.Fatal(err)
				}
				client := &http.Client{
					Timeout: 5 * time.Second,
					Transport: &http.Transport{
						DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
							if addr == oneURL.Host && blockFirst.Load() {
								<-dctx.Done()
								return nil, &net.OpError{Op: "dial", Net: network, Err: dctx.Err()}
							}
							var d net.Dialer
							return d.DialContext(dctx, network, addr)
						},
					},
				}
				var relay *IDRelay
				var transport *Transport
				if method == "Transport.Send" {
					transport = transportOf(t, e.s, TransportOptions{HTTP: client}, one.URL+"/api", two.URL+"/api")
				} else {
					relay, transport = connectMultiRelay(t, e.s, TransportOptions{HTTP: client}, one.URL+"/api", two.URL+"/api")
				}
				blockFirst.Store(true)

				shortCtx, cancel := context.WithTimeout(ctx, 60*time.Millisecond)
				defer cancel()
				_, _, err = runSubmitThrough(t, shortCtx, method, relay, transport, signed)
				if !errors.Is(err, context.DeadlineExceeded) || firstAsked.Load() != 0 || secondAsked.Load() != 0 {
					t.Fatalf("caller deadline: err=%v first=%d second=%d", err, firstAsked.Load(), secondAsked.Load())
				}
			})

			t.Run("custom doer synthetic dial error without httptrace", func(t *testing.T) {
				var firstAsked, secondAsked atomic.Int32
				one := startSubmitRelay(t, cfg, fees, &firstAsked, writeReply(http.StatusOK, "application/json", `{}`))
				two := startSubmitRelay(t, cfg, fees, &secondAsked, writeReply(http.StatusUnprocessableEntity, "application/json", string(alreadyInPool)))
				var submits atomic.Int32
				opts := TransportOptions{HTTP: doerFunc(func(req *http.Request) (*http.Response, error) {
					if strings.HasSuffix(req.URL.Path, "/transaction/submit") && submits.Add(1) == 1 {
						return nil, &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
					}
					return http.DefaultClient.Do(req)
				})}
				var relay *IDRelay
				var transport *Transport
				if method == "Transport.Send" {
					transport = transportOf(t, e.s, opts, one.URL+"/api", two.URL+"/api")
				} else {
					relay, transport = connectMultiRelay(t, e.s, opts, one.URL+"/api", two.URL+"/api")
				}

				_, _, err := runSubmitThrough(t, ctx, method, relay, transport, signed)
				if errorCode(err) != "NodeUnavailable" || secondAsked.Load() != 0 {
					t.Fatalf("custom doer without httptrace: err=%v second=%d", err, secondAsked.Load())
				}
			})

			for _, headerName := range []string{"Idempotency-Key", "X-Idempotency-Key"} {
				t.Run(headerName+" retry cannot connect after relay took transaction", func(t *testing.T) {
					var firstAsked, secondAsked atomic.Int32
					var one *httptest.Server
					one = startSubmitRelay(t, cfg, fees, &firstAsked, func(w http.ResponseWriter, r *http.Request) {
						_, _ = io.Copy(io.Discard, r.Body)
						// Relay 1 took the transaction, stopped accepting new connections, and dropped this one.
						_ = one.Listener.Close()
						conn, _, err := w.(http.Hijacker).Hijack()
						if err == nil {
							_ = conn.Close()
						}
					})
					two := startSubmitRelay(t, cfg, fees, &secondAsked, writeReply(http.StatusUnprocessableEntity, "application/json", string(alreadyInPool)))
					opts := TransportOptions{
						HTTP:    &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{}},
						Headers: http.Header{headerName: {"idem-1"}},
					}
					var relay *IDRelay
					var transport *Transport
					if method == "Transport.Send" {
						transport = transportOf(t, e.s, opts, one.URL+"/api", two.URL+"/api")
					} else {
						relay, transport = connectMultiRelay(t, e.s, opts, one.URL+"/api", two.URL+"/api")
					}
					warmIdleConn(t, ctx, transport)

					var getConns atomic.Int32
					tracedCtx := httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
						GetConn: func(string) { getConns.Add(1) },
					})
					_, _, err := runSubmitThrough(t, tracedCtx, method, relay, transport, signed)
					if errorCode(err) != "NodeUnavailable" {
						t.Fatalf("%s retry dial fail: err=%v, want NodeUnavailable", headerName, err)
					}
					if getConns.Load() < 2 {
						t.Fatalf("%s: expected net/http to attempt a retry (GetConn=%d)", headerName, getConns.Load())
					}
					if firstAsked.Load() != 1 || secondAsked.Load() != 0 {
						t.Fatalf("%s retry dial fail: first=%d second=%d, want 1 and 0", headerName, firstAsked.Load(), secondAsked.Load())
					}
				})
			}

			for _, retryRefusal := range []struct {
				name       string
				status     int
				body       string
				retryAfter string
				wantCode   string
				wantStatus uint16
			}{
				{name: "Idempotency-Key retry gets node_syncing 4000", status: http.StatusServiceUnavailable, body: syncingBody, wantCode: "Node", wantStatus: http.StatusServiceUnavailable},
				{name: "Idempotency-Key retry gets not_supported 5003", status: http.StatusNotImplemented, body: notSupportedBody, wantCode: "Node", wantStatus: http.StatusNotImplemented},
				{name: "Idempotency-Key retry gets persistent 429", status: http.StatusTooManyRequests, retryAfter: "3600", wantCode: "RateLimited"},
			} {
				t.Run(retryRefusal.name, func(t *testing.T) {
					var firstAsked, secondAsked atomic.Int32
					one := startSubmitRelay(t, cfg, fees, &firstAsked, func(w http.ResponseWriter, r *http.Request) {
						_, _ = io.Copy(io.Discard, r.Body)
						if firstAsked.Load() == 1 {
							conn, _, err := w.(http.Hijacker).Hijack()
							if err == nil {
								_ = conn.Close()
							}
							return
						}
						if retryRefusal.retryAfter != "" {
							w.Header().Set("Retry-After", retryRefusal.retryAfter)
						}
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(retryRefusal.status)
						_, _ = w.Write([]byte(retryRefusal.body))
					})
					two := startSubmitRelay(t, cfg, fees, &secondAsked, writeReply(http.StatusUnprocessableEntity, "application/json", string(alreadyInPool)))
					opts := TransportOptions{
						HTTP:    &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{}},
						Headers: http.Header{"Idempotency-Key": {"idem-refusal"}},
					}
					var relay *IDRelay
					var transport *Transport
					if method == "Transport.Send" {
						transport = transportOf(t, e.s, opts, one.URL+"/api", two.URL+"/api")
					} else {
						relay, transport = connectMultiRelay(t, e.s, opts, one.URL+"/api", two.URL+"/api")
					}
					warmIdleConn(t, ctx, transport)

					var getConns atomic.Int32
					tracedCtx := httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
						GetConn: func(string) { getConns.Add(1) },
					})
					status, _, err := runSubmitThrough(t, tracedCtx, method, relay, transport, signed)
					if getConns.Load() < 2 {
						t.Fatalf("%s: expected net/http retry (GetConn=%d)", retryRefusal.name, getConns.Load())
					}
					if firstAsked.Load() != 2 || secondAsked.Load() != 0 {
						t.Fatalf("%s: first=%d second=%d, want 2 and 0", retryRefusal.name, firstAsked.Load(), secondAsked.Load())
					}
					if method == "Transport.Send" && retryRefusal.wantStatus != 0 {
						if err != nil || status != retryRefusal.wantStatus {
							t.Fatalf("%s: status=%d err=%v, want status=%d nil", retryRefusal.name, status, err, retryRefusal.wantStatus)
						}
					} else if errorCode(err) != retryRefusal.wantCode {
						t.Fatalf("%s: err=%v (code %q), want %q", retryRefusal.name, err, errorCode(err), retryRefusal.wantCode)
					}
				})
			}
		})
	}
}

// Single relay, all-relays-syncing, recovery, and HTTP/2 submission behavior.
func TestSubmitSingleRelayAllSyncingRecoveryAndHTTP2(t *testing.T) {
	e, signed, cfg, fees, alreadyInPool := submitTestSetup(t)
	ctx := t.Context()

	syncingBody := string(finFixture(t, "error-node-syncing.answer.json"))
	notSupportedBody := string(finFixture(t, "error-not-supported.answer.json"))

	writeJSON := func(status int, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		}
	}

	entryPoints := []string{"Submit", "Read", "Raw", "Transport.Send"}

	t.Run("single relay returns node_syncing or not_supported as before", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			status   int
			body     string
			wantNode uint32
		}{
			{name: "node_syncing 4000", status: http.StatusServiceUnavailable, body: syncingBody, wantNode: 4000},
			{name: "not_supported 5003", status: http.StatusNotImplemented, body: notSupportedBody, wantNode: 5003},
		} {
			for _, method := range entryPoints {
				t.Run(tc.name+"/"+method, func(t *testing.T) {
					var asked atomic.Int32
					one := startSubmitRelay(t, cfg, fees, &asked, writeJSON(tc.status, tc.body))
					var relay *IDRelay
					var transport *Transport
					if method == "Transport.Send" {
						transport = transportOf(t, e.s, TransportOptions{}, one.URL+"/api")
					} else {
						relay, transport = connectMultiRelay(t, e.s, TransportOptions{}, one.URL+"/api")
					}

					status, body, err := runSubmitThrough(t, ctx, method, relay, transport, signed)
					if asked.Load() != 1 {
						t.Fatalf("asked=%d, want 1", asked.Load())
					}
					if method == "Transport.Send" {
						if err != nil || status != uint16(tc.status) || string(body) != tc.body {
							t.Fatalf("Transport.Send: status=%d err=%v body=%s", status, err, body)
						}
						return
					}
					var sdkErr *Error
					if !errors.As(err, &sdkErr) || sdkErr.Code != "Node" {
						t.Fatalf("%s: err=%v, want Node error", method, err)
					}
					details, ok := sdkErr.NodeDetails()
					if !ok || details.Code != tc.wantNode || details.Status != tc.status {
						t.Fatalf("%s: details=(%v, %+v), want status=%d code=%d", method, ok, details, tc.status, tc.wantNode)
					}
					if method == "Raw" && string(body) != tc.body {
						t.Fatalf("Raw body=%q, want %q", body, tc.body)
					}
				})
			}
		}
	})

	t.Run("two relays both syncing ask both and return last answer", func(t *testing.T) {
		for _, method := range entryPoints {
			t.Run(method, func(t *testing.T) {
				var firstAsked, secondAsked atomic.Int32
				one := startSubmitRelay(t, cfg, fees, &firstAsked, writeJSON(http.StatusServiceUnavailable, syncingBody))
				two := startSubmitRelay(t, cfg, fees, &secondAsked, writeJSON(http.StatusServiceUnavailable, syncingBody))
				var relay *IDRelay
				var transport *Transport
				if method == "Transport.Send" {
					transport = transportOf(t, e.s, TransportOptions{}, one.URL+"/api", two.URL+"/api")
				} else {
					relay, transport = connectMultiRelay(t, e.s, TransportOptions{}, one.URL+"/api", two.URL+"/api")
				}

				status, body, err := runSubmitThrough(t, ctx, method, relay, transport, signed)
				if firstAsked.Load() != 1 || secondAsked.Load() != 1 {
					t.Fatalf("first=%d second=%d, want 1 and 1", firstAsked.Load(), secondAsked.Load())
				}
				if method == "Transport.Send" {
					if err != nil || status != http.StatusServiceUnavailable || string(body) != syncingBody {
						t.Fatalf("Transport.Send: status=%d err=%v body=%s", status, err, body)
					}
					return
				}
				var sdkErr *Error
				if !errors.As(err, &sdkErr) || sdkErr.Code != "Node" {
					t.Fatalf("%s: err=%v, want Node", method, err)
				}
				details, ok := sdkErr.NodeDetails()
				if !ok || details.Code != 4000 || details.Status != http.StatusServiceUnavailable {
					t.Fatalf("%s: details=(%v, %+v)", method, ok, details)
				}
				if method == "Raw" && string(body) != syncingBody {
					t.Fatalf("Raw body=%q, want %q", body, syncingBody)
				}
			})
		}
	})

	t.Run("first relay syncing and second relay unreachable returns NodeUnavailable", func(t *testing.T) {
		for _, method := range entryPoints {
			t.Run(method, func(t *testing.T) {
				var firstAsked, secondAsked atomic.Int32
				one := startSubmitRelay(t, cfg, fees, &firstAsked, writeJSON(http.StatusServiceUnavailable, syncingBody))
				two := startSubmitRelay(t, cfg, fees, &secondAsked, writeJSON(http.StatusOK, `{}`))
				var relay *IDRelay
				var transport *Transport
				if method == "Transport.Send" {
					transport = transportOf(t, e.s, TransportOptions{}, one.URL+"/api", two.URL+"/api")
				} else {
					relay, transport = connectMultiRelay(t, e.s, TransportOptions{}, one.URL+"/api", two.URL+"/api")
				}
				two.Close()

				_, _, err := runSubmitThrough(t, ctx, method, relay, transport, signed)
				if errorCode(err) != "NodeUnavailable" || firstAsked.Load() != 1 || secondAsked.Load() != 0 {
					t.Fatalf("%s: err=%v first=%d second=%d, want NodeUnavailable, 1, 0", method, err, firstAsked.Load(), secondAsked.Load())
				}
			})
		}
	})

	t.Run("first submission after relay 1 recovers", func(t *testing.T) {
		t.Run("after syncing failover", func(t *testing.T) {
			var firstAsked, secondAsked atomic.Int32
			var syncing atomic.Bool
			syncing.Store(true)
			one := startSubmitRelay(t, cfg, fees, &firstAsked, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if syncing.Load() {
					w.WriteHeader(http.StatusServiceUnavailable)
					_, _ = w.Write([]byte(syncingBody))
					return
				}
				w.WriteHeader(http.StatusUnprocessableEntity)
				_, _ = w.Write(alreadyInPool)
			})
			two := startSubmitRelay(t, cfg, fees, &secondAsked, writeJSON(http.StatusUnprocessableEntity, string(alreadyInPool)))
			relay, transport := connectMultiRelay(t, e.s, TransportOptions{}, one.URL+"/api", two.URL+"/api")

			if ans, err := relay.Submit(ctx, transport, signed); err != nil || !strings.Contains(string(ans), "already_in_pool") {
				t.Fatalf("while syncing: err=%v ans=%s", err, ans)
			}
			if firstAsked.Load() != 1 || secondAsked.Load() != 1 {
				t.Fatalf("while syncing: first=%d second=%d, want 1 and 1", firstAsked.Load(), secondAsked.Load())
			}

			syncing.Store(false)
			if ans, err := relay.Submit(ctx, transport, signed); err != nil || !strings.Contains(string(ans), "already_in_pool") {
				t.Fatalf("after recovery: err=%v ans=%s", err, ans)
			}
			if firstAsked.Load() != 2 || secondAsked.Load() != 1 {
				t.Fatalf("after recovery: first=%d second=%d, want 2 and 1", firstAsked.Load(), secondAsked.Load())
			}
		})

		t.Run("after relay 1 was unreachable during ConnectRelay", func(t *testing.T) {
			var firstAsked, secondAsked atomic.Int32
			var relay1Up atomic.Bool
			one := startSubmitRelay(t, cfg, fees, &firstAsked, writeJSON(http.StatusUnprocessableEntity, string(alreadyInPool)))
			two := startSubmitRelay(t, cfg, fees, &secondAsked, writeJSON(http.StatusUnprocessableEntity, string(alreadyInPool)))
			oneURL, err := neturl.Parse(one.URL)
			if err != nil {
				t.Fatal(err)
			}
			client := &http.Client{
				Timeout: 5 * time.Second,
				Transport: &http.Transport{
					DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
						if addr == oneURL.Host && !relay1Up.Load() {
							return nil, &net.OpError{Op: "dial", Net: network, Err: errors.New("connection refused")}
						}
						var d net.Dialer
						return d.DialContext(dctx, network, addr)
					},
				},
			}
			relay, transport := connectMultiRelay(t, e.s, TransportOptions{HTTP: client}, one.URL+"/api", two.URL+"/api")
			relay1Up.Store(true)

			ans, err := relay.Submit(ctx, transport, signed)
			if err != nil || !strings.Contains(string(ans), "already_in_pool") {
				t.Fatalf("first submit after recovery: err=%v ans=%s", err, ans)
			}
			if firstAsked.Load() != 1 || secondAsked.Load() != 0 {
				t.Fatalf("first submit after recovery: first=%d second=%d, want 1 and 0", firstAsked.Load(), secondAsked.Load())
			}
		})
	})

	t.Run("HTTP/2 follows the same certain vs unknown rule", func(t *testing.T) {
		var firstAsked, secondAsked atomic.Int32
		var firstMode atomic.Value
		firstMode.Store("syncing")

		startH2Relay := func(count *atomic.Int32, handler http.HandlerFunc) *httptest.Server {
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch strings.TrimPrefix(r.URL.Path, "/api") {
				case "/network/configuration":
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write(cfg)
				case "/transaction/submit":
					count.Add(1)
					handler(w, r)
				default:
					http.NotFound(w, r)
				}
			}))
			srv.EnableHTTP2 = true
			srv.StartTLS()
			t.Cleanup(srv.Close)
			return srv
		}

		one := startH2Relay(&firstAsked, func(w http.ResponseWriter, r *http.Request) {
			if r.ProtoMajor != 2 {
				t.Errorf("expected HTTP/2 on relay 1, got %s", r.Proto)
			}
			switch firstMode.Load().(string) {
			case "syncing":
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(syncingBody))
			case "reset":
				// Panic with ErrAbortHandler resets the HTTP/2 stream without sending response headers.
				panic(http.ErrAbortHandler)
			}
		})
		two := startH2Relay(&secondAsked, writeJSON(http.StatusUnprocessableEntity, string(alreadyInPool)))

		pool := x509.NewCertPool()
		pool.AddCert(one.Certificate())
		pool.AddCert(two.Certificate())
		client := &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				ForceAttemptHTTP2: true,
				TLSClientConfig:   &tls.Config{RootCAs: pool},
			},
		}
		relay, transport := connectMultiRelay(t, e.s, TransportOptions{HTTP: client}, one.URL+"/api", two.URL+"/api")

		// HTTP/2 node_syncing moves to relay 2.
		if ans, err := relay.Submit(ctx, transport, signed); err != nil || !strings.Contains(string(ans), "already_in_pool") {
			t.Fatalf("HTTP/2 node_syncing: err=%v ans=%s", err, ans)
		}
		if firstAsked.Load() != 1 || secondAsked.Load() != 1 {
			t.Fatalf("HTTP/2 node_syncing: first=%d second=%d, want 1 and 1", firstAsked.Load(), secondAsked.Load())
		}

		// HTTP/2 stream reset after request stops at relay 1.
		firstMode.Store("reset")
		if _, err := relay.Submit(ctx, transport, signed); errorCode(err) != "NodeUnavailable" {
			t.Fatalf("HTTP/2 stream reset: err=%v, want NodeUnavailable", err)
		}
		if firstAsked.Load() != 2 || secondAsked.Load() != 1 {
			t.Fatalf("HTTP/2 stream reset: first=%d second=%d, want 2 and 1", firstAsked.Load(), secondAsked.Load())
		}
	})
}
