package iceroot

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

// HTTPDoer allows an application to inject its HTTP client.
type HTTPDoer interface {
	Do(*http.Request) (*http.Response, error)
}

// TransportOptions configure a Transport. HTTP defaults to a client with a 30-second timeout that
// follows no redirect; a relay that answers with one is unavailable for the request. Headers are
// sent with every request, except Accept-Encoding, which is always identity so that answers are
// read as sent. MinInterval spaces the requests of one Transport: zero keeps the default of 610
// milliseconds, which matches a node's allowance of 100 requests per minute, and a negative value
// sends requests without pacing, for a node that allows more.
type TransportOptions struct {
	HTTP        HTTPDoer
	Headers     http.Header
	MinInterval time.Duration
}

// NodeRequest is an HTTP request for a node: the method, the path and encoded query string that
// follow the relay's URL, the body and the headers.
type NodeRequest struct {
	Method  string      `json:"method"`
	Target  string      `json:"target"`
	Body    *string     `json:"body"`
	Headers [][2]string `json:"headers"`
}

// NodeResponse is a node's answer: the status, the headers and the body as UTF-8 text.
type NodeResponse struct {
	Status  uint16      `json:"status"`
	Headers [][2]string `json:"headers"`
	Body    string      `json:"body"`
}

// transportLimits are the bounds of the core's node API client, which the host's transport keeps:
// the longest answer it reads, and the longest wait after HTTP 429 it accepts.
type transportLimits struct {
	MaxResponseBytes int64  `json:"maxResponseBytes"`
	MaxRetryAfterMs  uint64 `json:"maxRetryAfterMs"`
}

// defaultInterval is the pacing that matches a node's allowance of 100 requests per minute.
const defaultInterval = 610 * time.Millisecond

// Transport sends requests to the relays of a profile and keeps the bounds of the core's node API
// client: it tries the relays in order, skips a relay that is unavailable for a request, reads at
// most the core's longest answer, never follows a redirect, and waits after HTTP 429 as the core's
// backoff says. It does not check which chain a relay serves: that is for the caller, from the
// answers. A Transport is safe for use from several goroutines.
type Transport struct {
	sdk     *SDK
	relays  []string
	options TransportOptions
	limits  transportLimits
	pause   func(context.Context, time.Duration) error
	spacing time.Duration
	mu      sync.Mutex
	next    time.Time
}

// NewTransport makes the transport of p's relays. A relay URL the core refuses is InvalidRequest;
// a profile with no relay is NodeUnavailable.
func (s *SDK) NewTransport(ctx context.Context, p Profile, o TransportOptions) (*Transport, error) {
	if len(p.API.Relays) == 0 {
		return nil, &Error{Code: "NodeUnavailable", Message: "profile has no relays"}
	}
	if o.HTTP == nil {
		o.HTTP = &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	o.Headers = o.Headers.Clone()
	t := &Transport{sdk: s, options: o, pause: wait, spacing: defaultInterval}
	switch {
	case o.MinInterval > 0:
		t.spacing = o.MinInterval
	case o.MinInterval < 0:
		t.spacing = 0
	}
	if err := s.call(ctx, "transportLimits", nil, &t.limits); err != nil {
		return nil, err
	}
	for _, relay := range p.API.Relays {
		var checked string
		if err := s.call(ctx, "relay", map[string]any{"url": relay}, &checked); err != nil {
			return nil, err
		}
		if !slices.Contains(t.relays, checked) {
			t.relays = append(t.relays, checked)
		}
	}
	return t, nil
}

// Relays returns the relay URLs as the core writes them, in the order they are tried.
func (t *Transport) Relays() []string { return slices.Clone(t.relays) }

func wait(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// throttle waits for this request's turn.
func (t *Transport) throttle(ctx context.Context) error {
	t.mu.Lock()
	now := time.Now()
	at := t.next
	if at.Before(now) {
		at = now
	}
	t.next = at.Add(t.spacing)
	t.mu.Unlock()
	return wait(ctx, time.Until(at))
}

// Send sends request to the first relay, and to the following relays when one is unavailable for
// it: it cannot be reached, answers with a redirect or a server error (HTTP 5xx), declares or
// sends an answer longer than the core's limit, or stays rate limited. The outcome is the last
// relay's: its error, or its server error's answer.
func (t *Transport) Send(ctx context.Context, request NodeRequest) (NodeResponse, error) {
	var last error
	var answer *NodeResponse
	for _, relay := range t.relays {
		response, err := t.attempt(ctx, relay, request)
		if err == nil && serverError(response) {
			last, answer = nil, &response
			continue
		}
		if code := errorCode(err); err == nil || (code != "NodeUnavailable" && code != "RateLimited") {
			return response, err
		}
		last, answer = err, nil
	}
	if answer != nil {
		return *answer, nil
	}
	return NodeResponse{}, last
}

// serverError reports whether response is a server error (HTTP 5xx), which makes its relay
// unavailable for the request, as the core's HTTP client reads it.
func serverError(response NodeResponse) bool {
	return response.Status >= 500
}

// attempt sends request to relay alone. After HTTP 429 it waits as the core's backoffDelay says,
// or returns RateLimited when the core says not to wait: the relay's retries are spent, or it asked
// for longer than the core's longest wait.
func (t *Transport) attempt(ctx context.Context, relay string, request NodeRequest) (NodeResponse, error) {
	for attempt := uint32(0); ; attempt++ {
		if err := t.throttle(ctx); err != nil {
			return NodeResponse{}, err
		}
		response, err := t.fetch(ctx, relay, request)
		if err != nil || response.Status != http.StatusTooManyRequests {
			return response, err
		}
		seconds := retryAfterSeconds(response.Headers)
		args := map[string]any{"attempt": attempt, "retryAfterMs": nil}
		if seconds != nil {
			ms := uint64(math.MaxUint64)
			if *seconds <= math.MaxUint64/1000 {
				ms = *seconds * 1000
			}
			args["retryAfterMs"] = ms
		}
		var delay *uint64
		if err = t.sdk.call(ctx, "backoffDelay", args, &delay); err != nil {
			return NodeResponse{}, err
		}
		if delay == nil || *delay > t.limits.MaxRetryAfterMs {
			details, _ := json.Marshal(map[string]any{"retryAfterSeconds": seconds})
			return NodeResponse{}, &Error{Code: "RateLimited", Message: "rate limited by the node", Details: details}
		}
		if err = t.pause(ctx, time.Duration(*delay)*time.Millisecond); err != nil {
			return NodeResponse{}, err
		}
	}
}

// retryAfterSeconds reads the first Retry-After as the core does: whole seconds, or nothing.
func retryAfterSeconds(headers [][2]string) *uint64 {
	for _, h := range headers {
		if !strings.EqualFold(h[0], "Retry-After") {
			continue
		}
		// Rust's integers take one leading plus sign; strconv takes none.
		seconds, err := strconv.ParseUint(strings.TrimPrefix(strings.TrimSpace(h[1]), "+"), 10, 64)
		if err != nil {
			return nil
		}
		return &seconds
	}
	return nil
}

// fetch makes one HTTP exchange with relay.
func (t *Transport) fetch(ctx context.Context, relay string, request NodeRequest) (NodeResponse, error) {
	var body io.Reader
	if request.Body != nil {
		body = strings.NewReader(*request.Body)
	}
	url := relay + request.Target
	req, err := http.NewRequestWithContext(ctx, request.Method, url, body)
	if err != nil {
		return NodeResponse{}, err
	}
	req.Header = t.options.Headers.Clone()
	if req.Header == nil {
		req.Header = make(http.Header)
	}
	for _, h := range request.Headers {
		req.Header.Set(h[0], h[1])
	}
	// Answers are read as they are sent. Go's transport decompresses an answer when it asked
	// for compression itself, and naming an encoding stops that for any transport.
	req.Header.Set("Accept-Encoding", "identity")
	res, err := t.options.HTTP.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return NodeResponse{}, ctx.Err()
		}
		return NodeResponse{}, unavailable(request.Method+" "+url, err)
	}
	// A redirect would take the request to a host the profile does not name: the relay is
	// unavailable for the request, as one that cannot be reached, and its body is not read.
	if res.StatusCode >= 300 && res.StatusCode < 400 {
		_ = res.Body.Close()
		return NodeResponse{}, &Error{Code: "NodeUnavailable", Message: fmt.Sprintf("%s %s answered with a redirect (HTTP %d), which the transport does not follow", request.Method, url, res.StatusCode)}
	}
	data, err := t.read(ctx, res, request.Method+" "+url)
	if err != nil {
		return NodeResponse{}, err
	}
	// The core reads a body as UTF-8 text, and JSON would carry other bytes to it as U+FFFD. A
	// successful answer that is not UTF-8 is refused here as the core refuses it. An error status
	// keeps its meaning, without the body's text, which the core does not read either.
	if !utf8.Valid(data) {
		if res.StatusCode >= 200 && res.StatusCode < 300 {
			reason := fmt.Sprintf("HTTP %d: not UTF-8", res.StatusCode)
			details, _ := json.Marshal(map[string]string{"reason": reason})
			return NodeResponse{}, &Error{Code: "BadResponse", Message: "the node's response cannot be used: " + reason, Details: details}
		}
		data = nil
	}
	response := NodeResponse{Status: uint16(res.StatusCode), Body: string(data), Headers: make([][2]string, 0, len(res.Header))}
	for k, values := range res.Header {
		for _, v := range values {
			response.Headers = append(response.Headers, [2]string{k, v})
		}
	}
	return response, nil
}

// read reads the body of res, closing it, up to the core's answer limit. A relay that declares or
// sends a longer answer is unavailable, as one that cannot be reached: the body is not read past
// the limit.
func (t *Transport) read(ctx context.Context, res *http.Response, what string) ([]byte, error) {
	defer res.Body.Close()
	limit := t.limits.MaxResponseBytes
	tooLong := func(length string) error {
		return &Error{Code: "NodeUnavailable", Message: fmt.Sprintf("%s answered with a body of %s bytes; at most %d are read", what, length, limit)}
	}
	if res.ContentLength > limit {
		return nil, tooLong(strconv.FormatInt(res.ContentLength, 10))
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, unavailable(what, err)
	}
	if int64(len(data)) > limit {
		return nil, tooLong(fmt.Sprintf("%d or more", len(data)))
	}
	return data, nil
}

// unavailable is NodeUnavailable for the request what, which failed with cause. The message is the
// SDK's own. The transport's reason can quote what the relay sent (a line that is not HTTP, or the
// names in its certificate), so it is kept in the details alone, as reason, and as the core keeps a
// node's text there: escaped and cut to 200 characters.
func unavailable(what string, cause error) error {
	details, _ := json.Marshal(map[string]string{"reason": nodeText(cause.Error())})
	return &Error{Code: "NodeUnavailable", Message: what + " failed; the transport's reason is in the details", Details: details}
}

// maxNodeText is the most characters of a relay's own text an error keeps, as in the core.
const maxNodeText = 200

// nodeText is text a relay chose, as an error keeps it: control, format and separator characters
// and every space but the ASCII space, which can hide or reorder what is shown, written as escapes
// (\u{202e}), as are bytes that are not UTF-8 (\u{fffd}), and at most maxNodeText characters,
// escapes included, then "…". These are the characters the core escapes in a node's text.
func nodeText(text string) string {
	var out strings.Builder
	count := 0
	for i, r := range text {
		piece := string(r)
		// A byte that is not UTF-8 reads as the replacement character, which is kept as itself
		// where the text holds it.
		invalid := r == utf8.RuneError && !strings.HasPrefix(text[i:], "�")
		if invalid || hidden(r) {
			piece = fmt.Sprintf("\\u{%x}", r)
		}
		width := utf8.RuneCountInString(piece)
		if count+width > maxNodeText {
			out.WriteString("…")
			break
		}
		count += width
		out.WriteString(piece)
	}
	return out.String()
}

// hidden reports whether r can hide or reorder what is shown: a control or format character
// (Unicode categories Cc and Cf), a line or paragraph separator (Zl, Zp), or a space other than the
// ASCII space (Zs).
func hidden(r rune) bool {
	return unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp) || (r != ' ' && unicode.Is(unicode.Zs, r))
}

// DecodeJSON preserves wide integers in arbitrary node responses.
func DecodeJSON(data []byte, out any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	return decoder.Decode(out)
}
