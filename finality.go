package iceroot

import (
	"context"
	"encoding/json"
	"errors"
	"time"
)

// BlockIdentifier names a block by its height and its id, as the node writes it.
type BlockIdentifier struct {
	// Index is the height; the genesis block has height 1.
	Index uint64 `json:"index"`
	// Hash is the block id, 64 lowercase hexadecimal digits.
	Hash string `json:"hash"`
}

// FinalityWaitOptions are the options of IDChain.WaitFinal.
type FinalityWaitOptions struct {
	// Block is the block the transaction is known to be in (from an earlier read or an event). Without
	// it the wait looks in the node's pool first; once the pool has let go of the transaction its block
	// is the indexer's to say, which the Go package has no client of, so the wait then ends with the
	// reason FinalityBlockUnknown and the caller can start again with the block.
	Block *BlockIdentifier
	// Interval is the time between two requests; zero keeps the default of two seconds, and a negative
	// value sends the requests without a pause (for tests). A rate limit that names a longer wait is
	// waited out, for at most a minute before the relay is asked again.
	Interval time.Duration
	// Sleep replaces the pause between two requests, for tests and for callers with a clock of their
	// own; it must return early with the context's error when the context ends. The default is a timer.
	Sleep func(ctx context.Context, d time.Duration) error
}

// The reasons a wait for finality ends without the transaction being final.
const (
	// FinalityNotEnforced means the network does not enforce finality: its answers carry no finalized
	// member, so there is nothing to wait for. It is never read as "not final yet".
	FinalityNotEnforced = "notEnforced"
	// FinalityBlockUnknown means the pool let go of the transaction and nothing says where it is now.
	FinalityBlockUnknown = "blockUnknown"
)

// FinalityResult is how a wait for finality ended.
type FinalityResult struct {
	// Final reports whether the transaction is final, in Block. Only the transaction's own view, read in
	// its block, makes it final; this is the relay's word, not a proof.
	Final bool
	// Block is the block the transaction is final in, when Final.
	Block BlockIdentifier
	// Reason is why the wait ended without the transaction being final: FinalityNotEnforced or
	// FinalityBlockUnknown. Empty when Final.
	Reason string
}

// finalityStep is what the module says after each answer: what to ask next, or the end of the wait.
type finalityStep struct {
	Next   string           `json:"next"`
	Want   string           `json:"want"`
	Block  *BlockIdentifier `json:"block"`
	Reason string           `json:"reason"`
	Error  *Error           `json:"error"`
}

// defaultFinalityInterval is the pause between two requests of a wait.
const defaultFinalityInterval = 2 * time.Second

// WaitFinal waits until the transaction (64 hexadecimal digits) is final on the network of c, asking
// the relays of t and sleeping between two requests; the module holds the state of the wait and never
// waits itself. It first reads the relays' configurations in order and holds each to the chain c pins,
// skipping a relay of another chain, then asks
// what the module names: the transaction in the pool, in its block, and the finalized height.
// If a block lookup requires history v1, the module asks that same relay for its
// options before retrying once. Sealed rows still need their own finalized flag.
//
// It returns when the transaction is final in a block, or when the wait ends without that
// (FinalityResult.Reason), or with the error that ended it: no relay serving the chain c pins (WrongChain), an
// error of the node that repeating the request does not mend (Node, with its code in the details), a
// transport failure as the transport reports it, or the context's error. A rate limit does not end it:
// the same is asked again after the interval, or after the longer wait the relay named.
//
// Only the transaction's own view, read in its block, makes it final; the finalized height only says
// when to read it again. A block that was replaced is noticed when the finalized height reaches the
// block or when the tip is below it, which is a delay and never a wrong answer. The Go package types
// no more of the finality routes than this wait needs: the figures of /finality/status and the other
// views are read from the route's own JSON (a Transport.Send of the specification's request).
func (c *IDChain) WaitFinal(ctx context.Context, t *Transport, transaction string, o FinalityWaitOptions) (FinalityResult, error) {
	s := c.sdk
	args := map[string]any{"profile": c.profile, "network": c.Name, "transaction": transaction}
	if o.Block != nil {
		args["block"] = o.Block
	}
	var started struct {
		Handle  uint32      `json:"handle"`
		Request NodeRequest `json:"request"`
	}
	if err := s.call(ctx, "idFinalityWaitStart", args, &started); err != nil {
		return FinalityResult{}, err
	}
	// The module's handle is released whatever happens; a cancelled context must not leave it.
	defer func() {
		_ = s.call(context.Background(), "idFinalityWaitRelease", map[string]any{"wait": started.Handle}, nil)
	}()

	interval := o.Interval
	if interval == 0 {
		interval = defaultFinalityInterval
	}
	sleep := o.Sleep
	if sleep == nil {
		sleep = wait
	}
	rest := func(pause time.Duration) error {
		if pause <= 0 {
			return nil
		}
		return sleep(ctx, pause)
	}
	// The transport gives up on a relay that stays rate limited or names a wait beyond the core's
	// longest. The wait does not: it pauses and sends the same again. Any other error ends it.
	limited := func(err error) error {
		seconds, ok := rateLimit(err)
		if !ok {
			return err
		}
		named := time.Duration(min(seconds, t.limits.MaxRetryAfterMs/1000)) * time.Second
		return rest(max(interval, named))
	}

	// The relays' configurations are read first, in order, and held to the chain: a relay of
	// another chain is skipped, and the wait gives WrongChain only when no relay serves the chain.
	// Every other relay a later request fails over to is held to the chain before its answer is used.
	relays := t.Relays()
	if len(relays) == 0 {
		return FinalityResult{}, &Error{Code: "NodeUnavailable", Message: "profile has no relays"}
	}
	checked := map[string]bool{}
	var step finalityStep
	for {
		var last error
		var answer *NodeResponse
		configured := false
		for _, url := range relays {
			got, err := t.attempt(ctx, url, started.Request)
			if err != nil {
				if ctx.Err() != nil {
					return FinalityResult{}, ctx.Err()
				}
				switch errorCode(err) {
				case "NodeUnavailable", "RateLimited":
					last, answer = err, nil
					continue
				default:
					return FinalityResult{}, err
				}
			}
			if serverError(got) {
				last = &Error{Code: "NodeUnavailable", Message: url + " answered the configuration with a server error"}
				answer = &got
				continue
			}
			step = finalityStep{}
			if err := s.call(ctx, "idFinalityWaitConfigure", answerArgs(started.Handle, got), &step); err != nil {
				if errorCode(err) == "WrongChain" {
					last, answer = err, nil
					continue
				}
				return FinalityResult{}, err
			}
			checked[url], configured = true, true
			break
		}
		if configured {
			break
		}
		if answer != nil {
			// No relay served the chain and the last answer was a server error: the module
			// names that failure, as it would have for the first relay alone.
			step = finalityStep{}
			if err := s.call(ctx, "idFinalityWaitConfigure", answerArgs(started.Handle, *answer), &step); err != nil {
				return FinalityResult{}, err
			}
			break
		}
		if err := limited(last); err != nil {
			return FinalityResult{}, err
		}
	}
	gate := func(ctx context.Context, url string) error {
		if checked[url] {
			return nil
		}
		handle, _, err := c.checkRelay(ctx, t, url)
		if err != nil {
			return err
		}
		_ = s.call(context.Background(), "idRelayRelease", map[string]any{"relay": handle}, nil)
		checked[url] = true
		return nil
	}
	var history waitHistory
	for {
		switch step.Next {
		case "final":
			if step.Block == nil {
				return FinalityResult{}, &Error{Code: "BadResponse", Message: "the module said final without a block"}
			}
			return FinalityResult{Final: true, Block: *step.Block}, nil
		case "stop":
			if step.Reason == "notEnforced" {
				return FinalityResult{Reason: FinalityNotEnforced}, nil
			}
			if step.Error != nil {
				return FinalityResult{}, step.Error
			}
			return FinalityResult{}, &Error{Code: "BadResponse", Message: "the module stopped the wait without a reason"}
		case "ask":
			if step.Want == "locate" {
				return FinalityResult{Reason: FinalityBlockUnknown}, nil
			}
		default:
			return FinalityResult{}, &Error{Code: "BadResponse", Message: "the module's step is not one this package knows"}
		}
		var request NodeRequest
		if err = s.call(ctx, "idFinalityWaitRequest", map[string]any{"wait": started.Handle}, &request); err != nil {
			return FinalityResult{}, err
		}
		if response, err = history.send(ctx, t, request, gate); err != nil {
			if err = limited(err); err != nil {
				return FinalityResult{}, err
			}
			continue
		}
		step = finalityStep{}
		if err = s.call(ctx, "idFinalityWaitFeed", answerArgs(started.Handle, response), &step); err != nil {
			return FinalityResult{}, err
		}
		// The next turn of the loop ends the wait when the step is not a request, and when it needs the block
		// that nothing here can say: no pause comes before that end.
		if step.Next != "ask" || step.Want == "locate" {
			continue
		}
		if err = rest(interval); err != nil {
			return FinalityResult{}, err
		}
	}
}

// rateLimit reports whether err is the transport's RateLimited, and the seconds the relay named (0
// when it named none).
func rateLimit(err error) (uint64, bool) {
	var limit *Error
	if !errors.As(err, &limit) || limit.Code != "RateLimited" {
		return 0, false
	}
	var details struct {
		RetryAfterSeconds uint64 `json:"retryAfterSeconds"`
	}
	_ = json.Unmarshal(limit.Details, &details)
	return details.RetryAfterSeconds, true
}

// A wait can look up only one block and transaction pair. If that block
// disappears it returns to the pool and ends at locate. Keep the module's
// original request for failover, and any negotiated request only for the
// relay that advertised it. The module decides when to refresh or retry.
type waitHistory struct {
	plain     NodeRequest
	versioned map[string]NodeRequest
	from      string
	refresh   bool
}

func (h *waitHistory) send(ctx context.Context, t *Transport, request NodeRequest, gate func(context.Context, string) error) (NodeResponse, error) {
	switch request.Target {
	case "/network/options":
		spent := true
		response, err := t.attemptRead(ctx, h.from, request, &spent)
		h.refresh = err == nil && response.Status == 200
		return response, err
	case "/block/transaction":
		if h.refresh {
			h.refresh = false
			h.versioned[h.from] = request
			spent := true
			return t.attemptRead(ctx, h.from, request, &spent)
		}
		if h.versioned == nil {
			h.plain = request
			h.versioned = make(map[string]NodeRequest)
		}
		response, from, err := t.tryRelays(ctx, gate, false, func(url string) (NodeResponse, bool, error) {
			query, ok := h.versioned[url]
			if !ok {
				query = h.plain
			}
			response, err := t.attemptRead(ctx, url, query, nil)
			return response, false, err
		})
		h.from = from
		return response, err
	default:
		response, _, err := t.sendFrom(ctx, request, gate)
		return response, err
	}
}

// answerArgs are the arguments that hand the module a node's answer.
func answerArgs(handle uint32, response NodeResponse) map[string]any {
	headers := response.Headers
	if headers == nil {
		headers = [][2]string{}
	}
	return map[string]any{"wait": handle, "status": response.Status, "headers": headers, "body": response.Body}
}

// FinalityCapabilities returns the capabilities of p once the relay's answer to /finality/configuration
// (configuration, the answer's JSON) is read: "finality" is among them exactly when the answer says the
// network's milestone values enforce finality. It is off in the shadow mode and on a network that does
// not lift the finality fields, and is never assumed from anything else. Provisional: it is read from
// the relay's own answer for now.
func (s *SDK) FinalityCapabilities(ctx context.Context, p Profile, configuration json.RawMessage) ([]string, error) {
	var out struct {
		Capabilities []string `json:"capabilities"`
	}
	if err := s.call(ctx, "idProfileFinality", map[string]any{"profile": p, "configuration": string(configuration)}, &out); err != nil {
		return nil, err
	}
	return out.Capabilities, nil
}
