package iceroot

import (
	"context"
	"strings"
	"testing"
)

// A Release deferred in a request whose time limit has passed, or whose client has gone away, gets
// a context that has ended. What it is called for is freed all the same: the key is wiped, and the
// relay's place is given back.
func TestReleaseWithAContextThatHasEnded(t *testing.T) {
	ctx := t.Context()
	e := newTNEnv(t)
	ended, cancel := context.WithCancel(ctx)
	cancel()
	alice, bob := e.account("alice"), e.account("bob")
	released := func(what string, release func(context.Context) error, use func() error) {
		t.Helper()
		if err := use(); err != nil {
			t.Fatalf("%s before Release: %v", what, err)
		}
		if err := release(ended); err != nil {
			t.Errorf("%s: Release: %v", what, err)
		}
		if err := use(); err == nil {
			t.Errorf("%s is still held after Release", what)
		}
	}

	carol := e.account("carol")
	released("a key", carol.Release, func() error {
		_, err := carol.SignMessage(ctx, e.chain, []byte("a text"))
		return err
	})
	draft := e.mustDraft(e.chain.DraftTransfer(ctx, alice.Address, 1, []IDRecipient{{Address: bob.Address, Amount: "1"}}, e.opts()))
	released("a draft", draft.Release, func() error {
		_, err := draft.Sign(ctx, IDSigner{Account: alice})
		return err
	})
	authorization, err := e.chain.DraftNameAuthorization(ctx, IDNameAuthorizationRequest{Name: "somename", Holder: alice.Address, Claimant: bob.Address, HolderNonce: 1, Expiry: 100})
	if err != nil {
		t.Fatal(err)
	}
	released("a name authorization", authorization.Release, func() error {
		_, err := authorization.SignNameAuthorization(ctx, IDSigner{Account: alice})
		return err
	})
	terms := IDOfferTerms{
		Maker: alice.Address, Give: IDOfferSide{Asset: strings.Repeat("b2", 32), Amount: "500"}, Want: IDOfferSide{Asset: tnRoot, Amount: "9000"},
		ExpiryHeight: 5000, MakerNonce: 4,
	}
	offer, err := e.chain.DraftOffer(ctx, terms)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := offer.Sign(ctx, false, IDSigner{Account: alice})
	if err != nil {
		t.Fatal(err)
	}
	released("an offer", offer.Release, func() error {
		again, err := offer.Sign(ctx, false, IDSigner{Account: alice})
		if err == nil {
			err = again.Release(ctx)
		}
		return err
	})
	released("a signed offer", signed.Release, func() error { return signed.Verify(ctx, alice, nil) })
	relay, err := e.chain.ConnectRelay(ctx, e.transport)
	if err != nil {
		t.Fatal(err)
	}
	session := relay.handle
	released("a relay", relay.Release, func() error {
		var call struct {
			Handle uint32 `json:"handle"`
		}
		err := e.s.call(ctx, "idRelayPrepare", map[string]any{"relay": session, "operation": "networkStatus", "args": map[string]any{}}, &call)
		if err == nil {
			err = e.s.call(ctx, "idCallRelease", map[string]any{"call": call.Handle}, nil)
		}
		return err
	})
	released("a chain", e.chain.Release, func() error {
		draft, err := e.chain.DraftTransfer(ctx, alice.Address, 1, []IDRecipient{{Address: bob.Address, Amount: "1"}}, e.opts())
		if err == nil {
			err = draft.Release(ctx)
		}
		return err
	})
	s := testSDK(t)
	released("the SDK", s.Close, func() error {
		// Only a closed SDK refuses to look for a handle that was never given out.
		if err := s.call(ctx, "idChainRelease", map[string]any{"chain": 0}, nil); errorCode(err) == "RuntimeClosed" {
			return err
		}
		return nil
	})
}
