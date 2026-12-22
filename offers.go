package iceroot

import (
	"context"
	"encoding/hex"
	"encoding/json"
)

// IDOfferSide is one side of a swap offer: an asset (64 lowercase hexadecimal digits; the id of ROOT
// is 64 zeros, and "ROOT" is accepted and mapped to it) and an amount in its base units, a decimal
// string. Offers read back from the module (the preview, the summary) always name the 64-digit id.
type IDOfferSide struct {
	Asset  string `json:"asset"`
	Amount string `json:"amount"`
}

// IDOfferTerms are the maker's terms of a swap: the maker gives Give and wants Want from a taker.
//
// MakerNonce is the maker's confirmed nonce N, the nonce of the maker's last confirmed
// transaction (details.nonce of the relay's accountDetails read), not the nonce of the next
// transaction: the offer holds only while the maker's nonce is still N, so any transaction the
// maker confirms after making the offer cancels it, and an offer made with N+1 is refused by the
// node as offer_nonce_mismatch. It also holds only below the block height ExpiryHeight.
type IDOfferTerms struct {
	Maker        string      `json:"maker"`
	Give         IDOfferSide `json:"give"`
	Want         IDOfferSide `json:"want"`
	ExpiryHeight uint32      `json:"expiryHeight"`
	MakerNonce   uint64      `json:"makerNonce,string"`
}

// IDOfferPreview is what signing an offer commits the maker to.
type IDOfferPreview struct {
	Kind         string      `json:"kind"`
	ID           string      `json:"id"`
	Maker        string      `json:"maker"`
	Give         IDOfferSide `json:"give"`
	Want         IDOfferSide `json:"want"`
	ExpiryHeight uint32      `json:"expiryHeight"`
	MakerNonce   uint64      `json:"makerNonce,string"`
}

// IDOfferSummary says what a signed offer carries: its terms, which members of the maker signed
// it and whether it carries the maker's key.
type IDOfferSummary struct {
	ID           string      `json:"id"`
	Maker        string      `json:"maker"`
	Give         IDOfferSide `json:"give"`
	Want         IDOfferSide `json:"want"`
	ExpiryHeight uint32      `json:"expiryHeight"`
	MakerNonce   uint64      `json:"makerNonce,string"`
	Signers      []uint8     `json:"signers"`
	CarriedKey   bool        `json:"carriedKey"`
}

// IDOffer is a maker's terms held by the runtime, with no signature yet. Review Preview before
// signing. Release it when done.
type IDOffer struct {
	ID             string
	Preview        IDOfferPreview
	SigningPayload []byte
	sdk            *SDK
	handle         uint32
}

// IDSignedOffer is a maker's offer with the maker's signatures, held by the runtime. Hand File (the
// portable offer file, a JSON text) or Bytes to a taker, who reads it back with ReadOffer or
// ReadOfferBytes, verifies it and builds DraftSwap. Release it when done.
type IDSignedOffer struct {
	Summary IDOfferSummary
	// File is the offer file of the specification (assets.md section 6): a JSON object with
	// sorted keys.
	File string
	// Bytes is the body of a swap's offer part: the offer and its witness.
	Bytes  []byte
	sdk    *SDK
	handle uint32
}

// DraftOffer makes the maker's terms and returns them for review. The offer is signed under its
// own tag, so no signature of a transaction can be mistaken for an offer's.
func (c *IDChain) DraftOffer(ctx context.Context, terms IDOfferTerms) (*IDOffer, error) {
	terms.Give.Asset, terms.Want.Asset = AssetID(terms.Give.Asset), AssetID(terms.Want.Asset)
	var out struct {
		ID             string         `json:"id"`
		Preview        IDOfferPreview `json:"preview"`
		SigningPayload hexBytes       `json:"signingPayload"`
		Handle         uint32         `json:"handle"`
	}
	if err := c.sdk.call(ctx, "idOfferNew", map[string]any{"chain": c.handle, "terms": terms}, &out); err != nil {
		return nil, err
	}
	return &IDOffer{ID: out.ID, Preview: out.Preview, SigningPayload: out.SigningPayload, sdk: c.sdk, handle: out.Handle}, nil
}

func (s *SDK) signedOffer(ctx context.Context, op string, args map[string]any) (*IDSignedOffer, error) {
	var out struct {
		Summary IDOfferSummary `json:"summary"`
		File    string         `json:"file"`
		Bytes   hexBytes       `json:"bytes"`
		Handle  uint32         `json:"handle"`
	}
	if err := s.call(ctx, op, args, &out); err != nil {
		return nil, err
	}
	return &IDSignedOffer{Summary: out.Summary, File: out.File, Bytes: out.Bytes, sdk: s, handle: out.Handle}, nil
}

// Sign signs the offer with the maker's keys: member 0 for a plain account, members 0 and 1 for an
// account with a second key, or the members of a multisig account (see PlanSigners). carryKey is
// for a maker whose account has no keys on chain yet.
func (o *IDOffer) Sign(ctx context.Context, carryKey bool, signers ...IDSigner) (*IDSignedOffer, error) {
	keys, err := signingKeys(o.sdk, signers)
	if err != nil {
		return nil, err
	}
	return o.sdk.signedOffer(ctx, "idOfferSign", map[string]any{"offer": o.handle, "signers": keys, "carryKey": carryKey})
}

// Witness makes the witness entry of member with account's key, for a maker whose members sign on
// different devices; put the entries together with Attach.
func (o *IDOffer) Witness(ctx context.Context, member uint8, account *IDAccount, carryKey bool) (IDWitness, error) {
	if account == nil || account.sdk != o.sdk {
		return IDWitness{}, &Error{Code: "KeyReleased", Message: "the signing key must belong to this runtime"}
	}
	var out IDWitness
	err := o.sdk.call(ctx, "idOfferWitness", map[string]any{"offer": o.handle, "member": member, "key": account.handle, "carryKey": carryKey}, &out)
	return out, err
}

// Attach puts the witness entries made elsewhere together with the offer.
func (o *IDOffer) Attach(ctx context.Context, witnesses []IDWitness) (*IDSignedOffer, error) {
	return o.sdk.signedOffer(ctx, "idOfferAttach", map[string]any{"offer": o.handle, "witnesses": witnesses})
}

// Release discards the held offer.
func (o *IDOffer) Release(ctx context.Context) error {
	return o.sdk.call(ctx, "idOfferRelease", map[string]any{"offer": o.handle}, nil)
}

// ReadOffer reads an offer file made for this chain, with the specification's codes (BuildRefused
// with the problem "offer-file:<code>"). A carried key whose address is not the maker is refused
// with BuildRefused (problem "offer-maker"). The signatures are not checked: see
// IDSignedOffer.Verify.
func (c *IDChain) ReadOffer(ctx context.Context, file string) (*IDSignedOffer, error) {
	return c.sdk.signedOffer(ctx, "idOfferRead", map[string]any{"chain": c.handle, "file": file})
}

// ReadOfferBytes reads the body of a swap's offer part (the offer and its witness) strictly. A
// carried key whose address is not the maker is refused with BuildRefused (problem "offer-maker").
// The signatures are not checked: see IDSignedOffer.Verify.
func (c *IDChain) ReadOfferBytes(ctx context.Context, body []byte) (*IDSignedOffer, error) {
	return c.sdk.signedOffer(ctx, "idOfferRead", map[string]any{"chain": c.handle, "bytes": hex.EncodeToString(body)})
}

// Verify verifies the maker's signatures over the offer against account (the maker's account key),
// with second the second key of a maker that has one. With neither it verifies against the key the
// offer carries. A carried key whose address is not the maker is refused with BuildRefused
// (problem "offer-maker"); a bad signature is InvalidSignature.
func (o *IDSignedOffer) Verify(ctx context.Context, account, second *IDAccount) error {
	args := map[string]any{"signedOffer": o.handle}
	for name, key := range map[string]*IDAccount{"key": account, "secondKey": second} {
		if key == nil {
			continue
		}
		if key.sdk != o.sdk {
			return &Error{Code: "KeyReleased", Message: "the key must belong to this runtime"}
		}
		args[name] = key.handle
	}
	return o.sdk.call(ctx, "idOfferVerify", args, nil)
}

// Release discards the held signed offer.
func (o *IDSignedOffer) Release(ctx context.Context) error {
	return o.sdk.call(ctx, "idSignedOfferRelease", map[string]any{"signedOffer": o.handle}, nil)
}

// SwapOffer reads the maker's signed offer out of the bytes of a SWAP transaction, for the history
// of a swap (the offer's terms are also in the decoded transaction) or to check what a taker
// carries. configuration is as for DecodeTransaction.
func (c *IDChain) SwapOffer(ctx context.Context, swap []byte, configuration json.RawMessage) (*IDSignedOffer, error) {
	args := map[string]any{"chain": c.handle, "bytes": hex.EncodeToString(swap)}
	if len(configuration) != 0 {
		args["configuration"] = configuration
	}
	return c.sdk.signedOffer(ctx, "idTransactionOffer", args)
}
