package iceroot

// Profile binds operations to a network: where to reach it, the identity of its chain and how keys
// are derived. The one kind of profile there is is the IceRoot chain's own formats; make it with
// IDDevnet or NewIDDevnet.
type Profile struct {
	ID        string        `json:"id"`
	Backend   string        `json:"backend"`
	API       Endpoints     `json:"api"`
	Chain     ChainIdentity `json:"chain"`
	KeyScheme string        `json:"keyScheme"`
	CoinType  uint32        `json:"coinType"`
}

// Endpoints are the relays of a network, and its indexer when it has one.
type Endpoints struct {
	// Relays are the relay URLs including the API base path, such as http://127.0.0.1:4003/api.
	Relays []string `json:"relays"`
	// Indexer is the indexer URL.
	Indexer string `json:"indexer,omitempty"`
}

// ChainIdentity is what a profile pins of its chain. A field left empty is not pinned.
type ChainIdentity struct {
	// Hrp is the Bech32m prefix of addresses, "tice" or "ice". The core fills it in; it is not
	// something a profile pins.
	Hrp string `json:"hrp,omitempty"`
	// ChainID is the chain id, a decimal string.
	ChainID string `json:"chainId,omitempty"`
	// GenesisHash is the genesis hash, 64 lowercase hexadecimal digits.
	GenesisHash string `json:"genesisHash,omitempty"`
}

// MessageSignature is a signed message in the shape that wallets and sign-in services exchange.
type MessageSignature struct {
	// PublicKey is the signer's public key as hex.
	PublicKey string `json:"publicKey"`
	// Signature is the signature as hex.
	Signature string `json:"signature"`
	// Algorithm is the signature algorithm.
	Algorithm string `json:"algorithm"`
	// Network is the network the signature was made for.
	Network string `json:"network"`
}

// PhraseCheck is what CheckPhrase finds wrong with a recovery phrase, for feedback while it is
// typed. It never repeats a word of the phrase.
type PhraseCheck struct {
	// OK reports whether keys can be made from the phrase.
	OK bool `json:"ok"`
	// Words is the number of words typed so far.
	Words uint32 `json:"words"`
	// Reason is the first problem.
	Reason string `json:"reason,omitempty"`
	// Position is the 1-based position of an unknown word.
	Position *uint32 `json:"position,omitempty"`
}
