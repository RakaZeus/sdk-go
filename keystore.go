package iceroot

import (
	"context"
	"encoding/hex"
	"encoding/json"
)

// KeystoreParams are the authenticated Argon2id parameters.
type KeystoreParams struct {
	MemoryKib   uint32 `json:"memoryKib"`
	Iterations  uint32 `json:"iterations"`
	Parallelism uint32 `json:"parallelism"`
}

// DefaultKeystoreParams fits the WebAssembly memory budget with a 64 MiB Argon2 allocation.
func DefaultKeystoreParams() KeystoreParams {
	return KeystoreParams{MemoryKib: 65536, Iterations: 3, Parallelism: 1}
}

// EncryptKeystore encrypts a recovery phrase's entropy under a password. The phrase and the
// password are UTF-8 bytes; both slices are overwritten with zeros on return, whatever the
// outcome, and no Go string is made of them. A password slice that an earlier call has wiped is
// refused with InvalidPassword, so give each call a slice of its own, also when it is tried again.
func (s *SDK) EncryptKeystore(ctx context.Context, phrase, password []byte, params KeystoreParams) ([]byte, error) {
	defer clear(phrase)
	defer clear(password)
	var out string
	err := s.call(ctx, "keystoreEncrypt", map[string]any{"phrase": secret(phrase), "password": secret(password), "params": params}, &out)
	if err != nil {
		return nil, err
	}
	return hex.DecodeString(out)
}

// IDAccountFromKeystore opens a keystore and makes the account at o of the recovery phrase it holds
// on chain, inside the module: neither the phrase nor the seed reaches Go, and the answer is the
// account's address, public key and path, as for IDAccountFromPhrase. Release the account when
// done. A keystore that holds no phrase is refused with UnsupportedPayload, a wrong password, or a
// keystore changed after it was written, with WrongPasswordOrCorrupt, and neither makes an account.
// An account and index that cannot be derived are refused (InvalidPath) before the keystore is
// opened.
//
// maxMemoryKib is the most Argon2id memory, in KiB, a keystore from an untrusted source may ask
// for: one that asks for more is refused with ParamsOutOfRange before any key derivation. The core
// keeps the ceiling in the format's range, so a value under its 19,456 KiB floor counts as the
// floor (0 is the tightest ceiling, not none) and a value over 524,288 KiB counts as the format's
// own ceiling, which the TypeScript SDK applies when no ceiling is given.
//
// The password slice is overwritten with zeros on return, whatever the outcome, and no Go string
// is made of it. The passphrase of o is a Go string and cannot be wiped, as for IDAccountFromPhrase;
// it is sent as bytes, and the copy made for that is wiped.
func (s *SDK) IDAccountFromKeystore(ctx context.Context, chain *IDChain, keystore, password []byte, o AccountOptions, maxMemoryKib uint32) (*IDAccount, error) {
	defer clear(password)
	passphrase := []byte(o.Passphrase)
	defer clear(passphrase)
	return s.idAccount(ctx, "idKeyKeystore", map[string]any{"profile": chain.profile, "hrp": chain.Hrp, "keystore": hex.EncodeToString(keystore), "password": secret(password), "account": o.Account, "index": o.Index, "passphraseHex": secret(passphrase), "maxMemoryKib": maxMemoryKib})
}

// ChangeKeystorePassword encrypts a keystore again under newPassword with params, a fresh salt
// and a fresh nonce, once password opens it. Both password slices are overwritten with zeros on
// return, and no Go string is made of them. maxMemoryKib is the most Argon2id memory, in KiB, a
// keystore from an untrusted source may ask for, and it bounds both the parameters the keystore
// was written with and params: either one asking for more is refused with ParamsOutOfRange
// before any key derivation. The core keeps the ceiling in the format's range, so a value under
// its 19,456 KiB floor counts as the floor (0 is the tightest ceiling, not none) and a value over
// 524,288 KiB counts as the format's own ceiling, which the TypeScript SDK applies when no
// ceiling is given.
func (s *SDK) ChangeKeystorePassword(ctx context.Context, keystore, password, newPassword []byte, params KeystoreParams, maxMemoryKib uint32) ([]byte, error) {
	defer clear(password)
	defer clear(newPassword)
	var out string
	err := s.call(ctx, "keystoreChangePassword", map[string]any{"keystore": hex.EncodeToString(keystore), "password": secret(password), "newPassword": secret(newPassword), "params": params, "maxMemoryKib": maxMemoryKib}, &out)
	if err != nil {
		return nil, err
	}
	return hex.DecodeString(out)
}

// ReencryptKeystore encrypts a keystore again under the same password with new params, a fresh
// salt and a fresh nonce, for example to move it to stronger parameters. The password slice is
// overwritten with zeros on return, and no Go string is made of it. maxMemoryKib bounds both
// the keystore's parameters and params, as for ChangeKeystorePassword.
func (s *SDK) ReencryptKeystore(ctx context.Context, keystore, password []byte, params KeystoreParams, maxMemoryKib uint32) ([]byte, error) {
	defer clear(password)
	var out string
	err := s.call(ctx, "keystoreReencrypt", map[string]any{"keystore": hex.EncodeToString(keystore), "password": secret(password), "params": params, "maxMemoryKib": maxMemoryKib}, &out)
	if err != nil {
		return nil, err
	}
	return hex.DecodeString(out)
}

// InspectKeystore reads the header of a keystore (its format, parameters and kind) without a
// password and without any key derivation.
func (s *SDK) InspectKeystore(ctx context.Context, keystore []byte) (json.RawMessage, error) {
	var out json.RawMessage
	err := s.call(ctx, "keystoreInspect", map[string]any{"keystore": hex.EncodeToString(keystore)}, &out)
	return out, err
}

// ArmorKeystore writes a keystore as armored text, for a file a person can copy.
func (s *SDK) ArmorKeystore(ctx context.Context, keystore []byte) (string, error) {
	var out string
	err := s.call(ctx, "keystoreArmor", map[string]any{"keystore": hex.EncodeToString(keystore)}, &out)
	return out, err
}

// DearmorKeystore reads the keystore bytes from the text ArmorKeystore wrote.
func (s *SDK) DearmorKeystore(ctx context.Context, text string) ([]byte, error) {
	var out string
	err := s.call(ctx, "keystoreDearmor", map[string]any{"text": text}, &out)
	if err != nil {
		return nil, err
	}
	return hex.DecodeString(out)
}
