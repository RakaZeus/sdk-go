package iceroot

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// TestKeystoreMemoryCeiling checks that a password change and a re-encryption refuse a stored
// keystore, or new parameters, that ask for more memory than the caller's ceiling, and that the
// caller's own ceiling reaches the core: parameters above the format's floor are accepted at a
// ceiling that admits them, and a ceiling of 0 is the floor, not the absence of one.
func TestKeystoreMemoryCeiling(t *testing.T) {
	s := testSDK(t)
	ctx := context.Background()
	const floor, above uint32 = 19456, 20480
	stored := map[uint32][]byte{}
	for _, kib := range []uint32{floor, above} {
		keystore, err := s.EncryptKeystore(ctx, []byte(phrase), []byte("password"), KeystoreParams{MemoryKib: kib, Iterations: 2, Parallelism: 1})
		if err != nil {
			t.Fatal(err)
		}
		stored[kib] = keystore
	}
	for _, tc := range []struct {
		name      string
		storedKib uint32
		newKib    uint32
		maxKib    uint32
		refused   bool
	}{
		{"both above the ceiling", above, above, floor, true},
		{"stored above the ceiling", above, floor, floor, true},
		{"new above the ceiling", floor, above, floor, true},
		{"a ceiling of 0 is the floor", floor, above, 0, true},
		{"at the ceiling", above, above, above, false},
		{"under the ceiling", floor, floor, above, false},
	} {
		params := KeystoreParams{MemoryKib: tc.newKib, Iterations: 2, Parallelism: 1}
		for _, function := range []string{"ChangeKeystorePassword", "ReencryptKeystore"} {
			t.Run(tc.name+"/"+function, func(t *testing.T) {
				var changed []byte
				var err error
				if function == "ChangeKeystorePassword" {
					changed, err = s.ChangeKeystorePassword(ctx, stored[tc.storedKib], []byte("password"), []byte("new password"), params, tc.maxKib)
				} else {
					changed, err = s.ReencryptKeystore(ctx, stored[tc.storedKib], []byte("password"), params, tc.maxKib)
				}
				if tc.refused {
					var e *Error
					if !errors.As(err, &e) || e.Code != "ParamsOutOfRange" {
						t.Fatalf("want ParamsOutOfRange, got %v", err)
					}
					var details struct {
						Param   string `json:"param"`
						Value   uint32 `json:"value"`
						Maximum uint32 `json:"maximum"`
					}
					if err := json.Unmarshal(e.Details, &details); err != nil {
						t.Fatal(err)
					}
					if details.Param != "memory" || details.Value != above || details.Maximum != floor {
						t.Fatalf("want memory %d over a ceiling of %d, got %s", above, floor, e.Details)
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				header, err := s.InspectKeystore(ctx, changed)
				if err != nil {
					t.Fatal(err)
				}
				var written KeystoreParams
				if err := json.Unmarshal(header, &written); err != nil {
					t.Fatal(err)
				}
				if written != params {
					t.Fatalf("want %+v written, got %+v", params, written)
				}
			})
		}
	}
}

// reservedKindKeystore is the stored keystore of the shared keystore vectors (the record "the
// reserved kind is read") whose payload is of the kind reserved for an ML-DSA-65 seed: this release
// reads its header and does not open it.
const reservedKindKeystore = "49524b53010100000100000000030000000495eff33ca3212d871784748e35949711004550a1424d4c6db01bcaa593c6d7375aaedb7b54311c610220448ebb125aaa7ae29fcfba881c27454b9cba1f55d06dd99832adaec9b47bb67da8ef7608db6fbe390bb720f16d9029f3"

// TestIDAccountFromKeystore opens keystores the module wrote to the account of the phrase they
// hold: the same account as the phrase gives, a refusal for a wrong password, a keystore of another
// kind, a ceiling lower than the keystore asks for or a path that cannot be derived, the password
// wiped after each, and no account taken by a refusal.
func TestIDAccountFromKeystore(t *testing.T) {
	s := testSDK(t)
	ctx := context.Background()
	chain := testChain(t, s)
	params := KeystoreParams{MemoryKib: 19456, Iterations: 2, Parallelism: 1}
	phraseBytes, password := []byte(phrase), []byte("keystore password")
	stored, err := s.EncryptKeystore(ctx, phraseBytes, password, params)
	if err != nil {
		t.Fatal(err)
	}
	// refused opens the keystore and wants the refusal code, the password wiped and no account.
	refused := func(name, code string, keystore []byte, given string, options AccountOptions, ceiling uint32) {
		t.Helper()
		password := []byte(given)
		account, err := s.IDAccountFromKeystore(ctx, chain, keystore, password, options, ceiling)
		if account != nil || errorCode(err) != code {
			t.Fatalf("%s: want %s, got %v", name, code, err)
		}
		if !bytes.Equal(password, make([]byte, len(password))) {
			t.Fatalf("%s: password not wiped on refusal", name)
		}
	}
	options := AccountOptions{Account: 1, Index: 3, Passphrase: "a bip39 passphrase"}
	direct, err := s.IDAccountFromPhrase(ctx, chain, phrase, options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = direct.Release(ctx) })
	refused("wrong password", "WrongPasswordOrCorrupt", stored, "wrong password", options, 65536)
	given := []byte("keystore password")
	opened, err := s.IDAccountFromKeystore(ctx, chain, stored, given, options, 65536)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = opened.Release(ctx) })
	if !bytes.Equal(given, make([]byte, len(given))) {
		t.Fatal("password not wiped")
	}
	if opened.Address != direct.Address || opened.PublicKey != direct.PublicKey || opened.Path != direct.Path || opened.Path == "" {
		t.Fatal("keystore derived another account:", opened, direct)
	}
	// The same keystore with another account number is another account.
	other, err := s.IDAccountFromKeystore(ctx, chain, stored, []byte("keystore password"), AccountOptions{Account: 2, Index: 3, Passphrase: "a bip39 passphrase"}, 65536)
	if err != nil || other.Address == opened.Address {
		t.Fatal("another account number gave the same account", err)
	}
	t.Cleanup(func() { _ = other.Release(ctx) })
	// A keystore of another kind than a phrase, a ceiling under the memory the keystore asks for
	// (refused before any key derivation) and a path that cannot be derived (refused before the
	// keystore is opened: the wrong password is not what the refusal names).
	reserved, err := hex.DecodeString(reservedKindKeystore)
	if err != nil {
		t.Fatal(err)
	}
	refused("another kind", "UnsupportedPayload", reserved, "password", AccountOptions{}, 65536)
	above, err := s.EncryptKeystore(ctx, []byte(phrase), []byte("password"), KeystoreParams{MemoryKib: 20480, Iterations: 2, Parallelism: 1})
	if err != nil {
		t.Fatal(err)
	}
	refused("ceiling", "ParamsOutOfRange", above, "password", AccountOptions{}, 19456)
	refused("account", "InvalidPath", stored, "wrong password", AccountOptions{Account: 1 << 31}, 65536)
	refused("index", "InvalidPath", stored, "wrong password", AccountOptions{Index: 1 << 31}, 65536)
	// No refusal took an account: the next key handle follows the last one made.
	last, err := s.IDAccountFromKeystore(ctx, chain, stored, []byte("keystore password"), options, 65536)
	if err != nil || last.handle != other.handle+1 {
		t.Fatal("a refusal took a key handle:", other.handle, last, err)
	}
	t.Cleanup(func() { _ = last.Release(ctx) })
	// The key signs through the module, and is gone once released.
	message := []byte("a message for the keystore account")
	signature, err := opened.SignMessage(ctx, chain, message)
	if err != nil || signature.PublicKey != opened.PublicKey {
		t.Fatal(signature, err)
	}
	if ok, err := chain.VerifyMessage(ctx, message, signature); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if err = opened.Release(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = opened.SignMessage(ctx, chain, message); errorCode(err) != "KeyReleased" {
		t.Fatal("released account signed:", err)
	}
}

// TestIDAccountFromKeystoreAfterPasswordChanges opens the keystores a password change and a
// re-encryption make with the new password, and not with the old one.
func TestIDAccountFromKeystoreAfterPasswordChanges(t *testing.T) {
	s := testSDK(t)
	ctx := context.Background()
	chain := testChain(t, s)
	params := KeystoreParams{MemoryKib: 19456, Iterations: 3, Parallelism: 1}
	stored, err := s.EncryptKeystore(ctx, []byte(phrase), []byte("keystore password"), KeystoreParams{MemoryKib: 19456, Iterations: 2, Parallelism: 1})
	if err != nil {
		t.Fatal(err)
	}
	direct, err := s.IDAccountFromPhrase(ctx, chain, phrase, AccountOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = direct.Release(ctx) })
	// open wants the account of the phrase with `password`, or the refusal `code` when it is not "".
	open := func(name string, keystore []byte, password, code string) {
		t.Helper()
		account, err := s.IDAccountFromKeystore(ctx, chain, keystore, []byte(password), AccountOptions{}, 65536)
		if code != "" {
			if account != nil || errorCode(err) != code {
				t.Fatalf("%s: want %s, got %v", name, code, err)
			}
			return
		}
		if err != nil {
			t.Fatal(name, err)
		}
		t.Cleanup(func() { _ = account.Release(ctx) })
		if account.Address != direct.Address || account.PublicKey != direct.PublicKey || account.Path != direct.Path {
			t.Fatalf("%s: opened another account", name)
		}
	}
	changed, err := s.ChangeKeystorePassword(ctx, stored, []byte("keystore password"), []byte("new password"), params, 65536)
	if err != nil {
		t.Fatal(err)
	}
	open("changed, new password", changed, "new password", "")
	open("changed, old password", changed, "keystore password", "WrongPasswordOrCorrupt")
	again, err := s.ReencryptKeystore(ctx, changed, []byte("new password"), params, 65536)
	if err != nil {
		t.Fatal(err)
	}
	open("re-encrypted, new password", again, "new password", "")
	open("re-encrypted, old password", again, "keystore password", "WrongPasswordOrCorrupt")
}

// probePhrase is the 24-word phrase of the 32 bytes of sha256("a keystore entropy probe"), written
// out so that the test can look for the entropy it holds.
const probePhrase = "plastic smoke suit upset whale genre glare sort average pet dinner manual lizard spare flip bonus deny miss volcano present weapon surge margin deputy"

// accountSeed is what the module derives, worked out with the standard library: the BIP39 seed of
// the phrase and the 32-byte seed of the account at m/44'/coin'/account'/0'/index' (the master
// node is HMAC-SHA512 keyed with "ML-DSA-65 seed", and each step is hardened).
func accountSeed(t *testing.T, phrase, passphrase string, coin, account, index uint32) (bip39Seed, seed []byte) {
	t.Helper()
	bip39Seed, err := pbkdf2.Key(sha512.New, phrase, []byte("mnemonic"+passphrase), 2048, 64)
	if err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha512.New, []byte("ML-DSA-65 seed"))
	mac.Write(bip39Seed)
	node := mac.Sum(nil)
	for _, step := range []uint32{44, coin, account, 0, index} {
		mac = hmac.New(sha512.New, node[32:])
		mac.Write([]byte{0})
		mac.Write(node[:32])
		mac.Write(binary.BigEndian.AppendUint32(nil, step|1<<31))
		node = mac.Sum(nil)
	}
	return bip39Seed, node[:32]
}

// openKeystoreByHand sends one idKeyKeystore request through the module's exports, in the order
// call() uses (alloc, write, call, read, clear, wipe the stack), and looks for the password and the
// passphrase, as hex, in the module's memory once the request is written and before the module
// runs. That is the control of the search used below: it shows that the search can see the two
// secrets whose absence is asserted afterwards. The key the request made is released.
func openKeystoreByHand(t *testing.T, s *SDK, chain *IDChain, stored []byte, password, passphrase string, options AccountOptions) {
	t.Helper()
	ctx := context.Background()
	request, err := json.Marshal(map[string]any{
		"op": "idKeyKeystore", "profile": chain.profile, "hrp": chain.Hrp, "keystore": hex.EncodeToString(stored),
		"password": hex.EncodeToString([]byte(password)), "account": options.Account, "index": options.Index,
		"passphraseHex": hex.EncodeToString([]byte(passphrase)), "maxMemoryKib": uint32(65536),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(request)
	p, err := s.module.ExportedFunction("sdk_alloc").Call(ctx, uint64(len(request)))
	if err != nil || len(p) != 1 || p[0] == 0 || !s.module.Memory().Write(uint32(p[0]), request) {
		t.Fatal("input allocation failed", err)
	}
	memory, ok := s.module.Memory().Read(0, s.module.Memory().Size())
	if !ok {
		t.Fatal("no memory")
	}
	for name, value := range map[string]string{"password": password, "passphrase": passphrase} {
		if !bytes.Contains(memory, []byte(hex.EncodeToString([]byte(value)))) {
			t.Fatalf("the %s was not found in a request the module has not read: the search cannot see it", name)
		}
	}
	result, err := s.module.ExportedFunction("sdk_call").Call(ctx)
	if err != nil || len(result) != 1 {
		t.Fatal("call failed", err)
	}
	response, ok := s.module.Memory().Read(uint32(result[0]>>32), uint32(result[0]))
	if !ok {
		t.Fatal("no response")
	}
	var envelope struct {
		Result struct {
			Handle uint32 `json:"handle"`
		} `json:"result"`
		Error *Error `json:"error"`
	}
	if err = json.Unmarshal(response, &envelope); err != nil || envelope.Error != nil {
		t.Fatal("the request was refused:", err, envelope.Error)
	}
	_, _ = s.module.ExportedFunction("sdk_clear").Call(ctx)
	_, _ = s.module.ExportedFunction("sdk_wipe_stack").Call(ctx)
	if err = s.call(ctx, "idKeyRelease", map[string]any{"key": envelope.Result.Handle}, nil); err != nil {
		t.Fatal(err)
	}
}

// After a keystore is opened to an account and the account is released, the module's memory holds
// no copy of the phrase, its entropy, the password, the passphrase, the BIP39 seed or the account's
// seed. While the account is live the seed is there, which shows that the search can see it, and a
// request driven by hand shows that it can see the password and the passphrase before the module
// has read them. A wrong password, too, leaves no copy of itself.
//
// This test looks at what remains once the account is released. Copies made and freed during the
// call (an unwiped password buffer, an unwiped entropy) are reused at once by later allocations of
// the same call, so they are not what this scan finds: they are checked by the module's own memory
// test (crates/iceroot-sdk-ffi/tests/memory.rs in the Rust tree), which looks at every block as
// it is freed and which TestSharedVectorRunners runs as its seventh vector runner when
// SDK_VECTOR_MODULES is set.
func TestKeystoreAccountLeavesNoPhraseOrSeed(t *testing.T) {
	s := testSDK(t)
	ctx := context.Background()
	chain := testChain(t, s)
	entropy := sha256.Sum256([]byte("a keystore entropy probe"))
	password := "a keystore password that must not stay in module memory"
	passphrase := "a bip39 passphrase that must not stay either"
	stored, err := s.EncryptKeystore(ctx, []byte(probePhrase), []byte(password), KeystoreParams{MemoryKib: 19456, Iterations: 2, Parallelism: 1})
	if err != nil {
		t.Fatal(err)
	}
	bip39Seed, seed := accountSeed(t, probePhrase, passphrase, 1, 0, 2)
	openKeystoreByHand(t, s, chain, stored, password, passphrase, AccountOptions{Index: 2})
	a, err := s.IDAccountFromKeystore(ctx, chain, stored, []byte(password), AccountOptions{Index: 2, Passphrase: passphrase}, 65536)
	if err != nil {
		t.Fatal(err)
	}
	memory, ok := s.module.Memory().Read(0, s.module.Memory().Size())
	if !ok {
		t.Fatal("no memory")
	}
	if !bytes.Contains(memory, seed) {
		t.Fatal("the live account's seed was not found: the search cannot see it")
	}
	if err = a.Release(ctx); err != nil {
		t.Fatal(err)
	}
	// absent fails when memory holds value, raw or as hex.
	absent := func(name string, value []byte) {
		t.Helper()
		memory, ok := s.module.Memory().Read(0, s.module.Memory().Size())
		if !ok {
			t.Fatal("no memory")
		}
		for _, needle := range []struct {
			form  string
			value []byte
		}{{"raw", value}, {"hex", []byte(hex.EncodeToString(value))}} {
			if bytes.Contains(memory, needle.value) {
				t.Fatalf("the %s remained in module memory (%s)", name, needle.form)
			}
		}
	}
	for _, secret := range []struct {
		name  string
		value []byte
	}{
		{"phrase", []byte(probePhrase)}, {"entropy", entropy[:]}, {"password", []byte(password)}, {"passphrase", []byte(passphrase)},
		{"BIP39 seed", bip39Seed}, {"account seed", seed},
	} {
		absent(secret.name+" after the account was released", secret.value)
	}
	// A wrong password is refused without an account and leaves no copy of itself.
	wrong := []byte("a wrong password that must not stay in module memory")
	given := append([]byte(nil), wrong...)
	if refused, err := s.IDAccountFromKeystore(ctx, chain, stored, given, AccountOptions{Index: 2, Passphrase: passphrase}, 65536); refused != nil || errorCode(err) != "WrongPasswordOrCorrupt" {
		t.Fatalf("want WrongPasswordOrCorrupt, got %v", err)
	}
	absent("refused password", wrong)
	absent("passphrase after a refusal", []byte(passphrase))
}

// A slice holds zeros after a call, whatever the outcome. Given to a second call it is refused: it
// is not taken as a password, nor as the seed of a key that everybody can make.
func TestASliceThatAnEarlierCallHasWiped(t *testing.T) {
	ctx := t.Context()
	s := testSDK(t)
	chain := testChain(t, s)
	ended, cancel := context.WithCancel(ctx)
	cancel()
	params := KeystoreParams{MemoryKib: 19456, Iterations: 2, Parallelism: 1}
	wiped := func(what, code string, err error) {
		t.Helper()
		var e *Error
		if !errors.As(err, &e) || e.Code != code || !strings.Contains(string(e.Details), `"wiped"`) {
			t.Errorf("%s with a wiped slice: %v, want %s", what, err, code)
		}
	}
	// The first call may have worked, or it may never have reached the module.
	for _, first := range []context.Context{ctx, ended} {
		seed := bytes.Repeat([]byte{7}, 32)
		if account, err := s.IDAccountFromSeed(first, chain, seed); err == nil {
			defer account.Release(ctx)
		}
		_, err := s.IDAccountFromSeed(ctx, chain, seed)
		wiped("IDAccountFromSeed", "InvalidSeed", err)

		password := []byte("right password")
		_, _ = s.EncryptKeystore(first, []byte(phrase), password, params)
		_, err = s.EncryptKeystore(ctx, []byte(phrase), password, params)
		wiped("EncryptKeystore", "InvalidPassword", err)
	}
	stored, err := s.EncryptKeystore(ctx, []byte(phrase), []byte("right password"), params)
	if err != nil {
		t.Fatal(err)
	}
	newPassword := []byte("new password")
	if _, err = s.ChangeKeystorePassword(ctx, stored, []byte("wrong password"), newPassword, params, 65536); errorCode(err) != "WrongPasswordOrCorrupt" {
		t.Fatal(err)
	}
	_, err = s.ChangeKeystorePassword(ctx, stored, []byte("right password"), newPassword, params, 65536)
	wiped("ChangeKeystorePassword", "InvalidPassword", err)
	_, err = s.ReencryptKeystore(ctx, stored, newPassword, params, 65536)
	wiped("ReencryptKeystore", "InvalidPassword", err)
}
