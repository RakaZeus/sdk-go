# Development

The embedded WebAssembly module is built from the `sdk-rust` revision named in
`internal/wasm/SOURCE`. Its checksum is in `internal/wasm/SHA256SUMS`.
Check out that revision of [sdk-rust](https://github.com/iceroot-network/sdk-rust/tree/prod)
beside this repository, or set `SDK_RUST_DIR` to its checkout.

## Rebuild the embedded module

Use the Rust checkout's pinned Rust 1.98.0 toolchain and lockfile, plus clang and llvm-ar
with WebAssembly support, and the WASI C headers (the `wasi-libc` package on Debian and Ubuntu).
CI uses clang 16 and llvm-ar 16 for the artifact rebuild.
Go applications can still build with `CGO_ENABLED=0`.

```sh
rustup target add wasm32-wasip1
CC_wasm32_wasip1=clang-16 AR_wasm32_wasip1=llvm-ar-16 scripts/build-wasm.sh
```

The script optimizes for size, enables LTO, strips symbols and remaps source paths.
It builds from the checked-out commit in a scratch directory under `.build` and applies the
transaction dispatch in `internal/wasm` to the copy. It updates the module, checksum and
source revision. The production module builds without test features. Build outputs and
deterministic test artifacts stay under `.build`.

## Checks

```sh
CGO_ENABLED=0 go test ./...
go vet ./...
scripts/test-vectors.sh
scripts/test-cross-language.sh
python3 scripts/notice.py --check
```

Go tests cover the embedded module, the chain's keys, messages and sign-in, memory erasure,
keystores, the vote library, the transport and the custodian example. The tests that need
artifacts built from the Rust checkout skip with a reason when their environment is not set:
`TestDifferential` and `TestTypeScriptParity` (`SDK_NATIVE_JSON`, `SDK_TEST_WASM`, and for the
second `SDK_TYPESCRIPT_DIR`) and `TestSharedVectorRunners` (`SDK_VECTOR_MODULES` and
`SDK_RUST_DIR`). A skipped test is not a pass: run the scripts below.

The finality tests (`finality_test.go`) answer from `testdata/v2`: byte for byte copies of the recorded and
hand-written answers of the Rust client (`crates/iceroot-sdk-api/tests/fixtures/v2` of sdk-rust, same file
names), with a local relay and no network. They run on the embedded module, so rebuild it first when the
Rust revision moved. The wallet drafts also replay the frozen transaction and name signatures
in [testdata/vectors](../testdata/vectors/README.md): `ac_vectors_test.go` rebuilds the asset group's
operations (assets, authorities, exit, time locks, hash locks, swaps) from Heartwood Core's vectors, with
synthetic keys by the record's id and with real keys by the signed bytes; `keyops_vectors_test.go` rebuilds the key
and validator operations of the Rust SDK's I02 vectors. `all_types_test.go`, `key_flows_test.go`, `relay_test.go`
and `history_test.go` build every user transaction type on the public testnet's rules and fees
(`testdata/v2/network-configuration.testnet.answer.json`, `network-fees.testnet.answer.json`, the relay's
own answers), sign it with real keys, verify, decode and write the history row. Signatures and
proofs of possession are hedged, so those tests compare ids of the unsigned bytes and verify
signatures rather than compare signed bytes, except where the vectors are replayed with zero
randomness.

The [history v1 fixtures](../testdata/v2/sealed-v1/) are a byte-for-byte copy of the
[Core responses](https://github.com/iceroot-network/heartwood-core/tree/f41393038ce1aaa5bf06aeed356a1814aa1f1cc0/vectors/sealed-v1).
Run `(cd testdata/v2/sealed-v1 && sha256sum -c SHA256SUMS)` to verify the copy.
The differential check compares the native and WebAssembly finality requests and
transitions for a sealed transaction. The TypeScript check compares activity,
witness fields and optional sizes for a sealed send and the mixed search page.

The module's transaction dispatch is `internal/wasm/id_transactions.rs` and its patch to the Rust
revision, `internal/wasm/transactions.patch`; the patch also adds the `iceroot-sdk-id` dependency
to the FFI crate (and `Cargo.lock`) for the asset release's rules.

The vector script compiles the Rust vector runners for `wasm32-wasip1` and runs their assertions
with wazero. It includes the recovery phrase and keystore vectors, the vote selections and modes,
and the chain's vectors and builder vectors. The runners read their vector files from
`SDK_RUST_DIR` at the path they were compiled from, so build and run with the same checkout path.
The runners retain their explicit skip rules for operations outside the SDK.

The differential script compares the chain's key, phrase, sign-in and message cases, and random
vote snapshots, with native Rust. Signatures are hedged, so each side's signatures are verified by
the other instead of compared. It builds separate artifacts with test features. To include the
optional TypeScript comparison, build that repository's test distribution (`node scripts/build.mjs
--variant test`) and run:

```sh
SDK_TYPESCRIPT_DIR=../sdk-typescript scripts/test-cross-language.sh
```

## CI

The workflow `cross-language.yml` runs the differential check and the TypeScript parity check
together. It builds the TypeScript test distribution and checks out both sibling SDKs on the
pull request's target branch or the selected workflow ref. It runs on Mondays, on request,
and on pull requests into `dev` or `prod`. The run summary records the three revisions and
the test counts.
The main workflow does not run the comparison with TypeScript: it needs that built checkout.

CI is configured to test Go 1.26.8 and 1.27.1, check formatting, module checksums and the
embedded artifact checksum, and run tests and static checks. It cross-compiles for Linux arm64,
macOS arm64 and Windows amd64 without cgo.

The core job checks out the Rust revision in `internal/wasm/SOURCE`, rebuilds the module
and requires identical committed bytes. It also runs tests, vectors, differential comparisons
and notice checks. These describe the configured checks, not a record of a successful run.

See [measurements](measurements.md) for artifact size and the benchmark method.
