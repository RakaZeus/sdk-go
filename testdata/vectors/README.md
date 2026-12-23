# Wallet operation vectors

The records are from Rust SDK revision `be1e602`, which mirrors Heartwood Core
`385778a9`, and from the same core revision.

- `I02-transactions.jsonl` contains unedited `tx_encode` records from
  `vectors/heartwood/id/I02.jsonl` in the Rust SDK.
- `I03-name-authorization.jsonl` contains all four `name_transfer_signing_message` records
  from `vectors/heartwood/id/I03.jsonl` in the Rust SDK.
- `asset-transfer.json` is record `ac-rules:100` from
  `vectors/ac-signed/ac-rules.jsonl` in the core. `ac-keys.json` is the key catalog from the
  same directory.
- `ac-assets.jsonl` and `ac-signed-assets.jsonl` are `vectors/heartwood/ac/assets.jsonl` and
  `vectors/heartwood/ac-signed/assets.jsonl` of the Rust SDK, unedited (synthetic accounts, and real
  accounts whose key is derived from `SHA-256("heartwood ac vector seed/account/<label>")`), at sdk-rust
  revision `6b2eb66a21e5d42a1e80cd6e9526d9ff79b35b29` (the embedded module's revision is recorded in `internal/wasm/SOURCE`).
- `I02-key-operations.jsonl` is the `tx_encode` records of `vectors/heartwood/id/I02.jsonl` of the same revision
  for SECOND_KEY_REGISTER, KEY_ROTATE, MULTISIG_REGISTER, SHARE_DECLARE, VALIDATOR_REGISTER, VALIDATOR_UPDATE
  and VALIDATOR_RESIGN, outside the genesis block, unedited.
