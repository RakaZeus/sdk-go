# Changelog

## Unreleased

- Block and transaction reads support negotiated history v1. Sealing is not active on any network.
- `IDNodeTransaction.Metadata.Size` is an optional `*int`. Check for nil when the original signed length is unknown. The length of a decoded signed transaction remains available as `IDTransactionSummary.Length`.
- `NodeActivity` reads sealed transaction bodies and operations. `DecodeNodeTransaction` and `VerifyNodeTransaction` return `SealedTransaction` when the witness is no longer stored.
