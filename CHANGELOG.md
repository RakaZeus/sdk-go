# Changelog

## Unreleased

- A memo or an asset name that is not UTF-8 is refused with `InvalidArgument` (`details.field`) before anything is encoded. Go's JSON encoder replaced such bytes, so the text that was signed differed from the text that was passed.
- A read on a released `IDRelay` returns an error. It panicked. Releasing a relay twice does nothing the second time.
- `IDRelay.AccountLocks` reads a later page with the default limit: `Offset` without `Limit` takes 100.
- `IDRelay.DraftOptions` and `IDRelay.TimeLockWindow` read the relay's configuration on each call, so they follow a milestone that begins after the connection. This is one more request for each call.
- `LoadIDChain` answers `InvalidNetwork` when the description is not one JSON object with unique fields.
- Block and transaction reads support negotiated history v1. Sealing is not active on any network.
- `IDNodeTransaction.Metadata.Size` is an optional `*int`. Check for nil when the original signed length is unknown. The length of a decoded signed transaction remains available as `IDTransactionSummary.Length`.
- `NodeActivity` reads sealed transaction bodies and operations. `DecodeNodeTransaction` and `VerifyNodeTransaction` return `SealedTransaction` when the witness is no longer stored.
