# Derive an address pool offline

Build the example from the repository root with `go build -o custodian ./examples/custodian`.
Set `ICEROOT_PHRASE` from a secure source and supply the network description for the intended chain.
Omit `-sign` to derive addresses only. The default deadline is three minutes.

```sh
./custodian -network network.json -first 0 -count 10000 -timeout 30m
```

A run can derive up to 10,000 addresses. On Linux amd64 with an AMD Ryzen 9 9950X3D,
Go 1.26.11 and `GOMAXPROCS=1`, this command returned 10,000 distinct addresses in
514.5 seconds with 54.3 MiB peak resident memory. It used a 24-word test phrase
and a local devnet description. The measurement excludes compilation.

For shorter runs, use the same phrase and network description for each range.
For example, use `-first 0 -count 5000` and then `-first 5000 -count 5000`, both
with `-timeout 15m`. Each result includes its first index. If a run times out,
retry that range with a longer deadline or a smaller count.
