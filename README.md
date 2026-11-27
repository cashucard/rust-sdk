# Cashu Card for Rust

A wallet or point of sale can use this crate to accept payments from Cashu Card 3.1 and 3.0 over NFC. The default build includes the card reader, mint client, payment journal and receiver. The optional tap protocol handles payments between phones.

## Install

```toml
[dependencies]
cashucard = { git = "https://github.com/cashucard/rust-sdk", tag = "v0.6.0" }
```

Commit your application's Cargo.lock to keep its resolved revision. To build the library and run its unit tests, use `cargo test --locked`. Run `cargo doc --no-deps --open` for the full API.

## Integrate a merchant wallet

1. Supply the platform's NFC transport, durable journal, generation counter and payout destination to the library. Give each journal a single active owner. Store its generation counter separately.
2. Open a sale with a stable ID and price. Call the sale's card method for an NFC customer or its eCash method for a customer paying from a phone. Present the amount, fees and change terms before asking the holder to approve.
3. Call `settle` on launch, after a payment and when connectivity returns. Apply each payout once and acknowledge it after durable storage. Preserve outstanding card change across restarts.
4. Use the mint's verified keys and proof status when deciding how much can be spent. Show a pending receipt while the outcome is uncertain. Keep PINs and bearer proofs out of logs.

Use `--no-default-features` for the offer payload alone, `--features tap --no-default-features` for phone taps, and `--features bindgen` for the Swift and Kotlin binding generator. The Card 3.1 command reference and integration materials are available on the [developer site](https://cashucard.org/developers).

## License

MIT. Developed by Cashu Card contributors including getfoxy and Island Bitcoin. The full terms are in [LICENSE](LICENSE).
