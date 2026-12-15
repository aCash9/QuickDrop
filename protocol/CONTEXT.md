# Shared protocol

This directory owns the eventual wire contract for discovery, pairing, and transfers. The behavior below is a design proposal. Service identifiers, credential formats, endpoints, payloads, and error codes still need a versioned specification and test fixtures.

## Discovery and trust

Discovery supplies a peer's current address. Pairing uses a short-lived QR code to bootstrap identity verification and can also supply a directly reachable address when discovery fails. Both sides remember the verified identities, authenticate future connections against them, and can revoke trust. See [receiving behavior](../docs/product.md#pairing-and-receiving) for user consent and [local connectivity](../docs/architecture.md#local-connectivity) for platform APIs.

## Transfer lifecycle

The sender offers file names, count, and sizes when known. The receiver applies its acceptance policy and checks available storage before accepting. The sender streams original bytes over HTTPS. The receiver stages partial files, verifies integrity, handles duplicate names without overwriting, and confirms completion after saving. Cancellation or a failed transfer cleans up incomplete files. Multi-file transfers preserve any files already saved if another file fails.
