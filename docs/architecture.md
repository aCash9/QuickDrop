# Architecture

This is the proposed architecture. See [status](status.md) for verified implementation.

## Native apps

- [macOS](../apps/macos/) uses Swift and SwiftUI. Its menu bar process hosts discovery and receiving while the drop window is closed. Launch at login is opt-in.
- [Android](../apps/android/) uses Kotlin and Jetpack Compose. It opens from the system share sheet and reads shared files through the access granted by the sender app. The baseline receiver is the Receive screen. Prototype background listening with an opt-in foreground service and an ongoing notification, subject to platform behavior and device checks.

Both apps implement the same [protocol](../protocol/CONTEXT.md) and are intended to build independently.

## Local connectivity

Use Bonjour on macOS and Network Service Discovery on Android for discovery, with versioned HTTPS for transfers. Request local network access where required and explain how to recover when permission is denied. Rediscover peers after a network or address change and authenticate against their saved identities.

Home Wi-Fi and a phone hotspot are planned network paths when device-to-device traffic is allowed. The pairing QR provides an address when multicast discovery fails. Direct reachability remains required. See the [protocol](../protocol/CONTEXT.md#discovery-and-trust) for trust rules and [status](status.md#verification) for test coverage.

References for platform behavior are available in [Android local network guidance](https://developer.android.com/privacy-and-security/local-network-permission), [Android foreground service restrictions](https://developer.android.com/develop/background-work/services/fgs/restrictions-bg-start), and [Apple's local network privacy technote](https://developer.apple.com/documentation/technotes/tn3179-understanding-local-network-privacy).
