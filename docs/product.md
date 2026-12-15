# Product

This page describes the planned user experience. See [status](status.md) for implementation and verification.

## Sharing flows

- **Android to Mac** — Select files in Photos or Files, tap Share, choose QuickDrop, and select the Mac. The menu bar app can receive while its window is closed and the Mac is awake. Files go to Downloads by default.
- **Mac to Android** — Open QuickDrop on Android and tap Receive. Drop files into QuickDrop on the Mac and select the phone. The phone shows the sender, file count, and size before acceptance.

## Pairing and receiving

Devices appear by name when reachable. On the first connection, scan the Mac's short-lived QR code to verify the pair. The same flow provides a fallback if automatic discovery fails and both devices can still reach each other. Paired devices reappear automatically when reachable, including after address changes.

Prompt before receiving by default. Offer auto-accept per trusted device, a receiving-off control, and a way to forget a device. Opening Receive is the baseline on Android. An opt-in background receive mode is an early prototype target, subject to physical device verification.

## Interface

Use a compact macOS drop window and menu bar receiver. Android has a share-target device picker and a simple Send and Receive screen. Both apps show transfer progress, cancellation, actionable errors, and a way to open completed files. Device management and receive preferences belong in Settings.

See the [architecture](architecture.md) for platform responsibilities and the [shared contract](../protocol/CONTEXT.md) for pairing and transfer behavior.
