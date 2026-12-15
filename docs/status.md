# Project status

The workspace contains the documentation and placeholder directories for both apps and the shared protocol. Both app projects, the wire specification, and build and test commands are pending.

## Implementation order

1. **Prove both transfer directions.** On a physical Mac and Android phone, share an original photo from the system share sheet and send a file back to Android in Receive mode. Prototype background receiving and reconnect early.
2. **Make repeat connections automatic.** Verify first-time pairing and automatic rediscovery after address changes. Exercise disabled receiving and denied local network permissions in the device picker.
3. **Complete the first release.** Add multi-file sharing, large-file streaming, partial cleanup, integrity checks, duplicate-name handling, notifications, and opt-in launch at login. See the [transfer lifecycle](../protocol/CONTEXT.md#transfer-lifecycle) for the shared behavior.
4. **Expand after core sharing.** Add resumable transfers and Finder sharing. Explore user-authorized Android folders and optional ADB browsing separately.

## Verification

Application builds and device checks are pending. Test both directions over home Wi-Fi and a phone hotspot where peer traffic is allowed. Check multicast discovery and QR fallback, large files, backgrounding during transfers, permission denial, reconnect after network loss, low storage, duplicate names, cancellation, and device revocation.

For Android background receiving, pair once, lock the phone, leave Wi-Fi range, return, then attempt a Mac-to-Android transfer without reopening the app. Record the phone model, Android version, network setup, and observed outcome.
