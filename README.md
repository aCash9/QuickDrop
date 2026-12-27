# QuickDrop

[![License GPLv3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)

**Love your Mac? Prefer Android?** Send a screenshot from your phone straight to your Mac’s Downloads folder, or send a PDF back from the menu bar. You can also [sync copied text and images](#sync-your-clipboard) between your phone and Mac. QuickDrop works over local Wi-Fi without an account or cloud relay.

[**Download Android APK**](https://github.com/aCash9/QuickDrop/releases/download/v1.1.0/QuickDrop-1.1.0.apk) · [**Download Mac ZIP**](https://github.com/aCash9/QuickDrop/releases/download/v1.1.0/QuickDrop-Community.zip) · [**Set up iPhone**](#iphone) · [Watch the 23-second demo](media/QuickDrop.mp4)

![QuickDrop on Android beside a MacBook receiving a screenshot](media/quickdrop.png)

## Install

Choose a download for each device from [QuickDrop v1.1.0](https://github.com/aCash9/QuickDrop/releases/tag/v1.1.0). Both devices need QuickDrop. It uses its own protocol and cannot send directly to AirDrop or Quick Share.

| Device | Minimum version | Get started | Receiving |
| --- | --- | --- | --- |
| Android | Android 8.0 | [Install the APK](#android) | In the background while the sharing service is active |
| Mac | macOS 14, Intel or Apple silicon | [Open the community ZIP](#mac-community-edition) | From the menu bar while QuickDrop is running |
| iPhone | iOS 17 | [Build from source with Xcode](#iphone) | Keep QuickDrop open and the phone unlocked |

### Android

Open the [APK](https://github.com/aCash9/QuickDrop/releases/download/v1.1.0/QuickDrop-1.1.0.apk) on your phone. If prompted, [allow installation from your browser or file manager](https://support.google.com/android/answer/9457058), then tap **Install**. You can turn that permission off afterward. Open QuickDrop and allow notifications to see incoming requests.

### Mac community edition

Unzip the [Mac download](https://github.com/aCash9/QuickDrop/releases/download/v1.1.0/QuickDrop-Community.zip), move **QuickDrop** to **Applications** and open it. Look for the arrows in the menu bar. Allow local network and Downloads access when prompted. No Xcode or Apple developer account is required.

The community app is ad hoc signed and unnotarized. If macOS blocks it, [verify the download](#verify-downloads) and review [Apple’s guidance](https://support.apple.com/en-us/102445). Only if you trust the app, use **System Settings → Privacy & Security → Open Anyway** after the launch attempt.

## Send your first file

1. Connect both devices to the same Wi-Fi and open QuickDrop on each.
2. Select the nearby device and choose **Pair**. Compare the codes on both screens. Confirm only if they match.
3. Choose one or more files, check the destination and send. On Android you can also use **Share → QuickDrop** from another app.
4. Review the request on the other device and accept it. Find your files in **Downloads** on Android and Mac, or **Files → On My iPhone → QuickDrop** on iPhone.

QuickDrop remembers verified devices. Each batch still needs approval. Each file can be up to **1 GiB**. A verified transfer can include up to **10,000 files** totaling **10 GiB** (about 10.74 GB). If the selection exceeds that total, send it in smaller groups.

![Android, Mac and iPhone showing the QuickDrop interface](media/devices.png)

*The illustrated demo shows file sharing and Clipboard Sync using a physical Android phone, an iPhone simulator and native Mac panels with sample data.*

In the Mac development build, select **Minimize** during a transfer to show compact progress. Select the progress strip to reopen the transfer details. In the Android development build, open **Paired devices** and tap the red trash icon beside a device to review and confirm removal.

## Sync your clipboard

Requires QuickDrop 1.1.0 or later on both devices.

1. Pair a Mac with an iPhone or Android phone. On both devices, open **Options → Paired devices** (in 1.2.0, tap **•••** directly) and turn on **Clipboard Sync** for the other device. A phone syncs with one Mac at a time.
2. Leave QuickDrop running in the Mac menu bar. Copy text or an image on either device while both are on the same network.
3. On Android, tap **Sync clipboard** in the QuickDrop notification or Quick Settings. A small window briefly takes focus, syncs once and closes. You can also open QuickDrop on Android or iPhone to sync.
4. Paste on the other device. If you copy several items before opening the phone app, QuickDrop syncs the latest item if it’s text or an image. It replaces the destination clipboard automatically.

To add the Android shortcut, edit Quick Settings and drag **Sync clipboard** into your active tiles. The notification action requires notifications and sharing to be enabled. Both shortcuts use the Mac selected in **Paired devices**. If both devices have a new supported copy, the phone’s copy wins. You don’t need to open the Mac menu.

QuickDrop keeps no clipboard history. Copies made before enabling sync are skipped. Clipboard images may be resized to fit 2,048 pixels per side, and the encoded text or image must fit within 2 MiB. iPhone may ask for permission to read text or images copied in another app. Android needs QuickDrop to have focus. Pause sharing or turn off **Clipboard Sync** on either device to stop it.

## Privacy and pairing

- Nearby discovery finds devices on the local network. A QR code can help locate a device if discovery misses it. Always check the pairing codes.
- Verified transfers use TLS to encrypt files in transit. If a device’s identity changes, confirm why before pairing again. To remove trust, open **Paired devices** in QuickDrop’s options and forget the device.
- **Legacy sharing** uses an unverified sender and hides file details before approval. Prefer verified pairing.

## Troubleshooting

### If a device is missing

- Refresh the nearby list. Check that the Wi-Fi network allows devices to reach each other. To locate a Mac, choose **Show QR Code** on the Mac and scan it in QuickDrop on your phone.
- On iPhone, unlock the phone, reopen QuickDrop and enable **Available nearby** (in 1.2.0, tap **Resume sharing** if paused). Switching apps pauses receiving.
- On Android, reopen QuickDrop after a restart. On Mac, quit any second copy of QuickDrop.

**Interrupted transfer?** Check which files arrived before resending the missing ones.

## Verify downloads

<details>
<summary>Compare the APK or ZIP with the published SHA-256 checksum</summary>

Save [SHA256SUMS](https://github.com/aCash9/QuickDrop/releases/download/v1.1.0/SHA256SUMS) alongside your download. In Terminal on a Mac, open that folder and run the command for the file you downloaded.

```sh
shasum -a 256 QuickDrop-1.1.0.apk
shasum -a 256 QuickDrop-Community.zip
```

Compare the full result with the matching entry in **SHA256SUMS** from the trusted release. If they differ, do not install the file.

</details>

## iPhone

QuickDrop for iPhone is available as source only. You need a Mac, Xcode, an Apple Account and a physical iPhone. A free Personal Team works for testing on your own devices. Expect to sign again after seven days. See [Apple’s membership comparison](https://developer.apple.com/support/compare-memberships/).

<details>
<summary>Install QuickDrop on your iPhone with a Personal Team</summary>

1. Install Xcode, launch it once and finish installing the iOS platform tools. In **Xcode → Settings → Accounts**, sign in with your Apple Account.
2. Clone the whole repository. The iPhone target also compiles files in the Mac folder.

   ```sh
   git clone --branch v1.1.0 https://github.com/aCash9/QuickDrop.git
   cd QuickDrop
   open apps/ios/QuickDrop.xcodeproj
   ```

3. Select the blue **QuickDrop** project, then **Targets → QuickDrop → Signing & Capabilities**. Enable **Automatically manage signing**. Select your **Personal Team** and set a unique bundle identifier such as `com.yourname.quickdrop.ios`. Keep the same identifier and team for future builds.
4. Connect your unlocked iPhone by USB. Trust the Mac if prompted. Select your phone next to the QuickDrop scheme. If requested, enable **Settings → Privacy & Security → Developer Mode** on the phone, restart and confirm.
5. Press **⌘R**. If iOS asks you to trust the developer, open **Settings → General → VPN & Device Management** and verify your own account. Open QuickDrop and allow local network access.
6. If Xcode reports that an identifier is unavailable, choose a unique suffix. For an expired profile, reconnect the phone and run again with the same team. Avoid deleting the app to troubleshoot signing because this can remove local files.

Use a physical iPhone alongside the Mac receiver. Simulator shares the Mac’s network ports, including QuickDrop’s TCP port 8765.

</details>

## Build from source

The Android app uses Kotlin and Jetpack Compose. The iPhone and Mac apps use SwiftUI and share transfer and pairing code in [apps/macos/QuickDrop](apps/macos/QuickDrop). The [protocol fixtures](protocol/fixtures) cover shared behavior. Clone the full repository to build the published version.

```sh
git clone --branch v1.1.0 https://github.com/aCash9/QuickDrop.git
cd QuickDrop
```

For development, omit `--branch v1.1.0` to use the default branch. See the [contributor guide](AGENTS.md) before changing shared code.

<details>
<summary>Android developer build</summary>

Open [apps/android](apps/android) in Android Studio with JDK 21 and Android SDK 37. Run the app or use `./gradlew :app:assembleDebug` from `apps/android`.

</details>

<details>
<summary>Build the Mac app with your own team</summary>

Use this route for the Data Protection Keychain. You need macOS 14 or later and Xcode. Quit the community app first. Sign in under **Xcode → Settings → Accounts**, then run these commands from the repository root.

```sh
sh apps/macos/setup-receiver.sh
open apps/macos/QuickDrop.xcodeproj
```

1. Select **Targets → QuickDrop → Signing & Capabilities**. Use automatic signing and select your team. Choose your own unique identifier such as `com.yourname.quickdrop.mac`.
2. Keep the Keychain access group enabled. Xcode must provision it for your team. If provisioning fails, check the team and identifier or use the community ZIP. Leave the entitlement intact.
3. Select **My Mac** and press **⌘R**. Open the menu bar icon, grant local network and Downloads access when prompted, then pair with your phone. Keep the same team and identifier for updates.

</details>

<details>
<summary>Build the community Mac ZIP and compare Keychain options</summary>

The community edition requires no Apple developer account. Each Mac stores its own pairing key in the login Keychain. Your development build uses the Data Protection Keychain with a team-provisioned access group. Switching editions requires pairing again.

Run `sh apps/macos/build-community.sh` from the repository root with Xcode installed. The ZIP and SHA-256 checksum are in `apps/macos/build/community/`. This build uses ad hoc signing. It is unnotarized and macOS may block launch. A checksum verifies file integrity only when acquired from a trusted source.

Quit the other QuickDrop build before launch because both use port 8765. The community app generates its TLS identity on first start. It has its own preferences, signing identity and recovery records. A changed executable may prompt for Keychain access after updates. Run `sh apps/macos/Tests/run-community.sh` to test identity reuse across local rebuilds using a disposable entry.

</details>

<details>
<summary>Ask a coding agent for setup help</summary>

> Read AGENTS.md and README.md. Check Xcode and my connected devices. Help me build QuickDrop for my chosen Apple device using automatic signing. Ask which team and unique bundle identifier to use. Keep signing edits local. Show me any account, trust or Developer Mode prompts I need to handle. Verify the build and wait for my approval before replacing an installed app.

</details>

## Run checks

<details>
<summary>Protocol, Android and Mac regression commands</summary>

From the repository root, run the shared protocol tests and platform checks as applicable.

```sh
python3 -m unittest discover -s protocol/tests -v
(cd apps/android && ./gradlew :app:baselineRegression :app:trustRegression :app:consentRegression :app:outgoingRegression)
sh apps/macos/Tests/run-baseline.sh
sh apps/macos/Tests/run-trust.sh
sh apps/macos/Tests/run-consent.sh
sh apps/macos/Tests/run-lifecycle.sh
```

On macOS 15 or later, the consent suite also runs a local TLS receiver on a temporary loopback port with a disposable certificate. It checks that failed discovery connections and an idle handshake release capacity, then verifies a paired transfer and its saved receipt. On Mac, the suite also sends a two-chunk file over pinned HTTPS and checks its receipt page. Set `QUICKDROP_LARGE_TEST=1` to test a file 43 bytes over 1 GiB instead. Allow at least 15 seconds for the timeout test and additional time and disk space for the larger file.

Verify discovery, pairing and transfers on real devices before releasing. Leave QuickDrop open on an unlocked iPhone for at least five minutes with Mac and Android discovery active, then check that both peers can still send to it.

</details>

## Roadmap

### 1.2.0 · Bug fixes

- Use Pause or Resume in the header. The three-dot button opens paired devices directly. On Mac, use the QR icon to display a pairing code.
- Review the recipient and send from the top of the selection. Expand the file count to inspect names. Oversized selections explain which limit applies.
- Keep the Apple receiver available after repeated discovery checks. Try other advertised addresses when the first route fails.
- Identify nearby iPhones with a phone icon on Android, keep Android progress visible between files and summarize unconfirmed files on iPhone.

### 1.3.0 · Larger transfers

Starting in 1.3.0, Mac and Android can negotiate [resumable transfers](protocol/tests/test_streaming_contract.py). The sender checks each signed 1 MiB chunk acknowledgment and confirms delivery with a saved receipt. Older peers and iPhone keep their existing limits.

<details>
<summary>Test resumable transfers between Mac and Android</summary>

Install 1.3.0 on both Mac and Android. Pair the devices, then use the verified send flow. Both receivers must advertise `stream-offset-v1` for testing in both directions.

This version reads each source first to record its size and SHA-256 digest. Choose files that can be reopened. The protocol allows up to 64 GiB per file and 128 GiB per batch, subject to free space and session expiry. Android may need space for both the staged file and the Downloads copy.

During a transfer, both devices show progress. Choose **Minimize** to keep it running and use the transfer arrows or progress strip to reopen it. On Mac, click the menu bar icon again to hide the panel while the transfer continues. The receiver counts committed chunks and waits for the save to finish before showing completion.

In these builds, expand the file summary to inspect names and sizes. Open **••• → Paired devices** and use the menu beside a device to forget it. On Android, swipe down or use Back to dismiss the sheet.

After a connection loss, retry the same transfer and accept the new request. On Mac, **Retry previous transfer** appears beside the verified device when it’s nearby. Stopping a transfer explicitly removes that retry option. QuickDrop checks saved receipts first and verifies the staged prefix against the source before sending the remaining bytes. When Android or Mac receives a cancellation from the sender during a resumable transfer, it shows **Transfer cancelled**. Explicit cancellation can clear unfinished staging. Check Downloads before starting a separate transfer if the final outcome is uncertain.

Before release, test files larger than 1 GiB, a 12 GB batch, interrupted transfers, cancellation, low storage and duplicate prevention on physical devices. Single-pass sources of unknown length and iPhone streaming remain future work.

</details>

## License

Copyright © 2026 Akash Srivastava.

QuickDrop is licensed under the [GNU General Public License, version 3 only](LICENSE) (`GPL-3.0-only`). You may use, modify and distribute QuickDrop under those terms. QuickDrop comes without warranty.

Third-party components retain their own licenses. The Android app uses Google Code Scanner under the [ML Kit Terms of Service](https://developers.google.com/ml-kit/terms).
