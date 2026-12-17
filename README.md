# QuickDrop

![QuickDrop on Android beside a MacBook receiving a screenshot](media/quickdrop.png)

Prefer Android and work on a Mac? Send a screenshot straight from your phone to Downloads, or send a PDF back from the Mac menu bar. QuickDrop gives you an AirDrop-like workflow over local Wi-Fi. Pair once, approve each transfer, and skip the email to yourself.

QuickDrop runs on both devices and also supports iPhone. It uses its own transfer protocol, with no account or cloud relay.

[Watch the 32-second illustrated walkthrough](media/QuickDrop.mp4) · [Install](#install) · [Send your first file](#send-your-first-file)

![Full Android, MacBook and iPhone frames showing QuickDrop](media/devices.png)

*The walkthrough uses a physical Android phone and an iPhone simulator alongside the native Mac interface with sample transfer data.*

## Install

The v1.0.0 downloads are pending publication. Once published, open [Releases](https://github.com/aCash9/QuickDrop/releases), select v1.0.0 and expand **Assets**. Android and Mac have direct downloads. iPhone requires Xcode.

### Android

1. Download `QuickDrop-1.0.0.apk` on your phone.
2. To verify the download on a Mac, run `shasum -a 256 QuickDrop-1.0.0.apk` and compare it with the APK entry in `SHA256SUMS`. Open the APK on Android. If Android asks, allow installs from your browser or file manager in Settings, then return to the installer.
3. Install and open QuickDrop. Allow notifications and nearby network permissions when prompted. You can turn off the install permission afterward.

See [Android Help](https://support.google.com/android/answer/9457058) for installation settings.

### Mac community edition

1. Download `QuickDrop-Community.zip` and `SHA256SUMS` from the release. In Terminal, from the download folder, run `shasum -a 256 QuickDrop-Community.zip` and compare the result with the checksum file.
2. Unzip the archive and move QuickDrop to Applications. Open it.
3. This ad hoc signed build is not notarized. If macOS blocks it, verify you trust the download, then open **System Settings → Privacy & Security → Open Anyway** after the launch attempt. See [Apple’s guidance](https://support.apple.com/en-us/102445).
4. Find QuickDrop in the menu bar. Allow local network access and approve legitimate Keychain prompts for its pairing identity.

The community edition uses the login Keychain. The Xcode development build uses the Data Protection Keychain with a team-provisioned access group. Quit one edition before opening the other because both use port 8765. Pair again when switching editions. Updates may prompt for Keychain access again.

### iPhone

QuickDrop for iPhone is distributed as source only. You need a Mac with Xcode, an Apple Account and an iPhone running iOS 17 or later. A free Personal Team can sign apps for your own devices. Expect to rebuild after seven days. See [Apple’s membership comparison](https://developer.apple.com/support/compare-memberships/).

1. Install Xcode, launch it once and finish installing the iOS platform tools. In **Xcode → Settings → Accounts**, sign in with your Apple Account.
2. Clone the whole repository. The iPhone target also compiles files in the Mac folder.

   ```sh
   git clone --branch release/1.0 https://github.com/aCash9/QuickDrop.git
   cd QuickDrop
   open apps/ios/QuickDrop.xcodeproj
   ```

3. Select the blue **QuickDrop** project, then **Targets → QuickDrop → Signing & Capabilities**. Enable **Automatically manage signing**. Select your **Personal Team** and set a unique bundle identifier such as `com.yourname.quickdrop.ios`. Keep the same identifier and team for future builds.
4. Connect your unlocked iPhone by USB. Trust the Mac if prompted. Select your phone next to the QuickDrop scheme. If requested, enable **Settings → Privacy & Security → Developer Mode** on the phone, restart and confirm.
5. Press **⌘R**. If iOS asks you to trust the developer, open **Settings → General → VPN & Device Management** and verify your own account. Open QuickDrop and allow local network access.
6. If Xcode reports that an identifier is unavailable, choose a unique suffix. For an expired profile, reconnect the phone and run again with the same team. Avoid deleting the app to troubleshoot signing because this can remove local files.

### Build the Mac app with your own team

Use this route for the Data Protection Keychain. You need macOS 14 or later and Xcode. Quit the community app first. Follow steps 1 and 2 above, then run these commands from the repository root.

```sh
sh apps/macos/setup-receiver.sh
open apps/macos/QuickDrop.xcodeproj
```

1. Select **Targets → QuickDrop → Signing & Capabilities**. Use automatic signing and select your team. Choose your own unique identifier such as `com.yourname.quickdrop.mac`.
2. Keep the Keychain access group enabled. Xcode must provision it for your team. If provisioning fails, check the team and identifier or use the community ZIP. Leave the entitlement intact.
3. Select **My Mac** and press **⌘R**. Open the menu bar icon, grant local network and Downloads access when prompted, then pair with your phone. Keep the same team and identifier for updates.

### Ask a coding agent for setup help

> Read AGENTS.md and README.md. Check Xcode and my connected devices. Help me build QuickDrop for my chosen Apple device using automatic signing. Ask which team and unique bundle identifier to use. Keep signing edits local. Show me any account, trust or Developer Mode prompts I need to handle. Verify the build and wait for my approval before replacing an installed app.

## Send your first file

1. Open QuickDrop on both devices and connect them to the same Wi-Fi. Allow local network access when prompted. On Mac, open QuickDrop from the menu bar.
2. Choose the nearby device and pair. Compare the codes on both screens and confirm only if they match. QuickDrop remembers the pairing.
3. Choose files, review the destination and send. On the receiving device, review the request and accept it.
4. Find the files in Downloads on Android and Mac, or in **Files → On My iPhone → QuickDrop** on iPhone.

Each batch needs approval. The limit is 1 GiB per file. If a transfer stops, check which files arrived before sending again.

## If a device is missing

- Check that both devices can reach each other on the network. Refresh the nearby list. To locate a Mac, choose **Show QR Code** on the Mac and scan it in QuickDrop on the phone.
- Keep QuickDrop open and **Available nearby** enabled on iPhone. Locking the screen or switching apps pauses receiving. Reopen the app to resume discovery.
- On Android, allow notifications to review incoming requests in the background. Reopen QuickDrop after a restart.

## Build from source

| Platform | Setup |
| --- | --- |
| [Android](apps/android/) | Open in Android Studio with JDK 21 and Android SDK 37. Run the app or use `./gradlew :app:assembleDebug` from `apps/android`. |
| [iPhone](apps/ios/QuickDrop.xcodeproj/) | Open in Xcode, choose your development team and run on iOS 17 or later. Use a physical iPhone alongside the Mac receiver because Simulator shares the Mac’s port 8765. |
| [Mac](apps/macos/QuickDrop.xcodeproj/) | Use Xcode with automatic signing and a development team for Keychain access. Run `sh apps/macos/setup-receiver.sh` once from the repository root before launching the development build on macOS 14 or later. |

### Community Mac build

The community edition requires no Apple developer account. Each Mac stores its own pairing key in the login Keychain. Your development build uses the Data Protection Keychain with a team-provisioned access group. Switching editions requires pairing again.


Run `sh apps/macos/build-community.sh` from the repository root with Xcode installed. The ZIP and SHA-256 checksum are in `apps/macos/build/community/`. This build uses ad hoc signing. It is unnotarized and macOS may block launch. A checksum verifies file integrity only when acquired from a trusted source.

Quit the other QuickDrop build before launch because both use port 8765. The community app generates its TLS identity on first start. It has its own preferences, signing identity and recovery records. A changed executable may prompt for Keychain access after updates. Run `sh apps/macos/Tests/run-community.sh` to test identity reuse across local rebuilds using a disposable entry.

## Run checks

From the repository root, run the shared protocol tests and platform checks as applicable.

```sh
python3 -m unittest discover -s protocol/tests -v
(cd apps/android && ./gradlew :app:baselineRegression :app:trustRegression :app:consentRegression :app:outgoingRegression)
sh apps/macos/Tests/run-baseline.sh
sh apps/macos/Tests/run-trust.sh
sh apps/macos/Tests/run-consent.sh
sh apps/macos/Tests/run-lifecycle.sh
```

These checks cover protocol fixtures and local app behavior. Verify discovery, pairing and transfers on real devices before releasing.
