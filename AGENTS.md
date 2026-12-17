# QuickDrop contributor guide

QuickDrop shares files over a local network between Android, iPhone and Mac.

- Start with the build and test instructions in [README.md](README.md). Inspect the relevant source before editing.
- The iOS target shares Swift sources under `apps/macos/QuickDrop`. Build both Apple targets after shared changes.
- Keep pairing and transfer behavior compatible across platforms. Update shared test vectors in `protocol/fixtures` when changing the protocol.
- Keep changes focused, reuse existing utilities and ask before adding dependencies. Write a short plan for complex changes.
- Run focused checks before broader suites. Report changed files, results and remaining device checks.
- Update the README when setup or user-facing behavior changes. Keep private notes, local configuration and signing credentials out of commits.
- Keep release installation instructions aligned with actual asset names and signing behavior. Link platform guidance when documenting security prompts.

## Personal Apple builds

- Confirm the platform, connected destination and selected team. Use the user's own unique bundle identifier and automatic signing. Preserve the Keychain entitlement and the shared Swift source paths.
- Keep account authentication, device trust and Developer Mode prompts with the user. Never request passwords or signing keys in chat.
- For Mac development, run the receiver setup script from the README. Quit the other Mac edition before starting. For iPhone, use a physical device when the Mac is listening on port 8765.
- Check the build result and signing diagnostics before installing. Ask before replacing an installed app. Keep team IDs, local signing overrides and provisioning files out of commits.

## Release documentation

- Keep direct downloads, supported OS versions and the first transfer above developer setup. Preserve the iPhone, installation and build anchors used by release notes.
- Check the published asset names and SHA-256 digests before updating links. Pin release build examples to the matching tag. Keep the iPhone source-only requirement and Mac notarization status visible.
- Keep advanced setup and test instructions in expandable README sections. Confirm links, commands and minimum versions against the release tree.
