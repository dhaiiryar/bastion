# Firefox for Android Companion and AMO Packaging

Bastion supports an optional companion extension for Firefox for Android.
Desktop Firefox relies on `nativeMessaging`, which Firefox for Android does not support.
Instead, Bastion Android exposes an opt-in loopback-only bridge on `127.0.0.1` that pairs with the `firefox-android` extension target.

> **No external upload rule:** Do not upload, submit, or publish the extension to Mozilla Add-ons (`addons.mozilla.org`) without separate explicit consent from the project owner.

## Security model

- **Loopback only:** The Android bridge binds explicitly to IPv4 `127.0.0.1` and never listens on `0.0.0.0`, `::`, or any LAN interface.
- **Per-pair random bearer token:** Generating a token creates 32 cryptographically random bytes encoded as unpadded base64url.
- **Hashed at rest:** Bastion Android stores only the SHA-256 hex digest of the token in Room and shows the plaintext token once inside Settings.
- **Constant-time verification:** Every HTTP endpoint checks `Authorization: Bearer <token>` in constant time, and WebSocket clients must send an `auth` frame first within 3 seconds rather than placing tokens in URL query strings.
- **Strict `Host` and `Origin` checks:** Requests must match `127.0.0.1:<port>` or `localhost:<port>` and carry a valid `moz-extension://<uuid>` origin.
- **Origin pinning:** Pairing pins the caller's exact `moz-extension://<uuid>` origin so another extension instance is rejected with `403` until revoked.
- **Rate limiting and bounds:** Global and failed-auth sliding-window rate limiters return `429`, request sizes are capped, duplicate security headers are rejected, and concurrent sockets are bounded.
- **Zero remote servers:** All checks run strictly on the device with no telemetry, analytics, or external servers.
- **Zero sensitive logging:** Bearer tokens, `Authorization` headers, and checked URLs are never written to logs.

## Build and package the XPI

Run the extension build from the `extension/` directory:

```bash
cd extension
pnpm install --frozen-lockfile
pnpm run typecheck
pnpm run build
pnpm test
```

This creates `extension/dist/firefox-android/` using:

- Manifest V3 event page (`background.scripts: ["background-android.js"]`)
- `browser_specific_settings.gecko.id`: `bastion-android@bastion.local`
- `browser_specific_settings.gecko.strict_min_version`: `128.0`
- `browser_specific_settings.gecko_android.strict_min_version`: `128.0`
- Permissions: `tabs`, `webNavigation`, `alarms`, `storage` (no `nativeMessaging`)
- Host permissions: `http://127.0.0.1/*` and `ws://127.0.0.1/*` only
- Shared `blocked.html`, `blocked.js`, `styles.css`, and icons reused from the desktop extension

To bundle an unsigned `.xpi` archive locally without adding build outputs to git:

```bash
cd extension/dist/firefox-android
zip -r /tmp/bastion-firefox-android.xpi .
```

## AMO signing and custom collection setup

Release Firefox for Android only installs extensions signed by Mozilla Add-ons (AMO).
Unsigned `.xpi` files can only be loaded temporarily in Firefox Nightly or Beta debug builds.

When the project owner is ready and explicitly approves submission:

1. **Choose distribution mode on `addons.mozilla.org/developers`:**
   - **Listed public add-on:** Submit `bastion-firefox-android.xpi` for review and public listing so users can install directly from AMO.
   - **Unlisted self-distribution:** Submit for automated signing and distribute the signed `.xpi` alongside GitHub releases.
   - **Custom AMO collection (recommended for release Firefox for Android before public listing):** Create a collection on `addons.mozilla.org`, add the signed add-on to it, and note the numeric user ID and collection slug.
2. **Install from a custom collection in Firefox for Android (release builds):**
   - Open Firefox for Android.
   - Go to **Settings -> About Firefox** and tap the Firefox logo five times to unlock the secret menu.
   - Return to **Settings -> Custom Add-on collection**.
   - Enter the collection owner's numeric user ID and the collection name, then restart Firefox.
   - Open **Settings -> Extensions** and install **Bastion (Android)**.
3. **Pair with Bastion Android:**
   - In Bastion Android, open **Settings -> Advanced settings -> Firefox browser add-on (optional)**.
   - Enable the loopback bridge, optionally adjust the port (default `47831`), and tap **Generate token**.
   - Copy the one-time token (marked sensitive on Android 13+ clipboards).
   - Open the **Bastion (Android)** extension popup in Firefox for Android, confirm the port, paste the token, and tap **Pair with Bastion**.

## Private browsing and fallback behavior

Firefox for Android disables extensions in Private Browsing tabs by default.
To enforce URL-path rules and usage reporting in private tabs:

1. Open Firefox for Android.
2. Go to **Settings -> Extensions -> Bastion (Android)**.
3. Enable **Run in Private Browsing**.

Both Bastion Android and the extension popup display fallback notices when private browsing access is off or when the companion extension is disabled, unpaired, or disconnected.
These limitations also apply:

- **Private browsing access is off:** Only Bastion Android's domain-level DNS filter (if VPN is active) and optional Accessibility guard apply to private tabs.
- **Extension is disabled, removed, or unpaired:** URL-path rules and tab usage reporting in Firefox pause while DNS blocking and optional Accessibility remain active.
- **Reboots and app updates:** `BootReceiver` does not automatically restart the loopback bridge after a reboot or app update, so open Bastion once to start it again.
- **Background tab visibility:** Firefox for Android event pages lack reliable tab-visibility hooks when the browser moves to the background, so a conservative suspend-jump cap (`MAX_SUSPEND_JUMP_SECS`) avoids counting long sleeps as active browsing.
- **OS kills:** Android may stop background services under aggressive battery management; allow unrestricted background usage for Bastion in Android Settings.
- **Embedded WebViews:** WebViews inside other apps do not load Firefox extensions, so only DNS blocking and app rules apply there.
