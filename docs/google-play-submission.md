# Google Play Submission Pack (Android, API 36)

This document contains the manifest verification audit, draft Google Play Console declarations, Data Safety answers, store listing copy, demonstration-video scripts, and closed-testing checklist for Bastion Android targeting API level 36.
Do not enroll, sign, upload, submit, or publish anything from this guide without separate approval from the project owner.

> **Status:** Draft preparation pack verified against `android/` and `crates/mobile-ffi/` on the current repository snapshot (`versionCode = 2`, `versionName = 0.1.0-mvp`).
> No Google Play Console account has been accessed, no release bundle has been signed, no videos have been recorded or uploaded, and no declarations have been submitted.

## 1. Pre-submission blockers and gaps

Resolve these items before uploading a production or closed-test Android App Bundle (`.aab`) to Google Play:

1. **In-app `VpnService` prominent disclosure dialog (implemented).**
   `MainActivity` shows a standalone in-app prominent disclosure (`VpnDisclosureDialog`, gated by `VpnDisclosureGate`) titled **Block websites on this phone** before calling `VpnService.prepare()` when the user saves a block with website rules while website blocking is off, taps **Start protection**, acts on a **Turn on website blocking** health notice, or uses the Quick Settings tile without consent.
   The dialog explains local-only website address checks, that traffic does not go to Bastion or any server, known bypass routes under **How filtering works**, and how to stop protection, with **Agree and continue** and **Not now** buttons.
   Declining or dismissing the dialog never invokes `VpnService.prepare()`.
   App-only blocks never ask for VPN; saving an app block asks for Usage Access instead.
2. **Local VPN relay semantics review risk.**
   Bastion does not route traffic to a remote VPN server and does not create a remote encrypted VPN tunnel.
   It uses `VpnService` as an on-device DNS sinkhole and userspace TCP/UDP relay that forwards allowed DNS queries to the active network resolver (or a user-configured IP literal, falling back to `1.1.1.1`) and forwards allowed TCP/UDP traffic straight to its destination.
   Describe this honestly in the declaration form and be prepared for follow-up review questions under Google Play's `VpnService` exceptions (self-control / parental control / device firewall).
3. **No live public Privacy Policy URL.**
   Google Play requires a publicly accessible HTTPS privacy policy URL matching the Data Safety form.
   Publish [docs/android-privacy-policy.md](android-privacy-policy.md) at a stable HTTPS URL (after replacing `<SUPPORT_EMAIL>` and `<EFFECTIVE_DATE>`) before completing App content.
4. **Release signing keystore and version bump.**
   `android/app/build.gradle.kts` reads signing credentials from `BASTION_KEYSTORE_PATH`, `BASTION_KEYSTORE_PASSWORD`, `BASTION_KEY_ALIAS`, and `BASTION_KEY_PASSWORD`, and no keystore is committed.
   Configure Play App Signing with an upload key outside the repository, and bump `versionCode` and `versionName` (for example, `0.1.0` instead of `0.1.0-mvp`) before launch.
5. **Packaging and store visual assets.**
   - `abiFilters` currently includes `arm64-v8a` and `x86_64` only (`armeabi-v7a` is omitted; confirm whether 32-bit ARM support is needed).
   - `isMinifyEnabled` is `false` (enable R8 only after adding and testing UniFFI/JNA keep rules).
   - `android/app/src/main/res/` contains `mipmap-hdpi`, `mipmap-mdpi`, and `mipmap-xxxhdpi` only (`mipmap-xhdpi`, `mipmap-xxhdpi`, and adaptive icon XML `mipmap-anydpi-v26` are missing).
   - Play Console still needs a 512 × 512 high-resolution icon, a 1024 × 500 feature graphic, and at least two phone screenshots (plus tablet screenshots if targeting tablets).
6. **Optional `AccessibilityService` Play declaration and demo video.**
   `android/app/src/main/AndroidManifest.xml` declares the opt-in `BastionAccessibilityService` (`BIND_ACCESSIBILITY_SERVICE`, `android:isAccessibilityTool="false"`).
   Complete the Play Console Accessibility declaration form and record the demo video in sections 3.6 and 6.3 before submitting a build containing this service.
7. **Placeholder contact details.**
   Replace `<SUPPORT_EMAIL>` in Play Console Store settings and the privacy policy before submission.
8. **Closed-testing requirement for new personal accounts.**
   If publishing from a personal Google Play developer account created on or after November 13, 2023, production access stays locked until at least 12 opted-in testers stay enrolled continuously for 14 days (section 7).
9. **Standalone `BastionEnforcementService` toggle and demo video.**
   `Settings` now provides a reachable **Block apps automatically** toggle under **App blocking** that persists `AppPreferencesEntity.appBlockingDesiredEnabled` and starts or stops `BastionEnforcementService` when local VPN protection is off.
   Protection is now routed by rule type: saving a block with website rules, **Start protection**, boot resume, and the Quick Settings tile start `BastionVpnService` only when at least one enabled block contains website rules, and otherwise run `BastionEnforcementService` for app-only blocks without requesting or starting VPN.
   Saving an app block prompts for Android Usage Access with plain wording: **Let Bastion see which app is open**, **Open settings**, and **Not now**.
   When VPN protection is running, `BastionVpnService` owns `EnforcementCoordinator` and stops `BastionEnforcementService` so the two services do not duplicate work or notifications.
   Record Part 2 of Video Script 2 (section 6.2) before Play submission.
10. **Physical API 36 device verification.**
    Ensure release-candidate verification covers Android 16 (API 36) behavior, 16 KB page-size alignment, and Play Console pre-launch reports before requesting production access.

## 2. Manifest and build verification (API 36)

All checks below come directly from `android/app/src/main/AndroidManifest.xml`, `android/app/build.gradle.kts`, and the referenced Kotlin/Rust sources.
`android/app/src/main/AndroidManifest.xml` was verified against the current tree, including the opt-in `AccessibilityService` declaration.

### 2.1 SDK and build configuration

| Setting | Value | Compliance note |
| --- | --- | --- |
| `applicationId` / `namespace` | `app.bastion.mobile` | Matches manifest components |
| `compileSdk` | `36` | Targets Android 16 (API 36) |
| `targetSdk` | `36` | Meets Google Play's API 36 target requirement |
| `minSdk` | `26` | Android 8.0+ (NotificationChannel & modern APIs) |
| `versionCode` / `versionName` | `2` / `0.1.0-mvp` | Bump before Play production release |
| `abiFilters` | `arm64-v8a`, `x86_64` | Native libraries included for modern ARM64 & x86_64 emulators |
| `jniLibs.useLegacyPackaging` | `false` | Keeps `.so` uncompressed and 16 KB page-aligned for API 36 |
| `android:allowBackup` | `false` | Blocks automatic Android cloud backup of local rules/locks |
| `isMinifyEnabled` | `false` | Avoids stripping UniFFI/JNA symbols unless R8 rules are added |
| Third-party analytics / ad / crash SDKs | None | Only AndroidX, Kotlinx, JNA, and `bastion-mobile-ffi` |

### 2.2 Permissions audit

| Permission | Declared | Policy status and usage |
| --- | --- | --- |
| `android.permission.USE_EXACT_ALARM` | **No** | Restricted to alarm/timer/calendar apps; intentionally absent. |
| `android.permission.QUERY_ALL_PACKAGES` | **No** | High-risk permission; intentionally absent. Replaced by minimal `<queries>`. |
| `android.permission.SYSTEM_ALERT_WINDOW` | **No** | Intentionally absent; blocked-app feedback uses `BlockedAppActivity`, with a high-priority notification only if the block screen cannot be shown in time. |
| `android.permission.BIND_ACCESSIBILITY_SERVICE` | Yes | Protects optional `BastionAccessibilityService` (`isAccessibilityTool="false"`, user-enabled only after standalone prominent disclosure); see section 3.6. |
| `android.permission.FOREGROUND_SERVICE_DATA_SYNC` | **No** | Avoids Android 15 6h/24h cap and `BOOT_COMPLETED` start ban. |
| `android.permission.SCHEDULE_EXACT_ALARM` | Yes | Used by `ReminderScheduler.kt` for opt-in block-start reminders with automatic fallback to `setAndAllowWhileIdle()` when denied or revoked. |
| `android.permission.PACKAGE_USAGE_STATS` | Yes | Protected special app access (`tools:ignore="ProtectedPermissions"`). Granted manually by the user in Settings for foreground app blocking and usage allowances in `EnforcementCoordinator.kt`. |
| `android.permission.FOREGROUND_SERVICE` | Yes | Required for active enforcement services. |
| `android.permission.FOREGROUND_SERVICE_SPECIAL_USE` | Yes | Paired with `PROPERTY_SPECIAL_USE_FGS_SUBTYPE` on both services below. |
| `android.permission.INTERNET` | Yes | Required for `BastionVpnService` to relay allowed TCP/UDP flows and forward allowed DNS queries over protected sockets. |
| `android.permission.ACCESS_NETWORK_STATE` | Yes | Used to detect active underlying networks, DNS servers, and competing VPN transports (`TRANSPORT_VPN`). |
| `android.permission.POST_NOTIFICATIONS` | Yes | Runtime permission on Android 13+ for service status, reminders, allowance warnings, blocked-app notices, and revocation alerts. |
| `android.permission.RECEIVE_BOOT_COMPLETED` | Yes | Used by `BootReceiver.kt` to reschedule reminders and safely attempt restart after reboot, update, clock/timezone, or exact-alarm permission changes. |

### 2.3 Package visibility audit (`<queries>`)

`QUERY_ALL_PACKAGES` is **not** declared and **not** required.
The manifest declares the minimal `<queries>` block:

```xml
<queries>
    <intent>
        <action android:name="android.intent.action.MAIN" />
        <category android:name="android.intent.category.LAUNCHER" />
    </intent>
    <intent>
        <action android:name="android.intent.action.MAIN" />
        <category android:name="android.intent.category.HOME" />
    </intent>
</queries>
```

Why this is sufficient:

- `queryLaunchableApps()` in `BlocksScreen.kt` queries `Intent(ACTION_MAIN).addCategory(CATEGORY_LAUNCHER)` so users can select launchable apps to block.
- `SafeRecovery.resolveHomePackages()` in `SafeRecovery.kt` queries `Intent(ACTION_MAIN).addCategory(CATEGORY_HOME)` so home launchers are always exempt from blocking.
- No call to `getInstalledApplications()` or `getInstalledPackages()` exists anywhere under `android/app/src/main/kotlin/`.

If a future release introduces a legitimate need for broad package visibility (such as managed Device Owner suspension of non-launchable apps), re-evaluate `<queries>` first and only add `QUERY_ALL_PACKAGES` with a dedicated Play Console declaration and justification.

### 2.4 Services, receivers, and activities

| Component | Exported | Key attributes |
| --- | --- | --- |
| `.ui.MainActivity` | `true` | `MAIN` / `LAUNCHER`, `launchMode="singleTop"` |
| `.ui.BlockedAppActivity` | `false` | `excludeFromRecents="true"`, `launchMode="singleTask"`, `taskAffinity=""` |
| `.service.BastionVpnService` | `false` | `foregroundServiceType="specialUse"`, `permission="BIND_VPN_SERVICE"`, subtype: `Local DNS sinkhole and rule-based traffic relay for user-configured website blocking` |
| `.service.BastionEnforcementService` | `false` | `foregroundServiceType="specialUse"`, subtype: `Foreground app usage monitoring, time allowances, and Pomodoro cycles for user-configured blocks` |
| `.service.BastionAccessibilityService` | `true` | `permission="BIND_ACCESSIBILITY_SERVICE"`, `isAccessibilityTool="false"` (`res/xml/accessibility_service_config.xml`), optional user-enabled instant app and browser URL guard |
| `.service.BastionTileService` | `true` | `permission="BIND_QUICK_SETTINGS_TILE"`, `QS_TILE` intent filter |
| `.service.ReminderReceiver` | `false` | Dispatches deduplicated block-start reminders and chains the next alarm |
| `.service.BootReceiver` | `true` | Listens for `BOOT_COMPLETED`, `MY_PACKAGE_REPLACED`, `TIME_SET`, `TIMEZONE_CHANGED`, `SCHEDULE_EXACT_ALARM_PERMISSION_STATE_CHANGED` |

### 2.5 Third-party dependency and network audit

- Gradle dependencies in `android/app/build.gradle.kts` are limited to `net.java.dev.jna:jna:5.19.1@aar`, AndroidX (`core-ktx`, `activity-compose`, `lifecycle-*`, Compose BOM `2025.12.00`, Material 3, Room `2.8.5`), and Kotlinx (`serialization-json`, `coroutines-android`).
- `crates/mobile-ffi/Cargo.toml` depends only on `bastion-core`, `hickory-proto`, `jiff`, `serde`, `serde_json`, `smoltcp`, `socket2`, `thiserror`, `uniffi`, and `uuid`.
- No remote telemetry, crash reporting, advertising, login, or Bastion-operated cloud endpoint exists in Kotlin or Rust.
- `crates/platform-common/src/doh.rs` lists **12 IPv4** and **12 IPv6** well-known public DoH resolver addresses (Cloudflare, Google, Quad9, OpenDNS, AdGuard, NextDNS) dropped inside the local relay on port 443.

## 3. Play Console declaration drafts

Copy and adapt the sections below inside **Play Console → Policy and programs → App content**.
Verify that each answer matches the exact build uploaded for review.

### 3.1 `VpnService` declaration

- **Does this app use `VpnService` as its core functionality?**
  Select **No** if Play frames the question strictly as a remote consumer VPN service; otherwise select the **device security / firewall / parental control / self-control** exception matching the current Play Console form wording.
- **Core purpose & traffic handling draft:**

> Bastion is an on-device website and app blocker designed for personal focus and self-control.
> It uses Android's `VpnService` solely to create a local loopback interface (`10.111.222.2/32`, `fd00:b457:10::2/128`) on the device so it can evaluate DNS queries against rules the user configures locally.
>
> - **No remote Bastion VPN server:** Bastion never tunnels traffic to a Bastion-operated server, proxy, or cloud service.
> - **No logging or data collection:** Domain names and traffic metadata are checked in memory against local rules and are never stored on remote servers, uploaded, sold, or shared.
> - **Blocked traffic:** Domains matching active user rules are answered locally with a blocked response.
>   Encrypted DNS bypass paths (DoT/DoQ, listed public DoH resolver IPs on port 443 — 12 IPv4 and 12 IPv6 — and direct port-53 DNS) are dropped inside the local relay while protection is active.
> - **Allowed traffic:** Non-blocked DNS queries are forwarded directly over protected sockets to the active network DNS server (or an IP literal chosen by the user, defaulting to `1.1.1.1`).
>   Allowed TCP and UDP flows are relayed straight to their original destinations over protected sockets.
> - **No monetization or ad manipulation:** Bastion does not redirect, inspect payloads of, inject into, or monetize traffic from other apps.
> - **User transparency and control:** Before invoking system VPN consent, Bastion shows a standalone in-app prominent disclosure titled **Block websites on this phone** requiring affirmative user consent (**Agree and continue** / **Not now**).
>   While active, Bastion displays a persistent foreground notification (**Bastion is on**) with the number of blocked apps and websites, and the user can stop protection at any time from the Overview screen, the Quick Settings tile, or Android VPN settings.

- **Data encrypted in transit check:**
  Note in the form or reviewer notes (if prompted) that Bastion does **not** terminate TLS or transmit traffic to any Bastion server.
  All application TLS traffic passes through transparently to its destination endpoint, and DNS forwarding goes directly to the user's network resolver (or configured IP) using standard port-53 UDP without involving any Bastion infrastructure.

### 3.2 Foreground service declaration — `specialUse` (`BastionVpnService`)

- **Service component:** `app.bastion.mobile.service.BastionVpnService`
- **Manifest subtype:** `Local DNS sinkhole and rule-based traffic relay for user-configured website blocking`
- **Why this requires `specialUse` (not another FGS type):**

> Bastion provides continuous, user-initiated website blocking through a local `VpnService` DNS sinkhole and userspace TCP/UDP relay.
> Standard foreground service types do not fit this continuous network-filtering utility:
> - `dataSync` is capped at 6 hours per 24 hours on Android 15+, cannot be started from `BOOT_COMPLETED`, and is reserved for finite data transfer rather than local filtering.
> - `systemExempted` is restricted to specific system/carrier roles and does not apply to a standard user-installed blocker.
> - Media, location, camera, microphone, health, and connected-device types do not describe local DNS filtering.

- **User impact if deferred or interrupted:**

> If the system defers or kills `BastionVpnService` while the user has active website blocks enabled, DNS resolution and relay forwarding stop immediately.
> Users either lose internet connectivity for routed traffic or lose active website blocking until they reopen Bastion to restart the service.
> While running, Bastion displays an ongoing notification ("Bastion is on — Blocking 2 apps and 1 website") and can be stopped immediately from the app or Quick Settings tile.

- **User-initiated trigger:** Started explicitly by the user tapping **Start protection** in Overview (or toggling the Quick Settings tile) after granting VPN consent, only when at least one enabled block contains website rules; attempts to resume after reboot only when the user previously enabled VPN protection (`vpnDesiredEnabled = true`) and website rules still exist. App-only blocks run through `BastionEnforcementService` without starting VPN.
- **Demo video link:** `<UNLISTED_YOUTUBE_URL_SPECIAL_USE_VPN>` (record from section 6.2).

### 3.3 Foreground service declaration — `specialUse` (`BastionEnforcementService`)

- **Service component:** `app.bastion.mobile.service.BastionEnforcementService`
- **Manifest subtype:** `Foreground app usage monitoring, time allowances, and Pomodoro cycles for user-configured blocks`
- **Why this requires `specialUse` (not another FGS type):**

> When standalone app blocking without VPN is enabled, `BastionEnforcementService` runs `EnforcementCoordinator` to monitor the active foreground app via `UsageStatsManager`, enforce configured daily/weekly/rolling time allowances, and fire Pomodoro work/break transitions.
> WorkManager and `JobScheduler` cannot enforce immediate second-by-second foreground app blocking or time-allowance cutoffs, and `dataSync` is limited to 6 hours per 24 hours on Android 15+ and cannot be started on `BOOT_COMPLETED`.

- **User impact if deferred or interrupted:**

> If deferred or killed by the system, blocked apps can remain open past their schedule or allowance limit, usage-allowance counters stop updating in real time, and Pomodoro break/focus transitions are delayed.
> While running, Bastion displays an ongoing notification ("Bastion is on — Blocking 2 apps") and can be stopped from **Overview → Stop app guard** or **Settings → App blocking → Block apps automatically**.

- **User-initiated trigger:** Started automatically when the user taps **Start protection** or the Quick Settings tile with app-only blocks (no website rules), when an existing VPN protection setup loses its last website rules, or when the user turns on **Settings → App blocking → Block apps automatically** (persisting `appBlockingDesiredEnabled = true`).
  When VPN protection is already running for website rules, `EnforcementCoordinator` runs inside `BastionVpnService` instead and `BastionEnforcementService` stops so two enforcement services do not duplicate work.
- **Demo video link:** `<UNLISTED_YOUTUBE_URL_SPECIAL_USE_APP_GUARD>` (record from section 6.2, Part 2).

### 3.4 `SCHEDULE_EXACT_ALARM` and `PACKAGE_USAGE_STATS` notes

- **`USE_EXACT_ALARM`:** Not declared.
  No declaration required.
- **`SCHEDULE_EXACT_ALARM`:** User-granted via system **Alarms & reminders** settings (`Settings.ACTION_REQUEST_SCHEDULE_EXACT_ALARM`).
  Used solely so user-configured block-start reminders (1–1,440 minutes before a scheduled block begins, default 5 minutes) fire accurately.
  If denied or revoked, `ReminderScheduler.kt` catches any `SecurityException` and automatically falls back to inexact `AlarmManager.setAndAllowWhileIdle()`.
- **`PACKAGE_USAGE_STATS`:** Protected special app access granted manually by the user in Android **Usage access** settings.
  Used solely on-device to detect the foreground package for app-blocking rules and track per-app duration buckets only for packages referenced by enabled blocks.
  Usage rows are stored exclusively in local Room SQLite (`bastion_local.db`) and never uploaded.

### 3.5 Package visibility (`<queries>`) note

- `QUERY_ALL_PACKAGES` is **not** declared.
- No `QUERY_ALL_PACKAGES` Play Console declaration form is required.
- If Play Console prompts for package visibility notes in reviewer instructions, state:

> Bastion does not request `QUERY_ALL_PACKAGES`.
> It declares only `<queries>` intent filters for `ACTION_MAIN`/`CATEGORY_LAUNCHER` (to populate the user's app picker when adding an app block) and `ACTION_MAIN`/`CATEGORY_HOME` (to exempt home launchers from blocking so users cannot lock themselves out).

### 3.6 Opt-in `AccessibilityService` declaration

`BastionAccessibilityService` is declared as an **optional, user-enabled** service with `android:isAccessibilityTool="false"`.
Include this declaration and demo video (section 6.3) when submitting a build containing this service.

Before filling out the Play Console Accessibility declaration, confirm:

1. `android:isAccessibilityTool` is **omitted** or explicitly set to `"false"` (never `"true"`, because Bastion is a self-control blocker, not a disability accessibility tool).
2. A standalone in-app prominent disclosure screen titled **Block apps the moment they open (optional)** appears *before* opening Android Accessibility settings, requiring the user to check **I understand Bastion will read which app and page are open, only on this phone, to enforce my blocks**, then tap **Agree and open settings** or **Not now**.
3. Address-bar inspection handles only major supported browsers (Chrome, Brave, Edge, Firefox), degrades gracefully when view node IDs change, and keeps all inspected URLs strictly in memory with zero logging or upload.
4. Safe Mode, Force Stop, Private Space, Work Profiles, and embedded WebViews are documented honestly in-app.

- **Declaration draft:**

> Bastion offers an **optional, user-enabled** `AccessibilityService` (`isAccessibilityTool="false"`) to support two self-control features the user explicitly configures:
> 1. Instant detection when a user-blocked app moves to the foreground (supplementing `UsageStatsManager` polling).
> 2. Best-effort inspection of the browser address bar URL in supported browsers (Chrome, Brave, Edge, Firefox) so path-based rules configured by the user (such as blocking a specific sub-path of a site) can be enforced.
>
> **Strict data boundaries:** Bastion does not collect, log, store, transmit, or share any screen content, keystrokes, passwords, messages, or visited URLs.
> URL strings are matched transiently in memory against the user's local rules and discarded immediately.
> Bastion does not execute autonomous actions on behalf of the user outside enforcing the user's own deterministic block rules (returning home or showing Bastion's block screen).
>
> **Disclosure and consent:** Before launching Android Accessibility settings, Bastion presents a standalone prominent disclosure explaining exactly what is read, why it is needed, and that processing stays strictly on-device.
> The user can decline and continue using local DNS blocking and `UsageStatsManager` app blocking, or disable the service at any time in Android Accessibility settings.

- **Demo video link:** `<UNLISTED_YOUTUBE_URL_ACCESSIBILITY>` (record from section 6.3).

### 3.7 Other App content declarations

| Form | Recommended answer | Notes |
| --- | --- | --- |
| Ads | **No** | Contains zero ads and zero ad SDKs. |
| App access | **All functionality available without special access** | No accounts, logins, paywalls, or remote backends; reviewers can create local blocks immediately. |
| Content rating (IARC) | **Utility / Productivity** | Answer "No" to violence, sexual content, gambling, user-generated content, and unrestricted web browser functionality. |
| Target audience and content | **18+** (or **13+** after owner review) | Avoid selecting under-13 children unless Families Policy compliance is audited separately. |
| News app | **No** | Self-control utility. |
| COVID-19 contact tracing / status | **No** | Not applicable. |
| Health apps | **No** | Productivity / digital focus tool, not a medical or clinical health app. |
| Financial features | **No** | No payments, banking, lending, or crypto. |
| Government apps | **No** | Independent open-source project (`GPL-3.0-only`). |
| Advertising ID | **No** | Does not declare `AD_ID` permission or read Advertising ID. |

## 4. Data Safety form answers (on-device only)

Basis verified in `android/app/src/main/AndroidManifest.xml`, `android/app/build.gradle.kts`, `BastionDatabase.kt`, `BastionVpnService.kt`, and `crates/mobile-ffi/Cargo.toml`.

| Play Console Data Safety question | Answer | Explanation / nuance |
| --- | --- | --- |
| Does your app collect or share any of the required user data types? | **No** | Zero Bastion servers, zero analytics/ad/crash SDKs, zero cloud sync, zero data transmitted off-device to the developer or third parties. |
| Does your app process data only on the device? | **Yes** (implicit under "No data collected") | Block rules, schedules, lock hashes (Argon2id), clock anchors, reminder dedup keys, and usage buckets for user-selected blocked apps live solely in local Room SQLite (`bastion_local.db`) with `android:allowBackup="false"`. |
| Is user data encrypted in transit? | **Not applicable** | Play Console skips this when "No data collected" is selected. (Normal user internet traffic continues end-to-end as sent by each app; non-blocked DNS queries go directly to the device's network resolver or user-configured IP literal.) |
| Do you provide a way for users to request that their data be deleted? | **Not applicable** (no account/off-device data) | Users delete all local Bastion data at any time via **Android Settings → Apps → Bastion → Storage → Clear storage** or by uninstalling the app. |
| Does the app follow the Families Policy? | **Not applicable** (if target audience is 13+ / 18+) | Confirm target audience choice before submission. |

**Important reminder:** If any future release adds crash reporting (such as Sentry/Crashlytics), Play Integrity/analytics SDKs, or remote cloud sync, update both this Data Safety form and the published privacy policy *before* releasing that build.
(Note: Google Play itself collects standard store/install telemetry independent of app code.)

## 5. Store listing transparency copy

Character counts are verified against Google Play limits.
Replace `<SUPPORT_EMAIL>` and review tone with the project owner before publishing.

### 5.1 App title (27 / 30 characters)

```text
Bastion: Site & App Blocker
```

### 5.2 Short description (75 / 80 characters)

```text
On-device website and app blocker with local DNS filtering and focus locks.
```

### 5.3 Full description (2,816 / 4,000 characters)

```text
Bastion is an open-source, offline-first website and app blocker built to help you stay focused without sending your browsing data to remote servers.

HOW IT WORKS ON YOUR PHONE
• Local website blocking (VpnService): Filters exact domains, wildcards, host keywords, and allowlists inside an on-device local DNS sinkhole. Known public encrypted-DNS bypasses (DoT/DoQ and 12 IPv4 / 12 IPv6 DoH resolver addresses) and direct port-53 bypass queries are dropped while protection is active. No Bastion remote VPN server is used.
• App blocking and time allowances (UsageStatsManager): Detects blocked foreground apps on-device and tracks daily, weekly, rolling, or session budgets only for apps included in your enabled blocks.
• Schedules, breaks, and reminders: Supports weekly schedules across time zones and DST, Pomodoro focus/break cycles, and block-start reminders (1–1,440 minutes ahead) using optional exact alarms with automatic inexact fallback.
• Commitment locks and rule tester: Protect unlocked settings with timers, random text challenges, passwords (Argon2id), or device-restart locks. Test rules before enabling them.
• Three desktop-matched themes: Obsidian & Ember, Cold Steel, and Basalt & Brass, plus a Quick Settings toggle.

PRIVACY & TRANSPARENCY
• On-device only: No user accounts, no cloud sync, no ads, no analytics SDKs, and no developer servers.
• Local storage: Rules, locks, and allowance buckets stay inside local storage with Android cloud backup disabled.
• Non-blocked DNS queries go straight to your network's DNS server (or an IP address you choose, falling back to 1.1.1.1 if unavailable). Normal internet traffic flows directly to its destination.

PERMISSIONS USED
• VPN permission (VpnService): Required for local DNS filtering and bypass dropping.
• Usage access (UsageStatsManager): Required to detect blocked foreground apps and track allowances.
• Foreground service (specialUse): Keeps local filtering and allowance monitoring active with a visible ongoing notification.
• Notifications & Alarms & reminders: Optional, for block reminders, allowance warnings, and service status.
• Minimal app visibility: Queries launchable apps for your block picker and home launchers so you cannot lock yourself out.

HONEST NON-ROOT LIMITATIONS
On standard Android devices without device-owner management:
• Android allows only one active VPN per profile (conflicts with WireGuard, Tailscale, or AdGuard).
• System Private DNS (port 853) and unlisted DoH resolvers can bypass DNS filtering.
• Work Profiles and Private Space are isolated; install Bastion separately inside them if needed.
• Force Stop, uninstalling, booting into Safe Mode, or clearing app data restores access and resets locks.
• Raw ICMP/ICMPv6 ping is dropped inside the local relay.

Open source under GPL-3.0-only.
```

> **Include this paragraph in the store listing (check the 4,000-char cap after adding):**
>
> `• Optional Accessibility mode: If you explicitly opt in after reading the in-app disclosure, Bastion uses AccessibilityService (not a disability tool) for instant blocked-app detection and best-effort browser address-bar URL/path blocking in Chrome, Brave, Edge, and Firefox. Inspected URLs stay strictly in memory with zero logging or upload. Embedded WebViews and browser UI changes may bypass URL matching.`

### 5.4 Release notes — closed test / initial release (322 / 500 characters)

```text
Initial Android MVP release (API 36).
• Local VpnService DNS sinkhole with DoT/DoH bypass dropping
• Foreground app blocking and time allowances via UsageStatsManager
• Weekly schedules, Pomodoro cycles, block-start reminders, and locks
• Offline rule tester, Quick Settings tile, and three themes
• On-device storage only
```

### 5.5 Store graphic assets checklist

- [ ] **App icon:** 512 × 512 px PNG (32-bit, alpha allowed, max 1024 KB).
- [ ] **Adaptive launcher icon in app:** Add `mipmap-xhdpi`, `mipmap-xxhdpi`, and `mipmap-anydpi-v26` adaptive foreground/background XMLs (currently only `hdpi`, `mdpi`, and `xxxhdpi` exist).
- [ ] **Feature graphic:** 1024 × 500 px PNG or JPEG (no alpha).
- [ ] **Phone screenshots:** 2–8 screenshots (16:9 or 9:16, showing Overview, Blocks, Schedule, Rule tester, Settings, and the future `VpnService` disclosure dialog).
- [ ] **Store contact details:** Set valid support email (`<SUPPORT_EMAIL>`), website (`https://github.com/dhaiiryar/bastion`), and live HTTPS privacy policy URL.

## 6. Demo-video scripts (Unlisted YouTube)

General recording rules for every video:

- Record directly on a real Android device or API 36 emulator at readable resolution.
- Keep each video **30–120 seconds** long; show only the app and Android system UI (no code editors or slides).
- Upload to YouTube as **Unlisted** (never Private, so Google reviewers can open the link without signing in).
- Add brief on-screen captions or calm voiceover explaining each numbered step.
- Do **not** show passwords, private emails, personal notifications, or real browsing history.

### 6.1 Video script 1: `VpnService` declaration (~60–90 s)

> **Prerequisite:** The standalone in-app `VpnService` prominent disclosure dialog is implemented (section 1, item 1).

| Time | Action on screen | Caption / narration |
| --- | --- | --- |
| 0:00–0:10 | Fresh launch of Bastion (`Overview` tab, status **Standby**). | "Bastion is an on-device website and app blocker. No account or remote Bastion VPN server is used." |
| 0:10–0:22 | Open **Blocks**, create a sample block (`Social Demo`) containing `example.com`, and save it. | "The user creates a local rule to block `example.com`." |
| 0:22–0:38 | Hold on the **standalone prominent disclosure dialog** (**Block websites on this phone**) for 5+ seconds and open **How filtering works**. | "Before requesting VPN consent, Bastion discloses that it uses `VpnService` strictly as a local on-device DNS sinkhole and relay with no remote Bastion servers or logging." |
| 0:38–0:48 | Tap **Agree and continue**; approve Android's system VPN connection request dialog. | "After affirmative user consent, Android displays the standard VPN permission prompt." |
| 0:48–1:05 | Show **Guarding** status and pull down the notification shade showing **Bastion is on — Blocking 1 website**; open browser to `example.com` (fails to resolve/blocked) and return to Bastion to show **DNS blocked locally** counter increment. | "Protected locally. Blocked domains increment the on-device counter; allowed traffic goes directly to its destination." |
| 1:05–1:20 | Tap **Stop protection** (or toggle the Quick Settings tile off); show **Standby** and persistent notification removed. | "Users can stop local VPN protection immediately at any time." |

### 6.2 Video script 2: `specialUse` foreground service declaration (~55–105 s)

Part 1 covers `BastionVpnService` and Part 2 covers standalone `BastionEnforcementService` (both ready to record).

| Time | Action on screen | Caption / narration |
| --- | --- | --- |
| 0:00–0:12 | Open Bastion **Overview** with one sample web block (`example.com`) and one sample app block (e.g. Calculator) configured. | "Bastion uses `specialUse` foreground service protection for continuous user-configured blocking." |
| 0:12–0:28 | Tap **Start protection** (complete consent/VPN prompt if fresh). Show **Guarding** status. | "Part 1: `BastionVpnService` starts on explicit user action to keep local DNS filtering and bypass dropping active." |
| 0:28–0:42 | Pull down notification shade showing **Bastion is on — Blocking 2 apps and 1 website**; press Home to background Bastion and open a browser or another app. | "The persistent notification stays visible while protection continues in the background." |
| 0:42–0:55 | Return to Bastion and tap **Stop protection** to show the service and notification stop cleanly. | "The user can stop `BastionVpnService` at any time." |
| 0:55–1:15 | Open **Settings → App blocking**, grant **Usage access** if not already enabled, and toggle **Block apps automatically** on while VPN is off. Return to **Overview** showing **App guard is active**, then pull down the notification shade showing **Bastion is on — Blocking 2 apps**. | "Part 2: When VPN filtering is off, `BastionEnforcementService` monitors foreground app rules, allowances, and Pomodoro cycles via `UsageStatsManager`." |
| 1:15–1:30 | Press Home, launch the blocked sample app (Calculator), and show Bastion's `BlockedAppActivity` block screen (notification appears only if the screen cannot be shown); return to Bastion and tap **Stop app guard** (or toggle off in Settings). | "If deferred or interrupted, blocking and allowance cutoffs stop. The user retains full stop control." |

### 6.3 Video script 3: `AccessibilityService` declaration (~75–105 s)

> **Required when the uploaded Play bundle includes `BastionAccessibilityService`.**

| Time | Action on screen | Caption / narration |
| --- | --- | --- |
| 0:00–0:12 | Fresh launch of Bastion installed from internal/closed testing (note: Play Store installs avoid sideload Restricted Settings). Show **Overview** and **Settings**. | "Bastion's Accessibility mode is optional and `isAccessibilityTool` is false. The app works without it." |
| 0:12–0:28 | Trigger the opt-in Accessibility toggle in Bastion; hold on the **standalone prominent disclosure dialog** (**Block apps the moment they open (optional)**) for 6+ seconds so reviewers can read every line. | "Before opening Android Accessibility settings, Bastion explains it reads foreground app names and supported browser address-bar URLs transiently on-device with no logging or upload, and is not a disability tool." |
| 0:28–0:42 | Check the consent checkbox and tap **Agree and open settings**; show Android Accessibility settings, select **Bastion**, and toggle it on (confirm system prompt). | "Only after affirmative consent does Bastion open system Accessibility settings." |
| 0:42–1:02 | Return to Bastion, confirm Accessibility health shows active, and test a blocked app and a blocked URL path (for example `youtube.com/shorts`) in Chrome. | "Instant blocked-app detection and best-effort browser URL-path blocking run strictly on-device." |
| 1:02–1:20 | Open Android Accessibility settings (or Bastion's toggle) and turn the service off; show Bastion continues gracefully with DNS/`UsageStatsManager` fallback. | "Users can disable Accessibility mode at any time without losing core DNS and app-usage blocking." |

## 7. Closed-test checklist (12 testers × 14 continuous days)

### 7.1 Applicability

Google Play requires a closed test with **at least 12 opted-in testers continuously for 14 days** before unlocking production access for:

- **Personal developer accounts created on or after November 13, 2023.**
- **Exempt:** Personal accounts created before November 13, 2023, and verified Organization/Business accounts (with a D-U-N-S number).

Confirm the developer account type and creation date before starting the test clock.

### 7.2 Pre-test setup checklist (requires separate owner approval)

- [ ] Confirm Play Console account enrollment (USD $25 one-time fee if new account) and identity verification.
- [ ] Fix every pre-submission blocker in section 1 (especially the in-app `VpnService` prominent disclosure dialog and live HTTPS Privacy Policy URL).
- [ ] Build signed release AAB targeting API 36 (`./gradlew :app:bundleStandardRelease` with upload keystore outside git).
- [ ] Verify native `.so` alignment (16 KB page size) and inspect the merged manifest of the AAB inside Android Studio / `bundletool` (confirm zero `USE_EXACT_ALARM`, zero `QUERY_ALL_PACKAGES`, `targetSdk = 36`, `allowBackup = false`).
- [ ] Complete Play Console App content declarations (section 3), Data Safety (section 4), Store listing copy and graphics (section 5), and upload unlisted demo videos (section 6).
- [ ] Upload AAB to the **Internal testing** track first to verify Play Store install, update, and pre-launch report results.
- [ ] Create a **Closed testing** track (for example `Alpha`), attach the verified release, and wait for Play review approval of the closed-test build.
- [ ] Recruit **15–20 real testers** (buffer above the 12-tester minimum so 1–3 opt-outs never break the 14-day continuous streak).
  Include diverse Android versions (API 26–36) and OEMs (Pixel, Samsung, Xiaomi, OnePlus) to test background survival and Private DNS behavior.
- [ ] Distribute the Play Console web opt-in link and confirm Play Console reports **at least 12 testers opted in** (the 14-day clock starts only once 12+ testers are actively opted in simultaneously).

### 7.3 During the 14 continuous days

- [ ] Check Play Console **Dashboard → Closed testing** daily to verify active opted-in count stays ≥ 12 (recruit backups immediately if anyone drops out).
- [ ] Ask testers to install from Google Play and actively exercise real Bastion workflows at least several times across the 14 days:
  - Creating/editing/deleting blocks (domains, wildcards, allowlist, Android apps)
  - Enabling `VpnService` after reading the prominent disclosure and verifying DNS blocking + DoT/DoH drops
  - Testing Private DNS warning, VPN conflict warning (if another VPN is installed), and Quick Settings tile sync
  - Granting/revoking Usage Access, Notifications, and Alarms & reminders (confirming inexact fallback)
  - Testing Pomodoro cycles, daily allowances, timer/password/random-text/restart locks, and clock-drift handling
  - Rebooting a device to confirm `BootReceiver` alerts or restarts cleanly
  - Testing safe recovery (stop VPN, revoke permissions, Force Stop)
  - Testing Accessibility disclosure, consent, URL-path blocking across Chrome/Brave/Edge/Firefox, and disable flow
- [ ] Collect written tester feedback via a private channel (GitHub Discussions, issue template, or form) and ship at least one bug-fix update to the closed-test track if testers uncover defects.
- [ ] Keep a short log of: tester count per day, Android versions/OEMs covered, feedback themes received, and fixes released.

### 7.4 Applying for production access (day 15+)

- [ ] Verify Play Console shows the 14-day continuous closed test completed.
- [ ] Submit the **Apply for production** questionnaire honestly describing:
  - How testers were recruited (for example, open-source community contributors, personal network, and device-diversity targets)
  - What real feedback was collected (specific bugs, UX notes, OEM background-kill reports)
  - What changes were shipped based on feedback before production release
  - Why the app is ready for production (API 36 target, zero remote collection, verified Safe Recovery, Play policy declarations aligned)
- [ ] Wait for Google Play production-access approval (separate from normal app update review).
- [ ] Obtain separate explicit approval from the project owner before clicking **Promote to production** or **Send for review**.

## 8. Explicit no-publish gate

Nothing in this document authorizes:

- Creating or signing into a Google Play Console account
- Paying registration fees or purchasing testing services
- Generating, storing, or uploading production signing keys
- Uploading unlisted demo videos to YouTube
- Submitting declarations, launching a closed test, or publishing Bastion to Google Play

Each of those steps requires separate, explicit approval from the project owner.
