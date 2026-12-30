# Bastion for Android — Privacy Policy (Draft)

> **Draft notice:** Replace `<EFFECTIVE_DATE>` and `<SUPPORT_EMAIL>`, host this text at a stable public HTTPS URL, and confirm it matches the final uploaded build before linking it in Google Play Console.

**Effective date:** `<EFFECTIVE_DATE>`
**Application ID:** `app.bastion.mobile`
**License:** `GPL-3.0-only`
**Source code:** <https://github.com/dhaiiryar/bastion>
**Contact:** `<SUPPORT_EMAIL>` or <https://github.com/dhaiiryar/bastion/security/advisories/new> (for security reports)

## Summary

Bastion for Android is designed to run entirely on your device.
The developer does not operate backend servers for the app, does not require user accounts, does not display ads, and does not collect, sell, rent, or share personal data.

## Data processed locally on your device

To enforce the blocks and schedules you configure, Bastion stores the following data solely inside the app's local private database (`bastion_local.db`) with Android cloud backup disabled (`android:allowBackup="false"`):

- **Block configurations and preferences:** Block names, schedules, domain/URL/app rules, theme choice, reminder lead times, toggle states, and opt-in Accessibility disclosure consent fields (`accessibilityOptInEnabled`, `accessibilityDisclosureAccepted`, `accessibilityDisclosureVersion`, `accessibilityDisclosureAcceptedAtSecs`, `accessibilityUrlInspectionEnabled`).
- **Lock records:** Timers, random-text challenge settings, restart lock markers, and Argon2id password hashes (never plaintext passwords).
- **Clock integrity anchor:** Device boot counter, elapsed monotonic time, and wall-clock anchor used to detect clock tampering against active locks.
- **App usage buckets:** Per-minute foreground duration counters recorded **only** for Android package names referenced by your enabled blocks, used to enforce time allowances and warnings.
- **Reminder and warning state:** Identifiers tracking which scheduled reminders or allowance warnings have already fired.

None of this data leaves your device or is sent to the developer.

## Permissions and how Bastion uses them

- **`VpnService` (website blocking on this phone):** When you save a block that includes website rules while website blocking is off, or turn on website blocking, Bastion first shows a plain-language disclosure titled **Block websites on this phone** and asks you to tap **Agree and continue** before calling Android's VPN permission prompt.
  This feature uses Android's VPN feature to check website addresses on this phone and block the ones you chose.
  When at least one enabled block contains website rules, Bastion creates a local loopback VPN interface on your device to evaluate DNS queries against your rules and drop known encrypted-DNS bypass paths (DoT/DoQ, 12 IPv4 and 12 IPv6 public DoH resolver addresses on port 443, and direct port-53 bypass queries).
  Everything else goes straight to its destination.
  Bastion does **not** route traffic to a Bastion remote VPN server and does **not** record, save, upload, sell, or share your browsing history or traffic data.
  Non-blocked DNS queries are forwarded straight to your active network's DNS resolver (or an IP address you explicitly configure, falling back to `1.1.1.1` when the active network reports no DNS server), and allowed TCP/UDP traffic travels directly to its destination.
  Your network provider or chosen DNS resolver receives those normal lookups according to their own policies.
  You can turn website blocking off at any time in Bastion, the Quick Settings tile, or Android VPN settings.
  App-only blocks never ask for VPN permission.
- **Usage access (`PACKAGE_USAGE_STATS`):** When you save a block with Android apps, Bastion shows a plain-language prompt titled **Let Bastion see which app is open** and opens Android Usage access settings only if you tap **Open settings**.
  When granted by you in Android Settings, Bastion reads foreground app events on-device to show a block screen for blocked apps and update time limits for apps in your enabled blocks.
  It only sees the name of the app on screen, not what you do inside it.
- **Notifications (`POST_NOTIFICATIONS`) and Alarms & reminders (`SCHEDULE_EXACT_ALARM`):** Used for persistent foreground service status shown as **Bastion is on** with the number of blocked apps and websites, block-start reminders, time limit warnings, automatic break alerts, blocked-app notices only when the block screen cannot be shown, and notices when website blocking stops.
  If exact alarms are disabled, Bastion falls back automatically to inexact alarms.
- **Package visibility (`<queries>`):** Bastion queries only launchable apps (so you can select apps to block) and home launchers (so home screens stay exempt from blocking).
  It does not request `QUERY_ALL_PACKAGES`.
- **Foreground services (`specialUse`):** Keeps local DNS filtering and app-allowance monitoring active with an ongoing notification until you stop protection (including standalone app guard mode when you turn on **Block apps automatically** with local VPN off). App-only blocks run through the standalone app guard without starting VPN; local VPN runs only when an enabled block has website rules.
- **Boot and time change receivers (`RECEIVE_BOOT_COMPLETED`):** Reschedules reminders and checks whether to resume user-enabled protection after a reboot, app update, or clock/timezone change.

- **Optional Accessibility service (`isAccessibilityTool="false"`):** Bastion offers optional instant app blocking in a plain-language disclosure titled **Block apps the moment they open (optional)**.
  Android calls this an Accessibility service; Bastion is not a disability tool.
  Only when you check **I understand Bastion will read which app and page are open, only on this phone, to enforce my blocks**, tap **Agree and open settings**, and enable the service in Android Settings, Bastion uses Accessibility events solely on-device to detect blocked apps immediately and perform best-effort matching of the address bar URL in supported browsers (Chrome, Brave, Edge, Firefox) against your local path rules.
  Bastion reads the app name on screen and the page address in those browsers; everything is checked on this phone and inspected URLs are never logged, saved, or transmitted off-device.
  You can turn it off anytime in Bastion or in Android Accessibility settings.

## Third-party SDKs and sharing

Bastion for Android includes **no** advertising SDKs, analytics SDKs, crash-reporting SDKs, social sign-in SDKs, or cloud-sync services.
If you install Bastion from Google Play, Google Play itself may process standard installation and diagnostic data under Google's own privacy policy.

## Data retention and deletion

Because Bastion stores all state locally on your device, you control retention directly:

- Delete individual unlocked blocks inside the app.
- Delete all Bastion data immediately via **Android Settings → Apps → Bastion → Storage → Clear storage**.
- Uninstall Bastion to remove all app data from the device.

There are no developer-held accounts or server-side records to delete.

## Security

Passwords used for Bastion locks are stored locally as salted Argon2id hashes.
Report security vulnerabilities privately via <https://github.com/dhaiiryar/bastion/security/advisories/new>.

## Children's privacy

Bastion is a general-audience productivity utility and does not knowingly collect personal information from anyone, including children under 13.

## Changes to this policy

If a future release introduces features that collect, transmit, or share data (such as optional sync or crash reporting), this policy and the Google Play Data Safety section will be updated before that release ships.
