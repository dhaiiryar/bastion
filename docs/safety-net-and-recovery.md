# Safety Nets and Recovery

This guide explains how Bastion protects your system from lockouts and how to recover if something goes wrong on Linux, macOS, or Windows.

## Built-in safety nets

Bastion includes several safeguards so enforcement does not leave your system unusable:

- **Essential system binary allowlist (Linux Lockdown allowlist mode):** Core systemd, display manager, compositor, desktop portal, screen locker, D-Bus, authentication, and Bastion binaries (`bastiond`, `bastionctl`, `bastion-gui`, `bastion-nmh`) are always allowed so your desktop stays usable.
- **PAM fails open and exempts `root` (Linux):** `pam_bastion.so` always allows `root` (UID `0`) without contacting `bastiond`.
If `bastiond` is unreachable, it returns `PAM_IGNORE` (fail open) unless `fail_closed` is explicitly configured in PAM.
- **No blanket port-53 firewall block on Windows:** Bastion avoids a blanket port-53 block on Windows so `bastiond.exe` can still reach upstream DNS.
- **Graceful fallback and rollback:** If a primary enforcer fails to initialize or apply rules, `bastiond` rolls back the previous policy and, in `auto` mode, falls back gracefully (for example, from DNS/firewall to the hosts file, or from `fanotify` to `proc-connector` to a no-op).
Startup failures also shut down already-initialized enforcers.
- **Atomic file writes:** Managed edits to the hosts file and browser Native Messaging Host (NMH) manifests are written to a temporary file in the same directory and swapped in atomically while preserving permissions, with a direct-write fallback for bind-mounted container `/etc/hosts`.
- **Crash-safe database and clock anchor:** State is stored in SQLite with `WAL` journal mode and `synchronous = FULL`.
Clock tamper checks use a persisted high-water mark anchored to monotonic boot time with a 120-second drift tolerance.
- **Uninstall lock guard:** Package removal scripts and installers run `bastiond --check-locks` and refuse to uninstall while any lock or Lockdown session is active.
- **Automatic legacy policy cleanup:** Newer versions automatically remove legacy enterprise browser policy files and keys left behind by older installations.

## Normal checking and uninstalling

Before resorting to manual recovery, check Bastion's current state and active locks:

```bash
bastionctl status
bastionctl block list
bastionctl freeze status
sudo bastiond --check-locks
```

`bastiond --check-locks` exits with `0` when no locks or Lockdown sessions are active, and `1` when a lock or Lockdown session is active.

Note that `bastionctl freeze cancel` only clears an *expired* Lockdown record and fails while Lockdown is still active.

Stopping `bastiond` normally while protections are active intentionally preserves hosts entries, NMH manifests, and immutable flags.
When no protections are active, shutting down `bastiond` cleans them up automatically.

Once all locks have expired or been cleared, use the normal uninstall command for your platform:

- **Linux:** `install.sh --uninstall`, `sudo apt remove bastion`, `sudo dnf remove bastion`, `sudo zypper remove bastion`, or `sudo pacman -R bastion`.
- **macOS:** `sudo ./packaging/macos/install-macos.sh --uninstall`.
- **Windows:** `.\packaging\windows\install-windows.ps1 -Uninstall` from an elevated PowerShell prompt.

## Why you should stop the daemon first during manual recovery

While `bastiond` is running, its tamper-repair loop re-applies managed rules and files on file tamper events, clock jumps, and periodically (every 10 seconds by default, controlled by `--nft-check-secs`).
If you edit `/etc/hosts`, delete firewall rules, or remove manifests while `bastiond` is still running, the daemon will restore them.

If you need to run `bastiond` to inspect state without active enforcement, start it with the enforcers disabled:

```bash
sudo bastiond \
  --web-enforcer none \
  --browser-enforcer none \
  --app-enforcer none \
  --tamper-guard none \
  --clock-guard none \
  --session-locker none \
  --window-tracker none
```

## Manual recovery by operating system

Double-check each command before running it, especially commands that modify system files or firewall rules.

### Linux

1. Stop and disable `bastiond.service`.
Because `bastiond.service` is configured with `Restart=always` and `RefuseManualStop=yes`, mask it and send `SIGTERM`:

   ```bash
   sudo systemctl mask bastiond.service
   sudo systemctl kill -s SIGTERM bastiond.service
   ```

   Remember to run `sudo systemctl unmask bastiond.service` later when reinstalling or recovering.

2. Clear the immutable flag before editing or removing managed files:

   ```bash
   sudo chattr -i /etc/hosts
   ```

   Run `sudo chattr -i <path>` on any locked NMH manifest files as well.

3. Remove the Bastion `nftables` table:

   ```bash
   sudo nft delete table inet bastion
   ```

4. Remove the managed block from `/etc/hosts`.
Delete everything from `# BEGIN bastion managed block (do not edit)` through `# END bastion managed block`, inclusive.

5. Recover from a PAM lockout if needed.
Log in as `root` (which `pam_bastion.so` always exempts) and remove the `pam_bastion.so` line (for example, `account required pam_bastion.so`) from `/etc/pam.d/common-account` or `/etc/pam.d/system-auth`.

6. Remove browser NMH manifests if they are still present:

   - `/etc/opt/chrome/native-messaging-hosts/com.bastion.nmh.json`
   - `/etc/chromium/native-messaging-hosts/com.bastion.nmh.json`
   - `/etc/brave/native-messaging-hosts/com.bastion.nmh.json`
   - `/etc/opt/edge/native-messaging-hosts/com.bastion.nmh.json`
   - `/etc/vivaldi/native-messaging-hosts/com.bastion.nmh.json`
   - `/usr/lib/mozilla/native-messaging-hosts/com.bastion.nmh.json`
   - `/usr/lib64/mozilla/native-messaging-hosts/com.bastion.nmh.json` (if present)

7. If you are purging the package on Debian/Ubuntu, note that `apt purge` removes `/var/lib/bastiond`.

### macOS

1. Unload the LaunchDaemon:

   ```bash
   sudo launchctl bootout system/com.bastion.daemon
   ```

2. Clear the immutable flag on `/etc/hosts` and any locked NMH manifests:

   ```bash
   sudo chflags noschg /etc/hosts
   ```

3. Flush the Bastion `pf` anchor:

   ```bash
   sudo pfctl -a com.bastion -F all
   ```

4. Remove the managed block from `/etc/hosts`.
Delete everything from `# BEGIN bastion managed block (do not edit)` through `# END bastion managed block`, inclusive.

5. Remove browser NMH manifests if they are still present:

   - `/Library/Google/Chrome/NativeMessagingHosts/com.bastion.nmh.json`
   - `/Library/Application Support/Chromium/NativeMessagingHosts/com.bastion.nmh.json`
   - `/Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts/com.bastion.nmh.json`
   - `/Library/Application Support/Microsoft Edge/NativeMessagingHosts/com.bastion.nmh.json`
   - `/Library/Application Support/Vivaldi/NativeMessagingHosts/com.bastion.nmh.json`
   - `/Library/Application Support/Mozilla/NativeMessagingHosts/com.bastion.nmh.json`

6. Note that `install-macos.sh --uninstall` removes the plist, binaries, and `/var/run/bastiond`, while leaving `/Library/Application Support/Bastion` and `/var/log/bastiond`.
For troubleshooting, daemon logs are at `/var/log/bastiond/bastiond.stdout.log` and `/var/log/bastiond/bastiond.stderr.log`.

### Windows

Run these commands from an elevated PowerShell prompt.

1. Stop and unregister the scheduled task, and terminate `bastiond`:

   ```powershell
   Stop-ScheduledTask -TaskName bastiond
   Unregister-ScheduledTask -TaskName bastiond -Confirm:$false
   Stop-Process -Name bastiond -Force
   ```

2. Clear read-only and system attributes on the hosts file:

   ```powershell
   attrib -R -S C:\Windows\System32\drivers\etc\hosts
   ```

3. Remove Bastion firewall rules:

   ```powershell
   Get-NetFirewallRule -DisplayName 'Bastion_*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
   ```

   The exact rule names are `Bastion_Block_DoT_UDP`, `Bastion_Block_DoT_TCP`, `Bastion_Block_DoH_IPv4_TCP`, `Bastion_Block_DoH_IPv4_UDP`, `Bastion_Block_DoH_IPv6_TCP`, and `Bastion_Block_DoH_IPv6_UDP`.
You can also delete them individually with `netsh advfirewall firewall delete rule name="<rule>"`.

4. Remove the managed block from `C:\Windows\System32\drivers\etc\hosts` (`# BEGIN bastion managed block (do not edit)` through `# END bastion managed block`).

5. Browser NMH registry keys live under `HKLM\SOFTWARE\<browser>\NativeMessagingHosts` and point to manifests in `C:\ProgramData\Bastion`.

6. Note that `install-windows.ps1 -Uninstall` removes binaries, the installed extension assets and the scheduled task, while leaving `%ProgramData%\Bastion` (which also contains `logs` and `state.db`).

## Common troubleshooting notes

- **Browser keeps closing unexpectedly:** `bastiond` waits up to `heartbeat_timeout_secs` (default `15` seconds) for a browser to connect after launch. A browser that has never connected the Bastion extension then gets `extension_install_grace_secs` (default `300` seconds) to install it, while a previously connected browser whose heartbeat stops gets `heartbeat_grace_secs` (default `60` seconds) to reconnect. When the window ends, `bastiond` closes the browser and relaunching it grants only the 15-second startup wait.
Follow the install prompt in `bastion-gui` or `bastionctl status` to enable or install the Bastion browser extension, and make sure `bastion-nmh` is installed.
These windows are configurable with `--extension-install-grace-secs` / `BASTIOND_EXTENSION_INSTALL_GRACE_SECS` and `--heartbeat-grace-secs` / `BASTIOND_HEARTBEAT_GRACE_SECS`.
- **Cannot edit `/etc/hosts` or remove browser manifests:** The tamper guard sets immutable or read-only flags (`chattr +i` on Linux, `chflags schg` on macOS, `attrib +R +S` on Windows).
Stop `bastiond` first and clear the flag before editing or removing the file.
- **DNS looks broken after a crash:** Remove the `inet bastion` `nftables` table on Linux, flush the `com.bastion` `pf` anchor on macOS, or remove the `Bastion_*` firewall rules on Windows.

## Quick reference

| Item | Linux | macOS | Windows |
| --- | --- | --- | --- |
| Service / Task | `bastiond.service` | `com.bastion.daemon` | `bastiond` (Scheduled Task) |
| Binaries | `bastiond`, `bastionctl`, `bastion-gui`, `bastion-nmh` | `bastiond`, `bastionctl`, `bastion-gui`, `bastion-nmh` | `bastiond.exe`, `bastionctl.exe`, `bastion-gui.exe`, `bastion-nmh.exe` |
| Database | `/var/lib/bastiond` | `/Library/Application Support/Bastion` | `%ProgramData%\Bastion\state.db` |
| Logs | `journalctl -u bastiond.service` | `/var/log/bastiond/bastiond.stdout.log`, `/var/log/bastiond/bastiond.stderr.log` | `%ProgramData%\Bastion\logs` |
| Extension assets | `/usr/share/bastion/extension` | `/Library/Application Support/Bastion/extension` | `%ProgramData%\Bastion\extension` |
| Hosts file | `/etc/hosts` | `/etc/hosts` | `C:\Windows\System32\drivers\etc\hosts` |
| Firewall identifier | `inet bastion` (`nftables`) | `com.bastion` (`pf` anchor) | `Bastion_*` (`Bastion_Block_DoT_UDP`, `Bastion_Block_DoT_TCP`, `Bastion_Block_DoH_IPv4_TCP`, `Bastion_Block_DoH_IPv4_UDP`, `Bastion_Block_DoH_IPv6_TCP`, `Bastion_Block_DoH_IPv6_UDP`) |
| Hosts block markers | `# BEGIN bastion managed block (do not edit)` / `# END bastion managed block` | `# BEGIN bastion managed block (do not edit)` / `# END bastion managed block` | `# BEGIN bastion managed block (do not edit)` / `# END bastion managed block` |
