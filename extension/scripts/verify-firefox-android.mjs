import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const distDir = join(__dirname, "..", "dist", "firefox-android");

assert.ok(existsSync(distDir), `Missing build output: ${distDir} (run pnpm run build first)`);

const manifest = JSON.parse(readFileSync(join(distDir, "manifest.json"), "utf8"));
assert.equal(manifest.manifest_version, 3);
assert.ok(!manifest.permissions.includes("nativeMessaging"), "nativeMessaging must be absent");
assert.deepEqual(manifest.host_permissions, ["http://127.0.0.1/*", "ws://127.0.0.1/*"]);
assert.deepEqual(manifest.background.scripts, ["background-android.js"]);
assert.equal(manifest.background.service_worker, undefined);
assert.equal(manifest.browser_specific_settings.gecko.id, "bastion-android@bastion.local");
assert.equal(manifest.browser_specific_settings.gecko.strict_min_version, "128.0");
assert.equal(manifest.browser_specific_settings.gecko_android.strict_min_version, "128.0");

for (const file of [
  "background-android.js",
  "blocked.html",
  "blocked.js",
  "popup-android.html",
  "popup-android.js",
  "styles.css",
  "icons/icon-16.png",
  "icons/icon-48.png",
  "icons/icon-128.png",
]) {
  assert.ok(existsSync(join(distDir, file)), `Missing expected asset: ${file}`);
}

const bundle = readFileSync(join(distDir, "background-android.js"), "utf8");
assert.ok(!bundle.includes("connectNative"), "background-android.js must not contain connectNative");
assert.ok(!bundle.includes("nativeMessaging"), "background-android.js must not mention nativeMessaging");

const popupBundle = readFileSync(join(distDir, "popup-android.js"), "utf8");
assert.ok(!popupBundle.includes("connectNative"), "popup-android.js must not contain connectNative");

const popupHtml = readFileSync(join(distDir, "popup-android.html"), "utf8");
assert.ok(!popupHtml.includes('value="47831"'), "popup-android.html must not hardcode value=47831");

console.log("PASS: extension/dist/firefox-android manifest, assets, and loopback-only bundle verified");
