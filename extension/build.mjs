import { mkdirSync, copyFileSync, writeFileSync, rmSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";

const __dirname = dirname(fileURLToPath(import.meta.url));
const DIST_DIR = join(__dirname, "dist");
const PUBLIC_DIR = join(__dirname, "public");
const SRC_DIR = join(__dirname, "src");

const CHROME_PUBLIC_KEY =
  "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAyqH49+305zx8OjyvwGl9rkpsE2JNWam+Zv+hA3+m8hEO2D2WtDRutJuvdvyP3R/SHiYM/Dg1xKmKSOTDZ6QUoFDa6LKr2KYxJCiDFgji2Ro8VE1lPbXGjPt916PKxP2Fo8NQxctbdIl3aMniTOiy7Mag5Uqt+hu1GdYHUcZZgHNyuo4rBCbhd46ME7NqRzzHk3SKS9papvymXRAkjczJM6RCn9zrVbgoTUn3GA9nPwdnJlSsmLLL3/QRx2oujpEdWIlku6giyFGrO+yQwM6NwxwfKWD+3EmL05CZBF4825P5GP4I9AaY5v/zWWpcKyfh8rAkfSyIFbDXnGzlJ+KN7wIDAQAB";

function baseManifest() {
  return {
    manifest_version: 3,
    name: "Bastion",
    version: "0.2.1",
    description: "Website blocking and enforcement companion for Bastion.",
    permissions: ["nativeMessaging", "tabs", "webNavigation", "alarms", "storage", "idle"],
    action: {
      default_popup: "popup.html",
      default_title: "Bastion",
    },
    icons: {
      "16": "icons/icon-16.png",
      "48": "icons/icon-48.png",
      "128": "icons/icon-128.png",
    },
  };
}

function createChromeManifest() {
  return {
    ...baseManifest(),
    key: CHROME_PUBLIC_KEY,
    background: {
      service_worker: "background.js",
    },
  };
}

function createFirefoxManifest() {
  return {
    ...baseManifest(),
    background: {
      scripts: ["background.js"],
    },
    browser_specific_settings: {
      gecko: {
        id: "bastion@bastion.local",
        strict_min_version: "128.0",
      },
    },
  };
}

function createFirefoxAndroidManifest() {
  return {
    manifest_version: 3,
    name: "Bastion (Android)",
    version: "0.2.1",
    description: "Opt-in loopback companion for Bastion Android.",
    permissions: ["tabs", "webNavigation", "alarms", "storage"],
    host_permissions: ["http://127.0.0.1/*", "ws://127.0.0.1/*"],
    background: {
      scripts: ["background-android.js"],
    },
    action: {
      default_popup: "popup-android.html",
      default_title: "Bastion",
    },
    icons: {
      "16": "icons/icon-16.png",
      "48": "icons/icon-48.png",
      "128": "icons/icon-128.png",
    },
    browser_specific_settings: {
      gecko: {
        id: "bastion-android@bastion.local",
        strict_min_version: "128.0",
      },
      gecko_android: {
        strict_min_version: "128.0",
      },
    },
  };
}

async function bundleTarget(targetDir, manifest, options = {}) {
  const iconsDir = join(targetDir, "icons");
  mkdirSync(iconsDir, { recursive: true });

  const entryPoints = options.entryPoints ?? [
    join(SRC_DIR, "background.ts"),
    join(SRC_DIR, "blocked.ts"),
    join(SRC_DIR, "popup.ts"),
  ];
  const htmlAssets = options.htmlAssets ?? ["blocked.html", "popup.html", "styles.css"];

  await build({
    entryPoints,
    outdir: targetDir,
    bundle: true,
    format: "iife",
    target: ["es2022"],
    platform: "browser",
    sourcemap: false,
    minify: false,
  });

  for (const asset of htmlAssets) {
    copyFileSync(join(PUBLIC_DIR, asset), join(targetDir, asset));
  }

  for (const size of [16, 48, 128]) {
    copyFileSync(
      join(PUBLIC_DIR, "icons", `icon-${size}.png`),
      join(iconsDir, `icon-${size}.png`),
    );
  }

  writeFileSync(join(targetDir, "manifest.json"), `${JSON.stringify(manifest, null, 2)}\n`);
}

async function main() {
  rmSync(DIST_DIR, { recursive: true, force: true });
  await Promise.all([
    bundleTarget(join(DIST_DIR, "chrome"), createChromeManifest()),
    bundleTarget(join(DIST_DIR, "firefox"), createFirefoxManifest()),
    bundleTarget(join(DIST_DIR, "firefox-android"), createFirefoxAndroidManifest(), {
      entryPoints: [
        join(SRC_DIR, "background-android.ts"),
        join(SRC_DIR, "blocked.ts"),
        join(SRC_DIR, "popup-android.ts"),
      ],
      htmlAssets: ["blocked.html", "popup-android.html", "styles.css"],
    }),
  ]);
  console.log(
    "Built Bastion extension for chrome, firefox, and firefox-android in extension/dist/",
  );
}

await main();
