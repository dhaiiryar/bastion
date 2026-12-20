import { mkdirSync, copyFileSync, writeFileSync, rmSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { deflateSync } from "node:zlib";
import { build } from "esbuild";

const __dirname = dirname(fileURLToPath(import.meta.url));
const DIST_DIR = join(__dirname, "dist");
const PUBLIC_DIR = join(__dirname, "public");
const SRC_DIR = join(__dirname, "src");

const CHROME_PUBLIC_KEY =
  "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAyqH49+305zx8OjyvwGl9rkpsE2JNWam+Zv+hA3+m8hEO2D2WtDRutJuvdvyP3R/SHiYM/Dg1xKmKSOTDZ6QUoFDa6LKr2KYxJCiDFgji2Ro8VE1lPbXGjPt916PKxP2Fo8NQxctbdIl3aMniTOiy7Mag5Uqt+hu1GdYHUcZZgHNyuo4rBCbhd46ME7NqRzzHk3SKS9papvymXRAkjczJM6RCn9zrVbgoTUn3GA9nPwdnJlSsmLLL3/QRx2oujpEdWIlku6giyFGrO+yQwM6NwxwfKWD+3EmL05CZBF4825P5GP4I9AaY5v/zWWpcKyfh8rAkfSyIFbDXnGzlJ+KN7wIDAQAB";

const COLOR_TRANSPARENT = [0, 0, 0, 0];
const COLOR_SLATE = [0x1e, 0x29, 0x3b, 0xff]; // #1e293b
const COLOR_SKY = [0x38, 0xbd, 0xf8, 0xff]; // #38bdf8
const COLOR_WHITE = [0xf8, 0xfa, 0xfc, 0xff]; // #f8fafc

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n += 1) {
    let c = n;
    for (let k = 0; k < 8; k += 1) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[n] = c >>> 0;
  }
  return table;
})();

function crc32(bytes) {
  let c = 0xffffffff;
  for (let i = 0; i < bytes.length; i += 1) {
    c = CRC_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function makeChunk(type, data) {
  const typeBytes = Buffer.from(type, "ascii");
  const lenBytes = Buffer.alloc(4);
  lenBytes.writeUInt32BE(data.length, 0);

  const crcInput = Buffer.concat([typeBytes, data]);
  const crcBytes = Buffer.alloc(4);
  crcBytes.writeUInt32BE(crc32(crcInput), 0);

  return Buffer.concat([lenBytes, typeBytes, data, crcBytes]);
}

function shieldHalfWidth(ny, top, bottom, maxHalfWidth) {
  if (ny < top || ny > bottom) {
    return -1;
  }
  const mid = top + (bottom - top) * 0.52;
  if (ny <= mid) {
    return maxHalfWidth;
  }
  const t = (ny - mid) / (bottom - mid);
  return maxHalfWidth * (1 - Math.pow(t, 1.35));
}

function sampleShieldPixel(nx, ny) {
  const dx = Math.abs(nx - 0.5);
  const outerW = shieldHalfWidth(ny, 0.06, 0.94, 0.4);
  if (outerW < 0 || dx > outerW) {
    return COLOR_TRANSPARENT;
  }

  const innerW = shieldHalfWidth(ny, 0.13, 0.86, 0.32);
  if (innerW < 0 || dx > innerW) {
    return COLOR_SKY;
  }

  const inMerlonRow = ny >= 0.27 && ny <= 0.36;
  const inMerlon =
    inMerlonRow && (dx <= 0.045 || (dx >= 0.115 && dx <= 0.2));
  const inTowerBody = ny > 0.36 && ny <= 0.67 && dx <= 0.2;
  const inGate = ny >= 0.51 && ny <= 0.67 && dx <= 0.065;

  if ((inMerlon || inTowerBody) && !inGate) {
    return COLOR_WHITE;
  }

  return COLOR_SLATE;
}

function renderShieldPng(size) {
  const stride = 1 + size * 4;
  const raw = Buffer.alloc(stride * size);

  for (let y = 0; y < size; y += 1) {
    const rowOffset = y * stride;
    raw[rowOffset] = 0; // Filter type 0 (None)
    const ny = (y + 0.5) / size;

    for (let x = 0; x < size; x += 1) {
      const nx = (x + 0.5) / size;
      const [r, g, b, a] = sampleShieldPixel(nx, ny);
      const pxOffset = rowOffset + 1 + x * 4;
      raw[pxOffset] = r;
      raw[pxOffset + 1] = g;
      raw[pxOffset + 2] = b;
      raw[pxOffset + 3] = a;
    }
  }

  const signature = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8; // Bit depth
  ihdr[9] = 6; // Color type: RGBA
  ihdr[10] = 0; // Compression
  ihdr[11] = 0; // Filter
  ihdr[12] = 0; // Interlace

  const idat = deflateSync(raw);

  return Buffer.concat([
    signature,
    makeChunk("IHDR", ihdr),
    makeChunk("IDAT", idat),
    makeChunk("IEND", Buffer.alloc(0)),
  ]);
}

function baseManifest() {
  return {
    manifest_version: 3,
    name: "Bastion",
    version: "0.1.0",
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
      type: "module",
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

async function bundleTarget(targetDir, manifest) {
  const iconsDir = join(targetDir, "icons");
  mkdirSync(iconsDir, { recursive: true });

  await build({
    entryPoints: [
      join(SRC_DIR, "background.ts"),
      join(SRC_DIR, "blocked.ts"),
      join(SRC_DIR, "popup.ts"),
    ],
    outdir: targetDir,
    bundle: true,
    format: "iife",
    target: ["es2022"],
    platform: "browser",
    sourcemap: false,
    minify: false,
  });

  for (const asset of ["blocked.html", "popup.html", "styles.css"]) {
    copyFileSync(join(PUBLIC_DIR, asset), join(targetDir, asset));
  }

  for (const size of [16, 48, 128]) {
    writeFileSync(join(iconsDir, `icon-${size}.png`), renderShieldPng(size));
  }

  writeFileSync(join(targetDir, "manifest.json"), `${JSON.stringify(manifest, null, 2)}\n`);
}

async function main() {
  rmSync(DIST_DIR, { recursive: true, force: true });
  await Promise.all([
    bundleTarget(join(DIST_DIR, "chrome"), createChromeManifest()),
    bundleTarget(join(DIST_DIR, "firefox"), createFirefoxManifest()),
  ]);
  console.log("Built Bastion extension for chrome and firefox in extension/dist/");
}

await main();
