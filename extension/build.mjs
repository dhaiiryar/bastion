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

const COLOR_STROKE = [0x09, 0x0a, 0x0c]; // #090a0c
const COLOR_ARMOR = [0x1c, 0x1f, 0x25]; // #1c1f25
const COLOR_ARMOR_HI = [0x2b, 0x30, 0x3a]; // #2b303a
const COLOR_ARMOR_LO = [0x12, 0x14, 0x18]; // #121418
const COLOR_STRIPE = [0xea, 0xed, 0xf2]; // #eaedf2
const COLOR_EMBER = [0xe8, 0x50, 0x3a]; // #e8503a

function flattenCubic(p0, p1, p2, p3, steps = 12) {
  const pts = [];
  for (let i = 1; i <= steps; i += 1) {
    const t = i / steps;
    const mt = 1 - t;
    const x =
      mt * mt * mt * p0[0] +
      3 * mt * mt * t * p1[0] +
      3 * mt * t * t * p2[0] +
      t * t * t * p3[0];
    const y =
      mt * mt * mt * p0[1] +
      3 * mt * mt * t * p1[1] +
      3 * mt * t * t * p2[1] +
      t * t * t * p3[1];
    pts.push([x, y]);
  }
  return pts;
}

function earPolygon(start, c1, c2, c3, lineTo, c4, c5, c6) {
  return [
    start,
    ...flattenCubic(start, c1, c2, c3),
    lineTo,
    ...flattenCubic(lineTo, c4, c5, c6),
  ];
}

const BASTION_LAYERS = [
  {
    color: COLOR_STROKE,
    alpha: 1,
    points: [
      [40, 16], [52, 16], [52, 25], [58, 25], [58, 16],
      [70, 16], [70, 25], [76, 25], [76, 16], [88, 16],
      [88, 35], [99, 31], [112, 42], [107, 62], [115, 80],
      [104, 99], [64, 118], [24, 99], [13, 80], [21, 62],
      [16, 42], [29, 31], [40, 35],
    ],
  },
  {
    color: COLOR_ARMOR_HI,
    alpha: 1,
    points: [
      [43, 19], [50, 19], [50, 29], [61, 29], [61, 19],
      [67, 19], [67, 29], [78, 29], [78, 19], [85, 19],
      [85, 40], [64, 49], [43, 40],
    ],
  },
  {
    color: COLOR_ARMOR,
    alpha: 0.55,
    points: [
      [64, 19], [67, 19], [67, 29], [78, 29],
      [78, 19], [85, 19], [85, 40], [64, 49],
    ],
  },
  {
    color: COLOR_STRIPE,
    alpha: 1,
    points: earPolygon(
      [26, 35], [33, 32], [40, 37], [40, 44],
      [30, 53], [24, 49], [21, 42], [26, 35],
    ),
  },
  {
    color: COLOR_ARMOR_LO,
    alpha: 1,
    points: earPolygon(
      [29, 40], [33, 39], [36, 42], [36, 46],
      [30, 51], [27, 48], [26, 44], [29, 40],
    ),
  },
  {
    color: COLOR_STRIPE,
    alpha: 1,
    points: earPolygon(
      [102, 35], [95, 32], [88, 37], [88, 44],
      [98, 53], [104, 49], [107, 42], [102, 35],
    ),
  },
  {
    color: COLOR_ARMOR_LO,
    alpha: 1,
    points: earPolygon(
      [99, 40], [95, 39], [92, 42], [92, 46],
      [98, 51], [101, 48], [102, 44], [99, 40],
    ),
  },
  {
    color: COLOR_ARMOR,
    alpha: 1,
    points: [
      [40, 41], [64, 51], [88, 41], [101, 58],
      [96, 81], [64, 99], [32, 81], [27, 58],
    ],
  },
  {
    color: COLOR_STRIPE,
    alpha: 1,
    points: [[51, 45], [64, 50], [77, 45], [72, 86], [64, 91], [56, 86]],
  },
  {
    color: COLOR_STRIPE,
    alpha: 1,
    points: [[27, 58], [41, 54], [48, 78], [35, 81]],
  },
  {
    color: COLOR_STRIPE,
    alpha: 1,
    points: [[101, 58], [87, 54], [80, 78], [93, 81]],
  },
  {
    color: COLOR_STROKE,
    alpha: 1,
    points: [[40, 53], [55, 62], [52, 75], [39, 68]],
  },
  {
    color: COLOR_STROKE,
    alpha: 1,
    points: [[88, 53], [73, 62], [76, 75], [89, 68]],
  },
  {
    color: COLOR_ARMOR_HI,
    alpha: 1,
    points: [[24, 85], [64, 106], [104, 85], [99, 97], [64, 114], [29, 97]],
  },
  {
    color: COLOR_ARMOR_LO,
    alpha: 1,
    points: [[36, 90], [64, 105], [92, 90], [88, 98], [64, 110], [40, 98]],
  },
  {
    color: COLOR_STROKE,
    alpha: 1,
    points: [[57, 77], [71, 77], [68, 85], [60, 85]],
  },
  {
    color: COLOR_ARMOR_HI,
    alpha: 0.6,
    points: [[59, 89], [69, 89], [64, 93]],
  },
  {
    color: COLOR_EMBER,
    alpha: 1,
    points: [[42, 60], [53, 65], [51, 69], [43, 66]],
  },
  {
    color: COLOR_EMBER,
    alpha: 1,
    points: [[86, 60], [75, 65], [77, 69], [85, 66]],
  },
];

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

function pointInPolygon(x, y, points) {
  let inside = false;
  for (let i = 0, j = points.length - 1; i < points.length; j = i, i += 1) {
    const xi = points[i][0];
    const yi = points[i][1];
    const xj = points[j][0];
    const yj = points[j][1];
    const intersects =
      yi > y !== yj > y && x < ((xj - xi) * (y - yi)) / (yj - yi) + xi;
    if (intersects) {
      inside = !inside;
    }
  }
  return inside;
}

function sampleMarkAt(x, y) {
  let pr = 0;
  let pg = 0;
  let pb = 0;
  let a = 0;

  for (let i = 0; i < BASTION_LAYERS.length; i += 1) {
    const layer = BASTION_LAYERS[i];
    if (!pointInPolygon(x, y, layer.points)) {
      continue;
    }
    const sa = layer.alpha;
    const inv = 1 - sa;
    pr = layer.color[0] * sa + pr * inv;
    pg = layer.color[1] * sa + pg * inv;
    pb = layer.color[2] * sa + pb * inv;
    a = sa + a * inv;
  }

  return [pr, pg, pb, a];
}

function renderShieldPng(size) {
  const stride = 1 + size * 4;
  const raw = Buffer.alloc(stride * size);
  const sub = 4;
  const samples = sub * sub;
  const scale = 128 / size;

  for (let y = 0; y < size; y += 1) {
    const rowOffset = y * stride;
    raw[rowOffset] = 0; // Filter type 0 (None)

    for (let x = 0; x < size; x += 1) {
      let prSum = 0;
      let pgSum = 0;
      let pbSum = 0;
      let aSum = 0;

      for (let sy = 0; sy < sub; sy += 1) {
        const my = (y + (sy + 0.5) / sub) * scale;
        for (let sx = 0; sx < sub; sx += 1) {
          const mx = (x + (sx + 0.5) / sub) * scale;
          const [pr, pg, pb, a] = sampleMarkAt(mx, my);
          prSum += pr;
          pgSum += pg;
          pbSum += pb;
          aSum += a;
        }
      }

      const pxOffset = rowOffset + 1 + x * 4;
      if (aSum === 0) {
        raw[pxOffset] = 0;
        raw[pxOffset + 1] = 0;
        raw[pxOffset + 2] = 0;
        raw[pxOffset + 3] = 0;
      } else {
        raw[pxOffset] = Math.round(prSum / aSum);
        raw[pxOffset + 1] = Math.round(pgSum / aSum);
        raw[pxOffset + 2] = Math.round(pbSum / aSum);
        raw[pxOffset + 3] = Math.round((aSum / samples) * 255);
      }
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
