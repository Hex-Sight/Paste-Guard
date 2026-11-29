"use strict";
/*
 * Builds the Paste Guard folder to load in Chrome: the manifest, the guard and the detector and
 * mask files, all from src. The result goes to dist (not committed).
 *
 * zip() packs the same files into one download (a plain zip, files stored as is) inside a
 * folder named hexsight-paste-guard. Write it with:
 *   node build.js --zip hexsight-paste-guard.zip
 */
const fs = require("fs");
const path = require("path");

const SRC = path.join(__dirname, "src");
const FILES = [[SRC, "manifest.json"], [SRC, "detect-bip39.js"], [SRC, "detect-keys.js"], [SRC, "detect.js"], [SRC, "mask.js"], [SRC, "guard.js"]];

function build(out) {
  out = out || path.join(__dirname, "dist");
  fs.rmSync(out, { recursive: true, force: true });
  fs.mkdirSync(out, { recursive: true });
  for (const [dir, name] of FILES) fs.copyFileSync(path.join(dir, name), path.join(out, name));
  return out;
}

// ---- a small zip writer: stored files, a fixed date, so the same files give the same bytes ----
// No folder inside the zip: unzipping makes one folder named after the zip, with manifest.json at
// its top, which is the folder the browser's Load unpacked needs (Windows nests a named one).
const FOLDER = "";
const CRC = new Int32Array(256).map((_, n) => { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; return c; });
function crc32(buf) { let c = -1; for (let i = 0; i < buf.length; i++) c = CRC[(c ^ buf[i]) & 0xff] ^ (c >>> 8); return (c ^ -1) >>> 0; }
const DOS_TIME = 0, DOS_DATE = ((2026 - 1980) << 9) | (1 << 5) | 1;  // Jan 1, 2026

function zip() {
  const locals = [], centrals = [];
  let offset = 0;
  for (const [dir, file] of FILES) {
    const data = fs.readFileSync(path.join(dir, file)), name = Buffer.from(FOLDER + file, "utf8"), crc = crc32(data);
    const head = Buffer.alloc(30);
    head.writeUInt32LE(0x04034b50, 0); head.writeUInt16LE(10, 4); head.writeUInt16LE(0x0800, 6); head.writeUInt16LE(0, 8);
    head.writeUInt16LE(DOS_TIME, 10); head.writeUInt16LE(DOS_DATE, 12); head.writeUInt32LE(crc, 14);
    head.writeUInt32LE(data.length, 18); head.writeUInt32LE(data.length, 22); head.writeUInt16LE(name.length, 26); head.writeUInt16LE(0, 28);
    const cen = Buffer.alloc(46);
    cen.writeUInt32LE(0x02014b50, 0); cen.writeUInt16LE(20, 4); cen.writeUInt16LE(10, 6); cen.writeUInt16LE(0x0800, 8); cen.writeUInt16LE(0, 10);
    cen.writeUInt16LE(DOS_TIME, 12); cen.writeUInt16LE(DOS_DATE, 14); cen.writeUInt32LE(crc, 16);
    cen.writeUInt32LE(data.length, 20); cen.writeUInt32LE(data.length, 24); cen.writeUInt16LE(name.length, 28);
    cen.writeUInt32LE(offset, 42);
    locals.push(head, name, data);
    centrals.push(cen, name);
    offset += head.length + name.length + data.length;
  }
  const dir = Buffer.concat(centrals), end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(FILES.length, 8); end.writeUInt16LE(FILES.length, 10);
  end.writeUInt32LE(dir.length, 12); end.writeUInt32LE(offset, 16);
  return Buffer.concat(locals.concat([dir, end]));
}
// The source files a zip is made from, so a server can rebuild it only when one changes.
function inputs() { return FILES.map(([dir, file]) => path.join(dir, file)); }

module.exports = { build, zip, inputs, FILES, FOLDER };

if (require.main === module) {
  const at = process.argv.indexOf("--zip");
  if (at >= 0) {
    const out = process.argv[at + 1];
    if (!out) throw new Error("--zip needs a file to write");
    fs.writeFileSync(out, zip());
    console.log("wrote " + out);
  } else console.log("built " + build(process.argv[2]));
}
