"use strict";

// Minimal, dependency-free extraction of one named file from a .tar.gz or .zip archive.
// Only the requested entry is ever written, so path traversal in archives cannot escape.

const fs = require("fs");
const zlib = require("zlib");

const MAX_ENTRY_BYTES = 512 * 1024 * 1024;
const BLOCK = 512;

const readOctal = (buf, start, len) => {
  const s = buf.toString("ascii", start, start + len).replace(/\0.*$/, "").trim();
  return s ? parseInt(s, 8) : 0;
};

const cString = (buf, start, len) => buf.toString("utf8", start, start + len).replace(/\0.*$/, "");

const baseName = (p) => p.replace(/\\/g, "/").split("/").filter(Boolean).pop() || "";

const extractFromTarGz = (archivePath, entryName) => {
  const tar = zlib.gunzipSync(fs.readFileSync(archivePath), { maxOutputLength: MAX_ENTRY_BYTES * 2 });
  let offset = 0;
  let longName = null;
  let paxPath = null;
  while (offset + BLOCK <= tar.length) {
    const header = tar.subarray(offset, offset + BLOCK);
    if (header.every((b) => b === 0)) break;
    const size = readOctal(header, 124, 12);
    const type = String.fromCharCode(header[156] || 48);
    const prefix = cString(header, 345, 155);
    let name = cString(header, 0, 100);
    if (prefix) name = `${prefix}/${name}`;
    if (longName) name = longName;
    if (paxPath) name = paxPath;
    const dataStart = offset + BLOCK;
    const data = tar.subarray(dataStart, dataStart + size);
    offset = dataStart + Math.ceil(size / BLOCK) * BLOCK;

    if (type === "L") {
      longName = cString(data, 0, data.length);
      continue;
    }
    if (type === "x") {
      const m = /\d+ path=([^\n]*)\n/.exec(data.toString("utf8"));
      paxPath = m ? m[1] : null;
      continue;
    }
    longName = null;
    paxPath = null;
    if ((type === "0" || type === "\0") && baseName(name) === entryName) {
      if (size > MAX_ENTRY_BYTES) throw new Error(`Archive entry ${entryName} is too large`);
      return Buffer.from(data);
    }
  }
  throw new Error(`${entryName} not found in archive`);
};

const EOCD_SIG = 0x06054b50;
const CEN_SIG = 0x02014b50;
const LOC_SIG = 0x04034b50;

const extractFromZip = (archivePath, entryName) => {
  const zip = fs.readFileSync(archivePath);
  let eocd = -1;
  for (let i = zip.length - 22; i >= Math.max(0, zip.length - 22 - 0xffff); i--) {
    if (zip.readUInt32LE(i) === EOCD_SIG) {
      eocd = i;
      break;
    }
  }
  if (eocd < 0) throw new Error("Invalid zip archive (no end of central directory)");
  const entries = zip.readUInt16LE(eocd + 10);
  let ptr = zip.readUInt32LE(eocd + 16);
  for (let n = 0; n < entries; n++) {
    if (zip.readUInt32LE(ptr) !== CEN_SIG) throw new Error("Invalid zip central directory");
    const method = zip.readUInt16LE(ptr + 10);
    const compSize = zip.readUInt32LE(ptr + 20);
    const size = zip.readUInt32LE(ptr + 24);
    const nameLen = zip.readUInt16LE(ptr + 28);
    const extraLen = zip.readUInt16LE(ptr + 30);
    const commentLen = zip.readUInt16LE(ptr + 32);
    const localOffset = zip.readUInt32LE(ptr + 42);
    const name = zip.toString("utf8", ptr + 46, ptr + 46 + nameLen);
    ptr += 46 + nameLen + extraLen + commentLen;
    if (baseName(name) !== entryName || name.endsWith("/")) continue;
    if (size > MAX_ENTRY_BYTES) throw new Error(`Archive entry ${entryName} is too large`);
    if (zip.readUInt32LE(localOffset) !== LOC_SIG) throw new Error("Invalid zip local header");
    const dataStart = localOffset + 30 + zip.readUInt16LE(localOffset + 26) + zip.readUInt16LE(localOffset + 28);
    const raw = zip.subarray(dataStart, dataStart + compSize);
    if (method === 0) return Buffer.from(raw);
    if (method === 8) {
      const out = zlib.inflateRawSync(raw, { maxOutputLength: MAX_ENTRY_BYTES });
      if (out.length !== size) throw new Error("Zip entry size mismatch");
      return out;
    }
    throw new Error(`Unsupported zip compression method ${method}`);
  }
  throw new Error(`${entryName} not found in archive`);
};

const extractEntry = (archivePath, entryName) =>
  archivePath.endsWith(".zip") ? extractFromZip(archivePath, entryName) : extractFromTarGz(archivePath, entryName);

module.exports = { extractEntry };
