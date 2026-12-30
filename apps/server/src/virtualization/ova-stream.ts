/**
 * Streaming POSIX USTAR (.ova) writer: members are headers + file streams written with backpressure, so an archive of
 * any size is built without holding a disk in memory. Byte-compatible with `buildUstarTarArchive` for members under
 * 8 GiB; larger members use the GNU/star base-256 size field (read by GNU tar, bsdtar/libarchive and Python tarfile).
 */
import crypto from "node:crypto";
import fs from "node:fs";
import { Transform } from "node:stream";
import { pipeline } from "node:stream/promises";

export type OvaMember = { name: string; content: Buffer } | { name: string; path: string; size: number };

const OCTAL_SIZE_MAX = 0o77777777777; // 11 octal digits

export function ustarHeader(name: string, size: number, mtimeSec = Math.floor(Date.now() / 1000)): Buffer {
  const nameBytes = Buffer.from(name, "utf8");
  if (nameBytes.length === 0 || nameBytes.length > 100) throw new Error(`USTAR entry name length invalid: "${name}"`);
  if (!Number.isSafeInteger(size) || size < 0) throw new Error(`USTAR entry size invalid: ${size}`);
  const header = Buffer.alloc(512, 0);
  nameBytes.copy(header, 0);
  header.write("0000644\0", 100, 8, "ascii");
  header.write("0000000\0", 108, 8, "ascii");
  header.write("0000000\0", 116, 8, "ascii");
  if (size <= OCTAL_SIZE_MAX) {
    header.write(`${size.toString(8).padStart(11, "0")}\0`, 124, 12, "ascii");
  } else {
    // base-256: high bit of the first byte set, big-endian value in the remaining 11 bytes
    header[124] = 0x80;
    let v = BigInt(size);
    for (let i = 135; i > 124; i--) {
      header[i] = Number(v & 0xffn);
      v >>= 8n;
    }
  }
  header.write(`${mtimeSec.toString(8).padStart(11, "0")}\0`, 136, 12, "ascii");
  header.fill(0x20, 148, 156);
  header.write("0", 156, 1, "ascii");
  header.write("ustar\0", 257, 6, "ascii");
  header.write("00", 263, 2, "ascii");
  header.write("opensphere\0", 265, 11, "ascii");
  header.write("opensphere\0", 297, 11, "ascii");
  header.write("0000000\0", 329, 8, "ascii");
  header.write("0000000\0", 337, 8, "ascii");
  let checksum = 0;
  for (let i = 0; i < 512; i++) checksum += header[i]!;
  header.write(`${checksum.toString(8).padStart(6, "0")}\0 `, 148, 8, "ascii");
  return header;
}

/** Write `members` as a USTAR archive to `outPath`; returns its size and SHA-256 (computed while writing). */
export async function writeOvaStreaming(outPath: string, members: OvaMember[]): Promise<{ bytes: number; sha256: string }> {
  const hash = crypto.createHash("sha256");
  let bytes = 0;
  const ws = fs.createWriteStream(outPath, { mode: 0o600 });
  const failed = new Promise<never>((_, reject) => ws.once("error", reject));
  failed.catch(() => undefined);
  const write = async (buf: Buffer) => {
    hash.update(buf);
    bytes += buf.length;
    if (!ws.write(buf)) await Promise.race([new Promise<void>((r) => ws.once("drain", () => r())), failed]);
  };
  try {
    for (const m of members) {
      const size = "content" in m ? m.content.length : m.size;
      await write(ustarHeader(m.name, size));
      if ("content" in m) {
        await write(m.content);
      } else {
        let seen = 0;
        const tap = new Transform({
          transform(chunk: Buffer, _enc, cb) {
            hash.update(chunk);
            seen += chunk.length;
            cb(null, chunk);
          },
        });
        await pipeline(fs.createReadStream(m.path), tap, ws, { end: false });
        if (seen !== size) throw new Error(`OVA member ${m.name} changed while archiving (${seen} != ${size} bytes)`);
        bytes += seen;
      }
      const rem = size % 512;
      if (rem) await write(Buffer.alloc(512 - rem, 0));
    }
    await write(Buffer.alloc(1024, 0));
    await Promise.race([new Promise<void>((resolve) => ws.end(() => resolve())), failed]);
  } catch (err) {
    ws.destroy();
    throw err;
  }
  return { bytes, sha256: hash.digest("hex") };
}
