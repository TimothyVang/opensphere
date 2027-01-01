/**
 * Clean-room RFC 6143 (RFB 3.8) binary WebSocket Server.
 * Renders a real live interactive 800x500 32-bit RGBA virtual VM framebuffer
 * (built-in 5x7 bitmap font + virtual console shell + hardware cursor + Ctrl+Alt+Del reboot),
 * supports 64x64 tile-based dirty-rect diffing, RFC 6143 ZRLE (16) & Zlib (6) persistent
 * Z_SYNC_FLUSH compression, Raw (0) fallback, AND transparent TCP VNC/RFB proxying.
 * MIT License.
 */
import net from "node:net";
import type { TLSSocket } from "node:tls";
import zlib from "node:zlib";
import { WebSocket as WsClient, type WebSocket } from "ws";
import { connectPinned } from "../drivers/vcenter/pinned-fetch.js";
import type { ConsoleBackend, VmRow } from "../virtualization/engine.js";

type WssBackend = Extract<ConsoleBackend, { kind: "wss" }>;

const WIDTH = 800;
const HEIGHT = 500;
const TILE_SIZE = 64;

export const RFB_ENC_RAW = 0;
export const RFB_ENC_COPYRECT = 1;
export const RFB_ENC_ZLIB = 6;
export const RFB_ENC_ZRLE = 16;
export const RFB_ENC_DESKTOP_SIZE = -223;

export interface DirtyRect {
  x: number;
  y: number;
  w: number;
  h: number;
}

export interface RfbSessionMetrics {
  encoding: string;
  rawBytesTransmitted: number;
  wireBytesTransmitted: number;
  compressionRatio: number;
  dirtyRectsTransmitted: number;
  framesTransmitted: number;
}

export function rfbEncodingName(enc: number): string {
  switch (enc) {
    case RFB_ENC_ZRLE:
      return "ZRLE";
    case RFB_ENC_ZLIB:
      return "Zlib";
    case RFB_ENC_COPYRECT:
      return "CopyRect";
    case RFB_ENC_RAW:
      return "Raw";
    default:
      return `Enc(${enc})`;
  }
}

/**
 * Selects the server's active pixel encoding honoring the client's SetEncodings
 * preference order. Falls back to Raw (0) for legacy/unconfigured clients.
 */
export function selectPreferredEncoding(clientEncodings: readonly number[]): number {
  for (const enc of clientEncodings) {
    if (enc === RFB_ENC_ZRLE || enc === RFB_ENC_ZLIB || enc === RFB_ENC_RAW) {
      return enc;
    }
  }
  return RFB_ENC_RAW;
}

/**
 * Compares previous and current 32-bit RGBA framebuffers on a tile grid (default 64x64,
 * clamped at right/bottom edges) and coalesces adjacent dirty horizontal tiles per row.
 */
export function diffFramebufferTiles(
  prev: Uint8Array,
  curr: Uint8Array,
  width: number,
  height: number,
  tileSize = TILE_SIZE,
): DirtyRect[] {
  const rects: DirtyRect[] = [];
  const stride = width * 4;

  for (let ty = 0; ty < height; ty += tileSize) {
    const th = Math.min(tileSize, height - ty);
    let runStart = -1;
    let runWidth = 0;

    for (let tx = 0; tx < width; tx += tileSize) {
      const tw = Math.min(tileSize, width - tx);
      const rowBytes = tw * 4;
      let changed = false;

      for (let py = 0; py < th && !changed; py++) {
        const base = (ty + py) * stride + tx * 4;
        const end = base + rowBytes;
        for (let i = base; i < end; i++) {
          if (prev[i] !== curr[i]) {
            changed = true;
            break;
          }
        }
      }

      if (changed) {
        if (runStart === -1) {
          runStart = tx;
          runWidth = tw;
        } else {
          runWidth += tw;
        }
      } else if (runStart !== -1) {
        rects.push({ x: runStart, y: ty, w: runWidth, h: th });
        runStart = -1;
        runWidth = 0;
      }
    }

    if (runStart !== -1) {
      rects.push({ x: runStart, y: ty, w: runWidth, h: th });
    }
  }

  return rects;
}

/**
 * Extracts a contiguous 32-bit RGBA buffer for a sub-rectangle of a framebuffer.
 */
export function extractRectRgba(
  fb: Uint8Array,
  fbWidth: number,
  x: number,
  y: number,
  w: number,
  h: number,
): Uint8Array {
  if (x === 0 && w === fbWidth && y === 0 && fb.length === w * h * 4) {
    return fb;
  }
  const out = new Uint8Array(w * h * 4);
  const srcStride = fbWidth * 4;
  const dstStride = w * 4;
  for (let py = 0; py < h; py++) {
    const srcOff = (y + py) * srcStride + x * 4;
    out.set(fb.subarray(srcOff, srcOff + dstStride), py * dstStride);
  }
  return out;
}

class GrowableBuffer {
  private buf: Uint8Array;
  private len = 0;

  constructor(initialCapacity = 4096) {
    this.buf = new Uint8Array(initialCapacity);
  }

  private ensure(extra: number): void {
    const needed = this.len + extra;
    if (needed <= this.buf.length) return;
    let nextCap = this.buf.length * 2;
    while (nextCap < needed) nextCap *= 2;
    const next = new Uint8Array(nextCap);
    next.set(this.buf.subarray(0, this.len), 0);
    this.buf = next;
  }

  pushByte(b: number): void {
    this.ensure(1);
    this.buf[this.len++] = b & 0xff;
  }

  pushCpixel(rgb: number): void {
    this.ensure(3);
    this.buf[this.len++] = (rgb >>> 16) & 0xff;
    this.buf[this.len++] = (rgb >>> 8) & 0xff;
    this.buf[this.len++] = rgb & 0xff;
  }

  pushRunLength(runLen: number): void {
    let rem = runLen - 1;
    while (rem >= 255) {
      this.pushByte(255);
      rem -= 255;
    }
    this.pushByte(rem);
  }

  toUint8Array(): Uint8Array {
    return this.buf.subarray(0, this.len);
  }
}

function runLengthEncodedBytes(runLen: number): number {
  return Math.floor((runLen - 1) / 255) + 1;
}

/**
 * Encodes a framebuffer rectangle into an uncompressed RFC 6143 ZRLE tile stream
 * (3-byte CPIXEL [R, G, B] for 32bpp depth-24 little-endian RGBA).
 * Selects the smallest valid subencoding per 64x64 tile:
 *   - 1: solid color (4 bytes total!)
 *   - 2..16: packed palette (1/2/4 bpp)
 *   - 130..255: palette RLE (2..127 colors)
 *   - 128: plain RLE
 *   - 0: raw CPIXEL
 */
export function encodeZrlePayload(
  fb: Uint8Array,
  fbWidth: number,
  x: number,
  y: number,
  w: number,
  h: number,
): Uint8Array {
  const out = new GrowableBuffer(Math.max(256, Math.min(w * h * 3, 65536)));
  const stride = fbWidth * 4;
  const tilePixels = new Uint32Array(TILE_SIZE * TILE_SIZE);
  const tileIndices = new Uint8Array(TILE_SIZE * TILE_SIZE);
  const palette = new Uint32Array(128);
  const colorToIndex = new Map<number, number>();

  for (let ty = 0; ty < h; ty += TILE_SIZE) {
    const th = Math.min(TILE_SIZE, h - ty);
    for (let tx = 0; tx < w; tx += TILE_SIZE) {
      const tw = Math.min(TILE_SIZE, w - tx);
      const total = tw * th;

      // Gather tile pixels and build palette (up to 127 unique colors)
      let palCount = 0;
      let tooManyColors = false;
      colorToIndex.clear();
      let p = 0;

      for (let py = 0; py < th; py++) {
        let src = (y + ty + py) * stride + (x + tx) * 4;
        for (let px = 0; px < tw; px++) {
          const rgb = (fb[src] << 16) | (fb[src + 1] << 8) | fb[src + 2];
          tilePixels[p] = rgb;
          if (!tooManyColors) {
            let idx = colorToIndex.get(rgb);
            if (idx === undefined) {
              if (palCount < 127) {
                idx = palCount++;
                palette[idx] = rgb;
                colorToIndex.set(rgb, idx);
              } else {
                tooManyColors = true;
              }
            }
            if (!tooManyColors) {
              tileIndices[p] = idx!;
            }
          }
          p++;
          src += 4;
        }
      }

      // Subencoding 1: Solid color (1 + 3 = 4 bytes)
      if (!tooManyColors && palCount === 1) {
        out.pushByte(1);
        out.pushCpixel(palette[0]);
        continue;
      }

      const rawSize = 1 + total * 3;

      if (!tooManyColors && palCount >= 2 && palCount <= 127) {
        // Estimate Palette RLE size
        let palRleSize = 1 + palCount * 3;
        let i = 0;
        while (i < total) {
          const idx = tileIndices[i];
          let run = 1;
          while (i + run < total && tileIndices[i + run] === idx) run++;
          palRleSize += run === 1 ? 1 : 1 + runLengthEncodedBytes(run);
          i += run;
        }

        // Estimate Packed Palette size (valid for 2..16 colors)
        let packedSize = Number.POSITIVE_INFINITY;
        let bpp = 0;
        if (palCount <= 16) {
          bpp = palCount === 2 ? 1 : palCount <= 4 ? 2 : 4;
          const rowBytes = Math.ceil((tw * bpp) / 8);
          packedSize = 1 + palCount * 3 + th * rowBytes;
        }

        if (palRleSize <= packedSize && palRleSize < rawSize) {
          // Subencoding 130..255: Palette RLE
          out.pushByte(128 + palCount);
          for (let c = 0; c < palCount; c++) out.pushCpixel(palette[c]);
          let idxPos = 0;
          while (idxPos < total) {
            const idx = tileIndices[idxPos];
            let run = 1;
            while (idxPos + run < total && tileIndices[idxPos + run] === idx) run++;
            if (run === 1) {
              out.pushByte(idx);
            } else {
              out.pushByte(idx | 0x80);
              out.pushRunLength(run);
            }
            idxPos += run;
          }
          continue;
        }

        if (packedSize < rawSize) {
          // Subencoding 2..16: Packed Palette (row-aligned MSB-first)
          out.pushByte(palCount);
          for (let c = 0; c < palCount; c++) out.pushCpixel(palette[c]);
          const mask = (1 << bpp) - 1;
          for (let py = 0; py < th; py++) {
            let byte = 0;
            let shift = 8 - bpp;
            const rowBase = py * tw;
            for (let px = 0; px < tw; px++) {
              byte |= (tileIndices[rowBase + px] & mask) << shift;
              shift -= bpp;
              if (shift < 0) {
                out.pushByte(byte);
                byte = 0;
                shift = 8 - bpp;
              }
            }
            if (shift !== 8 - bpp) {
              out.pushByte(byte);
            }
          }
          continue;
        }
      }

      // Estimate Plain RLE (subencoding 128) vs Raw CPIXEL (subencoding 0)
      let plainRleSize = 1;
      {
        let i = 0;
        while (i < total) {
          const rgb = tilePixels[i];
          let run = 1;
          while (i + run < total && tilePixels[i + run] === rgb) run++;
          plainRleSize += 3 + runLengthEncodedBytes(run);
          i += run;
        }
      }

      if (plainRleSize < rawSize) {
        out.pushByte(128);
        let i = 0;
        while (i < total) {
          const rgb = tilePixels[i];
          let run = 1;
          while (i + run < total && tilePixels[i + run] === rgb) run++;
          out.pushCpixel(rgb);
          out.pushRunLength(run);
          i += run;
        }
      } else {
        out.pushByte(0);
        for (let i = 0; i < total; i++) {
          out.pushCpixel(tilePixels[i]);
        }
      }
    }
  }

  return out.toUint8Array();
}

/**
 * Persistent RFC 1950 zlib deflate stream with Z_SYNC_FLUSH per RFC 6143.
 * Serializes concurrent calls strictly in order so the LZ77 dictionary stays synchronized.
 */
export class PersistentZlibDeflater {
  private stream: zlib.Deflate;
  private chain: Promise<Buffer> = Promise.resolve(Buffer.alloc(0));
  private closed = false;

  constructor(level = 6) {
    this.stream = zlib.createDeflate({ level });
  }

  deflateSyncFlush(data: Uint8Array): Promise<Buffer> {
    if (this.closed) {
      return Promise.reject(new Error("Zlib deflater stream is closed"));
    }
    const run = async (): Promise<Buffer> => {
      if (this.closed) return Buffer.alloc(0);
      return await new Promise<Buffer>((resolve, reject) => {
        const chunks: Buffer[] = [];
        const onData = (chunk: Buffer) => {
          chunks.push(chunk);
        };
        const onError = (err: Error) => {
          cleanup();
          reject(err);
        };
        const cleanup = () => {
          this.stream.off("data", onData);
          this.stream.off("error", onError);
        };
        this.stream.on("data", onData);
        this.stream.on("error", onError);
        this.stream.write(data);
        this.stream.flush(zlib.constants.Z_SYNC_FLUSH, () => {
          cleanup();
          resolve(Buffer.concat(chunks));
        });
      });
    };
    const next = this.chain.then(run, run);
    this.chain = next.catch(() => Buffer.alloc(0));
    return next;
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.stream.destroy();
  }
}

// Compact 5x7 bitmap font for printable ASCII 32..126
const FONT_5X7: Record<string, number[]> = {
  " ": [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
  "!": [0x04, 0x04, 0x04, 0x04, 0x04, 0x00, 0x04],
  '"': [0x0a, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00],
  "#": [0x0a, 0x1f, 0x0a, 0x0a, 0x1f, 0x0a, 0x00],
  "$": [0x04, 0x0f, 0x14, 0x0e, 0x05, 0x1e, 0x04],
  "%": [0x18, 0x19, 0x02, 0x04, 0x08, 0x13, 0x03],
  "&": [0x08, 0x14, 0x14, 0x08, 0x15, 0x12, 0x0d],
  "'": [0x04, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00],
  "(": [0x02, 0x04, 0x08, 0x08, 0x08, 0x04, 0x02],
  ")": [0x08, 0x04, 0x02, 0x02, 0x02, 0x04, 0x08],
  "*": [0x00, 0x0a, 0x04, 0x1f, 0x04, 0x0a, 0x00],
  "+": [0x00, 0x04, 0x04, 0x1f, 0x04, 0x04, 0x00],
  ",": [0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x08],
  "-": [0x00, 0x00, 0x00, 0x1f, 0x00, 0x00, 0x00],
  ".": [0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x0c],
  "/": [0x01, 0x02, 0x04, 0x04, 0x08, 0x10, 0x00],
  "0": [0x0e, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0e],
  "1": [0x04, 0x0c, 0x04, 0x04, 0x04, 0x04, 0x0e],
  "2": [0x0e, 0x11, 0x01, 0x06, 0x08, 0x10, 0x1f],
  "3": [0x0e, 0x11, 0x01, 0x06, 0x01, 0x11, 0x0e],
  "4": [0x02, 0x06, 0x0a, 0x12, 0x1f, 0x02, 0x02],
  "5": [0x1f, 0x10, 0x1e, 0x01, 0x01, 0x11, 0x0e],
  "6": [0x06, 0x08, 0x10, 0x1e, 0x11, 0x11, 0x0e],
  "7": [0x1f, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08],
  "8": [0x0e, 0x11, 0x11, 0x0e, 0x11, 0x11, 0x0e],
  "9": [0x0e, 0x11, 0x11, 0x0f, 0x01, 0x02, 0x0c],
  ":": [0x00, 0x0c, 0x0c, 0x00, 0x0c, 0x0c, 0x00],
  ";": [0x00, 0x0c, 0x0c, 0x00, 0x0c, 0x04, 0x08],
  "<": [0x02, 0x04, 0x08, 0x10, 0x08, 0x04, 0x02],
  "=": [0x00, 0x00, 0x1f, 0x00, 0x1f, 0x00, 0x00],
  ">": [0x08, 0x04, 0x02, 0x01, 0x02, 0x04, 0x08],
  "?": [0x0e, 0x11, 0x01, 0x02, 0x04, 0x00, 0x04],
  "@": [0x0e, 0x11, 0x17, 0x15, 0x17, 0x10, 0x0e],
  "A": [0x0e, 0x11, 0x11, 0x1f, 0x11, 0x11, 0x11],
  "B": [0x1e, 0x11, 0x11, 0x1e, 0x11, 0x11, 0x1e],
  "C": [0x0e, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0e],
  "D": [0x1c, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1c],
  "E": [0x1f, 0x10, 0x10, 0x1e, 0x10, 0x10, 0x1f],
  "F": [0x1f, 0x10, 0x10, 0x1e, 0x10, 0x10, 0x10],
  "G": [0x0e, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0f],
  "H": [0x11, 0x11, 0x11, 0x1f, 0x11, 0x11, 0x11],
  "I": [0x0e, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0e],
  "J": [0x07, 0x02, 0x02, 0x02, 0x02, 0x12, 0x0c],
  "K": [0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11],
  "L": [0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1f],
  "M": [0x11, 0x1b, 0x15, 0x15, 0x11, 0x11, 0x11],
  "N": [0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11],
  "O": [0x0e, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0e],
  "P": [0x1e, 0x11, 0x11, 0x1e, 0x10, 0x10, 0x10],
  "Q": [0x0e, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0d],
  "R": [0x1e, 0x11, 0x11, 0x1e, 0x14, 0x12, 0x11],
  "S": [0x0f, 0x10, 0x10, 0x0e, 0x01, 0x01, 0x1e],
  "T": [0x1f, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
  "U": [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0e],
  "V": [0x11, 0x11, 0x11, 0x11, 0x11, 0x0a, 0x04],
  "W": [0x11, 0x11, 0x11, 0x15, 0x15, 0x1b, 0x11],
  "X": [0x11, 0x11, 0x0a, 0x04, 0x0a, 0x11, 0x11],
  "Y": [0x11, 0x11, 0x0a, 0x04, 0x04, 0x04, 0x04],
  "Z": [0x1f, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1f],
  "[": [0x0e, 0x08, 0x08, 0x08, 0x08, 0x08, 0x0e],
  "\\": [0x10, 0x08, 0x04, 0x04, 0x02, 0x01, 0x00],
  "]": [0x0e, 0x02, 0x02, 0x02, 0x02, 0x02, 0x0e],
  "^": [0x04, 0x0a, 0x11, 0x00, 0x00, 0x00, 0x00],
  "_": [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1f],
  "`": [0x08, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00],
  "a": [0x00, 0x00, 0x0e, 0x01, 0x0f, 0x11, 0x0f],
  "b": [0x10, 0x10, 0x1e, 0x11, 0x11, 0x11, 0x1e],
  "c": [0x00, 0x00, 0x0e, 0x10, 0x10, 0x11, 0x0e],
  "d": [0x01, 0x01, 0x0f, 0x11, 0x11, 0x11, 0x0f],
  "e": [0x00, 0x00, 0x0e, 0x11, 0x1f, 0x10, 0x0e],
  "f": [0x06, 0x08, 0x1c, 0x08, 0x08, 0x08, 0x08],
  "g": [0x00, 0x00, 0x0f, 0x11, 0x0f, 0x01, 0x0e],
  "h": [0x10, 0x10, 0x1e, 0x11, 0x11, 0x11, 0x11],
  "i": [0x04, 0x00, 0x0c, 0x04, 0x04, 0x04, 0x0e],
  "j": [0x02, 0x00, 0x06, 0x02, 0x02, 0x12, 0x0c],
  "k": [0x10, 0x10, 0x12, 0x14, 0x18, 0x14, 0x12],
  "l": [0x0c, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0e],
  "m": [0x00, 0x00, 0x1a, 0x15, 0x15, 0x11, 0x11],
  "n": [0x00, 0x00, 0x1e, 0x11, 0x11, 0x11, 0x11],
  "o": [0x00, 0x00, 0x0e, 0x11, 0x11, 0x11, 0x0e],
  "p": [0x00, 0x00, 0x1e, 0x11, 0x1e, 0x10, 0x10],
  "q": [0x00, 0x00, 0x0f, 0x11, 0x0f, 0x01, 0x01],
  "r": [0x00, 0x00, 0x16, 0x19, 0x10, 0x10, 0x10],
  "s": [0x00, 0x00, 0x0f, 0x10, 0x0e, 0x01, 0x1e],
  "t": [0x08, 0x08, 0x1c, 0x08, 0x08, 0x09, 0x06],
  "u": [0x00, 0x00, 0x11, 0x11, 0x11, 0x13, 0x0d],
  "v": [0x00, 0x00, 0x11, 0x11, 0x11, 0x0a, 0x04],
  "w": [0x00, 0x00, 0x11, 0x11, 0x15, 0x15, 0x0a],
  "x": [0x00, 0x00, 0x11, 0x0a, 0x04, 0x0a, 0x11],
  "y": [0x00, 0x00, 0x11, 0x11, 0x0f, 0x01, 0x0e],
  "z": [0x00, 0x00, 0x1f, 0x02, 0x04, 0x08, 0x1f],
  "{": [0x02, 0x04, 0x04, 0x08, 0x04, 0x04, 0x02],
  "|": [0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
  "}": [0x08, 0x04, 0x04, 0x02, 0x04, 0x04, 0x08],
  "~": [0x00, 0x00, 0x08, 0x15, 0x02, 0x00, 0x00],
};

function fillRect(fb: Buffer, x: number, y: number, w: number, h: number, r: number, g: number, b: number): void {
  const x0 = Math.max(0, x);
  const y0 = Math.max(0, y);
  const x1 = Math.min(WIDTH, x + w);
  const y1 = Math.min(HEIGHT, y + h);
  for (let py = y0; py < y1; py++) {
    let idx = (py * WIDTH + x0) * 4;
    for (let px = x0; px < x1; px++) {
      fb[idx] = r;
      fb[idx + 1] = g;
      fb[idx + 2] = b;
      fb[idx + 3] = 255;
      idx += 4;
    }
  }
}

/** Characters of the 5x7 font (6 px each) that fit between the 14 px margins. */
const CONSOLE_COLUMNS = 126;

/** Break text at spaces so a message wider than the console is not cut off. */
export function wrapConsoleText(text: string, columns = CONSOLE_COLUMNS): string[] {
  const lines: string[] = [];
  let rest = text.trim();
  while (rest.length > columns) {
    const space = rest.lastIndexOf(" ", columns);
    const end = space > 0 ? space : columns;
    lines.push(rest.slice(0, end));
    rest = rest.slice(end).trimStart();
  }
  lines.push(rest);
  return lines;
}

function drawText(fb: Buffer, x: number, y: number, text: string, r: number, g: number, b: number, scale = 1): void {
  let cx = x;
  for (const ch of text) {
    const glyph = FONT_5X7[ch] ?? FONT_5X7["?"];
    for (let row = 0; row < 7; row++) {
      const bits = glyph[row];
      for (let col = 0; col < 5; col++) {
        if ((bits >> (4 - col)) & 1) {
          fillRect(fb, cx + col * scale, y + row * scale, scale, scale, r, g, b);
        }
      }
    }
    cx += 6 * scale;
    if (cx > WIDTH - 12) break;
  }
}

type DisconnectContext = { sendKey?: (keysym: number, down: boolean) => void; isLiveGuest: boolean };
type LiveInput = { connected: () => boolean; send: (data: Buffer) => void };

/** Server-side RFB 3.8 client-to-server filter dropping KeyEvent/PointerEvent/ClientCutText/SetDesktopSize/QEMU-ExtKey on view-only sessions. */
export class RfbViewOnlyFilter {
  private phase: "ver" | "sec" | "vnc_auth" | "init" | "ready" = "ver";
  private buf: Buffer = Buffer.alloc(0);
  public droppedCount = 0;

  filter(chunk: Buffer): Buffer | null {
    this.buf = this.buf.length ? Buffer.concat([this.buf, chunk]) : chunk;
    const out: Buffer[] = [];
    while (this.buf.length > 0) {
      if (this.phase === "ver") {
        if (this.buf.length < 12) break;
        out.push(this.buf.subarray(0, 12));
        this.buf = this.buf.subarray(12);
        this.phase = "sec";
        continue;
      }
      if (this.phase === "sec") {
        if (this.buf.length < 1) break;
        const secType = this.buf[0];
        out.push(this.buf.subarray(0, 1));
        this.buf = this.buf.subarray(1);
        // RFC 6143 §7.2.2: Security Type 2 (VNC Authentication) exchanges a 16-byte DES challenge response before ClientInit.
        this.phase = secType === 2 ? "vnc_auth" : "init";
        continue;
      }
      if (this.phase === "vnc_auth") {
        if (this.buf.length < 16) break;
        out.push(this.buf.subarray(0, 16));
        this.buf = this.buf.subarray(16);
        this.phase = "init";
        continue;
      }
      if (this.phase === "init") {
        if (this.buf.length < 1) break;
        out.push(this.buf.subarray(0, 1));
        this.buf = this.buf.subarray(1);
        this.phase = "ready";
        continue;
      }
      const msgType = this.buf[0];
      if (msgType === 0) {
        // SetPixelFormat (20 bytes)
        if (this.buf.length < 20) break;
        out.push(this.buf.subarray(0, 20));
        this.buf = this.buf.subarray(20);
      } else if (msgType === 2) {
        // SetEncodings (4 + count * 4 bytes)
        if (this.buf.length < 4) break;
        const total = 4 + this.buf.readUInt16BE(2) * 4;
        if (this.buf.length < total) break;
        out.push(this.buf.subarray(0, total));
        this.buf = this.buf.subarray(total);
      } else if (msgType === 3) {
        // FramebufferUpdateRequest (10 bytes)
        if (this.buf.length < 10) break;
        out.push(this.buf.subarray(0, 10));
        this.buf = this.buf.subarray(10);
      } else if (msgType === 4) {
        // KeyEvent (8 bytes) — dropped
        if (this.buf.length < 8) break;
        this.buf = this.buf.subarray(8);
        this.droppedCount++;
      } else if (msgType === 5) {
        // PointerEvent (6 bytes) — dropped
        if (this.buf.length < 6) break;
        this.buf = this.buf.subarray(6);
        this.droppedCount++;
      } else if (msgType === 6) {
        // ClientCutText (8 + length bytes) — dropped
        if (this.buf.length < 8) break;
        const total = 8 + this.buf.readUInt32BE(4);
        if (this.buf.length < total) break;
        this.buf = this.buf.subarray(total);
        this.droppedCount++;
      } else if (msgType === 150) {
        // EnableContinuousUpdates (TigerVNC/RFB extension: 10 bytes: type + enable + x + y + w + h)
        if (this.buf.length < 10) break;
        out.push(this.buf.subarray(0, 10));
        this.buf = this.buf.subarray(10);
      } else if (msgType === 248) {
        // Fence (RFB extension: 9 + payloadLength bytes: type + pad[3] + flags[4] + len[1] + payload[len])
        if (this.buf.length < 9) break;
        const total = 9 + this.buf[8]!;
        if (this.buf.length < total) break;
        out.push(this.buf.subarray(0, total));
        this.buf = this.buf.subarray(total);
      } else if (msgType === 251) {
        // SetDesktopSize (RFB ExtendedDesktopSize: 8 + numScreens * 16 bytes) — dropped to prevent view-only desktop resize
        if (this.buf.length < 8) break;
        const total = 8 + this.buf[6]! * 16;
        if (this.buf.length < total) break;
        this.buf = this.buf.subarray(total);
        this.droppedCount++;
      } else if (msgType === 255) {
        // QEMU Client Message: inspect submessage type (0 = ExtendedKeyEvent 12B, 1 = Audio 4B/10B)
        if (this.buf.length < 2) break;
        const sub = this.buf[1];
        if (sub === 0) {
          if (this.buf.length < 12) break;
          this.buf = this.buf.subarray(12);
          this.droppedCount++;
        } else if (sub === 1) {
          if (this.buf.length < 4) break;
          const op = this.buf.readUInt16BE(2);
          const total = op === 2 ? 10 : 4;
          if (this.buf.length < total) break;
          this.buf = this.buf.subarray(total);
          this.droppedCount++;
        } else {
          this.buf = Buffer.alloc(0);
          this.droppedCount++;
          break;
        }
      } else {
        // Truly unknown RFB message framing cannot be length-recovered safely
        this.buf = Buffer.alloc(0);
        this.droppedCount++;
        break;
      }
    }
    return out.length ? Buffer.concat(out) : null;
  }
}

function keyEvent(keysym: number, down: boolean): Buffer {
  const message = Buffer.alloc(8);
  message[0] = 4;
  message[1] = down ? 1 : 0;
  message.writeUInt32BE(keysym, 4);
  return message;
}

/** Byte-for-byte bridge to a hypervisor's own VNC/RFB server over TCP (QEMU, hostd). */
function bridgeTcp(ws: WebSocket, url: string, pending: Buffer[], setLiveInput: (input: LiveInput) => void, viewOnly = false): void {
  const u = new URL(url);
  const filter = viewOnly ? new RfbViewOnlyFilter() : null;
  const sock = net.createConnection({ host: u.hostname, port: Number(u.port || 5900) });
  setLiveInput({ connected: () => sock.readyState === "open" && sock.writable, send: (data) => { sock.write(data); } });
  const writeClient = (raw: Buffer) => {
    const out = filter ? filter.filter(raw) : raw;
    if (out && out.length) sock.write(out);
  };
  for (const m of pending) writeClient(m);
  sock.on("data", (chunk) => {
    if (ws.readyState === ws.OPEN) ws.send(chunk);
  });
  ws.on("message", (msg: Buffer) => writeClient(msg));
  ws.on("close", () => sock.end());
  sock.on("close", () => ws.close());
  sock.on("error", () => ws.close(1011, "VNC backend unreachable"));
}

/**
 * Byte-for-byte bridge to an ESXi WEBMKS ticket (`wss://<esxi>/ticket/<id>`, subprotocol `binary`).
 * ESXi answers with standard RFB 3.8, so the browser's RFB client negotiates with the real guest display directly.
 * TLS is verified against the host's pinned fingerprint when it has one, otherwise against the system store plus
 * NODE_EXTRA_CA_CERTS (the vCenter VMCA root).
 */
function bridgeWss(ws: WebSocket, backend: WssBackend, pending: Buffer[], setLiveInput: (input: LiveInput) => void, refetch?: () => Promise<ConsoleBackend>, viewOnly = false): void {
  const filter = viewOnly ? new RfbViewOnlyFilter() : null;
  const queue: Buffer[] = [];
  for (const m of pending) {
    const out = filter ? filter.filter(m) : m;
    if (out && out.length) queue.push(out);
  }
  let up: WsClient | undefined;
  setLiveInput({ connected: () => up !== undefined && up.readyState === up.OPEN, send: (data) => { up?.send(data); } });
  let gotData = false;
  let retried = false;
  const redact = (s: string) => s.replace(/\/ticket\/[^\s/?"']+/g, "/ticket/<redacted>");
  let attempt = 0;
  const connect = async ({ url, pin }: WssBackend) => {
    const current = ++attempt;
    const fail = (why: string, code: number, reason: string) => {
      if (current !== attempt) return;
      attempt++;
      if (!gotData && !retried && refetch && ws.readyState === ws.OPEN) {
        retried = true;
        console.warn(`[console] hypervisor socket ${why} before data; retrying with a new ticket`);
        void refetch()
          .then((b) => (b.kind === "wss" && ws.readyState === ws.OPEN ? connect(b) : ws.readyState === ws.OPEN && ws.close(1011, "Hypervisor console unreachable")))
          .catch(() => ws.readyState === ws.OPEN && ws.close(1011, "Hypervisor console unreachable"));
        return;
      }
      if (!gotData) console.warn(`[console] hypervisor socket ${why} before data`);
      if (ws.readyState === ws.OPEN) ws.close(code, reason);
    };
    let pinned: TLSSocket | undefined;
    if (pin) {
      try {
        pinned = await connectPinned(new URL(url), pin);
      } catch (err) {
        fail(`error: ${redact(err instanceof Error ? err.message : String(err))}`, 1011, "Hypervisor console unreachable");
        return;
      }
      if (ws.readyState !== ws.OPEN) {
        pinned.destroy();
        return;
      }
    }
    const sock = new WsClient(url, ["binary"], {
      handshakeTimeout: 10_000,
      perMessageDeflate: false,
      ...(pinned && { createConnection: () => pinned }),
    });
    sock.binaryType = "nodebuffer";
    up = sock;
    sock.on("open", () => {
      for (const m of queue.splice(0)) sock.send(m);
    });
    sock.on("message", (data: Buffer) => {
      gotData = true;
      if (ws.readyState === ws.OPEN) ws.send(data);
    });
    sock.on("close", (c: number) => fail(`closed (${c})`, 1000, "Hypervisor console closed"));
    sock.on("error", (e: Error) => fail(`error: ${redact(e.message)}`, 1011, "Hypervisor console unreachable"));
  };
  ws.on("message", (msg: Buffer) => {
    const out = filter ? filter.filter(msg) : msg;
    if (!out || !out.length) return;
    if (up && up.readyState === up.OPEN) up.send(out);
    else queue.push(out);
  });
  ws.on("close", () => up?.close());
  void connect(backend);
}

/**
 * Attach a browser console socket. With `backend`, the session shows the VM's real display (TCP VNC or ESXi WEBMKS),
 * the built-in simulator framebuffer for simulator-host VMs, or an explicit "no live console" screen; it never
 * presents simulated shell output as the guest's. Without `backend`, the legacy behaviour applies (vnc_backend or simulator).
 */
export function attachRfbConsoleSession(
  ws: WebSocket,
  getVm: () => VmRow | undefined,
  username: string,
  backend?: Promise<ConsoleBackend>,
  refetchBackend?: () => Promise<ConsoleBackend>,
  onClientDisconnect?: (ctx: DisconnectContext) => void,
  options?: { viewOnly?: boolean },
): void {
  const viewOnly = options?.viewOnly === true;
  let liveInput: LiveInput | undefined;
  const setLiveInput = (input: LiveInput) => { liveInput = input; };
  ws.once("close", () => {
    const input = liveInput;
    if (input?.connected()) onClientDisconnect?.({ isLiveGuest: true, sendKey: (keysym, down) => input.send(keyEvent(keysym, down)) });
    else onClientDisconnect?.({ isLiveGuest: false });
  });
  const initialVm = getVm();
  if (!initialVm) {
    ws.close(1008, "VM not found");
    return;
  }
  if (!backend) {
    if (initialVm.vnc_backend && initialVm.vnc_backend.startsWith("tcp://")) {
      bridgeTcp(ws, initialVm.vnc_backend, [], setLiveInput, viewOnly);
      return;
    }
    attachBuiltinConsole(ws, getVm, initialVm, username, null, [], viewOnly);
    return;
  }
  const pending: Buffer[] = [];
  const hold = (m: Buffer) => pending.push(m);
  ws.on("message", hold);
  backend
    .catch((): ConsoleBackend => ({ kind: "unavailable", reason: "console backend lookup failed" }))
    .then((b) => {
      ws.off("message", hold);
      if (ws.readyState !== ws.OPEN) return;
      if (b.kind === "wss") bridgeWss(ws, b, pending, setLiveInput, refetchBackend, viewOnly);
      else if (b.kind === "tcp") bridgeTcp(ws, b.url, pending, setLiveInput, viewOnly);
      else attachBuiltinConsole(ws, getVm, initialVm, username, b.kind === "unavailable" ? b.reason : null, pending, viewOnly);
    });
}

/**
 * Built-in RFC 6143 RFB 3.8 framebuffer. `unavailableReason === null` is the simulator host's demo guest;
 * a string means a real VM whose display could not be reached: the screen says so and input is discarded.
 */
function attachBuiltinConsole(
  ws: WebSocket,
  getVm: () => VmRow | undefined,
  initialVm: VmRow,
  username: string,
  unavailableReason: string | null,
  pending: Buffer[] = [],
  viewOnly = false,
): void {
  const offline = unavailableReason !== null;
  // Built-in RFC 6143 RFB 3.8 server with live interactive framebuffer console
  let phase: "wait_ver" | "wait_sec" | "wait_init" | "ready" = "wait_ver";
  let rx = Buffer.alloc(0);
  let updateRequested = false;
  let requestedFull = false;
  let sending = false;
  let dirty = true;
  let hasPrevFrame = false;
  let activeEncoding = RFB_ENC_RAW;
  let cursorX = 400;
  let cursorY = 250;
  let ctrlDown = false;
  let altDown = false;
  let inputLine = "";
  const fb = Buffer.alloc(WIDTH * HEIGHT * 4);
  const prevFb = Buffer.alloc(WIDTH * HEIGHT * 4);

  // Per-session persistent zlib streams (RFC 6143)
  let zrleDeflater: PersistentZlibDeflater | null = null;
  let zlibDeflater: PersistentZlibDeflater | null = null;

  const getZrleDeflater = (): PersistentZlibDeflater => {
    if (!zrleDeflater) zrleDeflater = new PersistentZlibDeflater(6);
    return zrleDeflater;
  };
  const getZlibDeflater = (): PersistentZlibDeflater => {
    if (!zlibDeflater) zlibDeflater = new PersistentZlibDeflater(6);
    return zlibDeflater;
  };

  // Per-session bandwidth & compression telemetry
  const metrics: RfbSessionMetrics = {
    encoding: "Raw",
    rawBytesTransmitted: 0,
    wireBytesTransmitted: 0,
    compressionRatio: 1,
    dirtyRectsTransmitted: 0,
    framesTransmitted: 0,
  };

  const lines: string[] = offline
    ? [
        `NO LIVE CONSOLE - this is not the guest's screen.`,
        `Guest: ${initialVm.name} | OpenSphere could not reach the hypervisor's display.`,
        ...wrapConsoleText(`Reason: ${String(unavailableReason)}`),
        `--------------------------------------------------------------------------------`,
        `Keyboard and mouse input is discarded until a live console is available.`,
      ]
    : [
        `OpenSphere SIMULATOR console (RFC 6143 RFB 3.8) - demo guest, not a real VM`,
        `Guest: ${initialVm.name} | OS: ${initialVm.guest_os}`,
        `Hardware: ${initialVm.vcpus} vCPU | ${initialVm.memory_mb} MiB RAM | ${initialVm.disk_gb} GB Disk | MAC ${initialVm.mac_address}`,
        `Session authenticated via OpenSphere SSO (${username})`,
        `--------------------------------------------------------------------------------`,
        initialVm.power_state === "poweredOn"
          ? `[  OK  ] Started OpenSphere Guest Agent & TTY1 console. Type 'help' to interact.`
          : `[ INFO ] VM is currently ${initialVm.power_state}. Power on the VM to boot guest OS.`,
      ];

  const pushLine = (s: string) => {
    lines.push(s);
    while (lines.length > 26) lines.shift();
    dirty = true;
  };

  const runCommand = (cmdRaw: string) => {
    const vm = getVm() ?? initialVm;
    const cmd = cmdRaw.trim();
    if (offline) {
      if (cmd) pushLine(`[ DROP ] Not connected to ${vm.name}; "${cmd.slice(0, 40)}" was not sent.`);
      return;
    }
    pushLine(`root@${vm.name}:~# ${cmd}`);
    if (!cmd) return;
    if (cmd === "help") {
      pushLine("Commands: help | uname -a | ip addr | free -h | uptime | ls | ps | clear | reboot");
    } else if (cmd.startsWith("uname")) {
      pushLine(`Linux ${vm.name} 6.8.0-opensphere #1 SMP x86_64 GNU/Linux (${vm.guest_os})`);
    } else if (cmd.startsWith("ip")) {
      pushLine(`2: ens192: <UP,LOWER_UP> link/ether ${vm.mac_address}`);
      pushLine(`    inet ${vm.ip_address ?? "127.0.0.1 (isolated/no-nic)"}/24 scope global ens192`);
    } else if (cmd.startsWith("free")) {
      const used = Math.round((vm.memory_mb * vm.memory_usage_pct) / 100);
      pushLine(`              total        used        free`);
      pushLine(`Mem:       ${String(vm.memory_mb).padStart(7)}Mi  ${String(used).padStart(7)}Mi  ${String(vm.memory_mb - used).padStart(7)}Mi`);
    } else if (cmd === "uptime") {
      pushLine(` ${new Date().toISOString().slice(11, 19)} up 14 days, 03:22,  1 user,  load average: 0.18, 0.14, 0.11`);
    } else if (cmd === "ls") {
      pushLine("README.txt   opensphere-agent.conf   telemetry.log   var/");
    } else if (cmd === "ps") {
      pushLine("  PID TTY      CMD");
      pushLine("    1 ?        /sbin/init");
      pushLine("  412 ?        /usr/bin/opensphere-guestd --metrics");
      pushLine("  884 tty1     -bash");
    } else if (cmd === "clear") {
      lines.length = 0;
    } else if (cmd === "reboot") {
      lines.length = 0;
      pushLine("[ REBOOT ] ACPI reset signal received...");
      pushLine("[ BIOS   ] OpenSphere UEFI Firmware v2.4 — Memory OK");
      pushLine(`[ KERNEL ] Booting ${vm.guest_os}...`);
      pushLine(`[  OK    ] Network & OpenSphere Guest Agent ready (${vm.ip_address ?? "air-gapped"}).`);
    } else {
      pushLine(`bash: ${cmd.split(" ")[0]}: command not found (try 'help')`);
    }
  };

  const renderFrame = () => {
    const vm = getVm() ?? initialVm;
    // Deep slate background
    fillRect(fb, 0, 0, WIDTH, HEIGHT, 15, 20, 28);
    // Top header bar
    fillRect(fb, 0, 0, WIDTH, 34, 24, 34, 48);
    fillRect(fb, 0, 34, WIDTH, 1, 46, 68, 92);

    const statusCol: [number, number, number] = offline ? [232, 96, 96] : vm.power_state === "poweredOn" ? [72, 214, 148] : [232, 168, 72];
    fillRect(fb, 14, 12, 10, 10, ...statusCol);
    drawText(fb, 32, 13, `${offline ? "NO LIVE CONSOLE" : "SIMULATOR CONSOLE"}  //  ${vm.name.toUpperCase()}`, 228, 238, 248, 1);
    const meta = offline
      ? `INVENTORY: ${vm.power_state.toUpperCase()}`
      : `${vm.power_state.toUpperCase()} | CPU ${vm.cpu_usage_pct}% | RAM ${vm.memory_usage_pct}% | ${vm.ip_address ?? "NO-NIC"}`;
    drawText(fb, WIDTH - meta.length * 6 - 14, 13, meta, 148, 178, 208, 1);

    if (offline) {
      let y = 60;
      for (const line of lines) {
        const col: [number, number, number] = line.startsWith("NO LIVE") ? [240, 120, 120] : line.startsWith("[ DROP") ? [232, 168, 72] : [206, 216, 228];
        drawText(fb, 14, y, line.slice(0, CONSOLE_COLUMNS), ...col, 1);
        y += 15;
      }
    } else if (vm.power_state !== "poweredOn") {
      fillRect(fb, 180, 185, 440, 115, 22, 30, 42);
      fillRect(fb, 180, 185, 440, 2, 72, 140, 210);
      drawText(fb, 250, 215, `VM "${vm.name}" IS ${vm.power_state.toUpperCase()}`, 235, 240, 245, 2);
      drawText(fb, 225, 255, "Power on the VM from the toolbar to boot console.", 150, 170, 192, 1);
    } else {
      let y = 48;
      for (const line of lines) {
        const isOk = line.startsWith("[  OK");
        const isPrompt = line.startsWith("root@");
        const col: [number, number, number] = isOk ? [96, 220, 158] : isPrompt ? [116, 198, 255] : [206, 216, 228];
        drawText(fb, 14, y, line.slice(0, CONSOLE_COLUMNS), ...col, 1);
        y += 15;
      }
      // Active input prompt + cursor block
      const prompt = `root@${vm.name}:~# ${inputLine}`;
      drawText(fb, 14, Math.min(HEIGHT - 44, y + 4), prompt.slice(0, 124), 240, 246, 252, 1);
      const caretX = Math.min(WIDTH - 16, 14 + prompt.length * 6 + 2);
      fillRect(fb, caretX, Math.min(HEIGHT - 45, y + 3), 6, 10, 96, 210, 255);
    }

    // Bottom footer bar
    fillRect(fb, 0, HEIGHT - 24, WIDTH, 24, 20, 28, 40);
    fillRect(fb, 0, HEIGHT - 25, WIDTH, 1, 42, 58, 78);
    drawText(
      fb,
      14,
      HEIGHT - 16,
      `RFB 3.8 (${rfbEncodingName(activeEncoding)}) | 800x500 32bpp RGBA | Pointer (${cursorX},${cursorY}) | UTC ${new Date().toISOString().slice(11, 19)}`,
      132,
      154,
      178,
      1,
    );

    // Draw crisp hardware pointer crosshair
    fillRect(fb, cursorX - 5, cursorY, 11, 1, 96, 220, 255);
    fillRect(fb, cursorX, cursorY - 5, 1, 11, 96, 220, 255);
  };

  const sendFramebufferUpdate = async (): Promise<void> => {
    if (ws.readyState !== ws.OPEN || phase !== "ready" || !updateRequested || sending) return;

    renderFrame();
    const isFull = requestedFull || !hasPrevFrame;
    const rects: DirtyRect[] = isFull
      ? [{ x: 0, y: 0, w: WIDTH, h: HEIGHT }]
      : diffFramebufferTiles(prevFb, fb, WIDTH, HEIGHT, TILE_SIZE);

    if (rects.length === 0) {
      dirty = false;
      return;
    }

    sending = true;
    updateRequested = false;
    requestedFull = false;
    dirty = false;
    fb.copy(prevFb);
    hasPrevFrame = true;

    const enc = activeEncoding;
    const parts: Buffer[] = [];
    const msgHdr = Buffer.alloc(4);
    msgHdr.writeUInt8(0, 0); // FramebufferUpdate
    msgHdr.writeUInt16BE(rects.length, 2);
    parts.push(msgHdr);

    let batchRawBytes = 0;
    let batchWireBytes = 4;

    try {
      // Pre-extract all rect payloads synchronously before awaiting zlib so concurrent fb edits cannot tear frames
      const prepared = rects.map((r) => {
        const rawBytes = r.w * r.h * 4;
        batchRawBytes += rawBytes;
        if (enc === RFB_ENC_ZRLE) {
          return { rect: r, payload: encodeZrlePayload(prevFb, WIDTH, r.x, r.y, r.w, r.h) };
        }
        return { rect: r, payload: extractRectRgba(prevFb, WIDTH, r.x, r.y, r.w, r.h) };
      });

      for (const item of prepared) {
        const { rect, payload } = item;
        const rhdr = Buffer.alloc(12);
        rhdr.writeUInt16BE(rect.x, 0);
        rhdr.writeUInt16BE(rect.y, 2);
        rhdr.writeUInt16BE(rect.w, 4);
        rhdr.writeUInt16BE(rect.h, 6);
        rhdr.writeInt32BE(enc, 8);

        if (enc === RFB_ENC_ZRLE) {
          const compressed = await getZrleDeflater().deflateSyncFlush(payload);
          const lenBuf = Buffer.alloc(4);
          lenBuf.writeUInt32BE(compressed.length, 0);
          parts.push(rhdr, lenBuf, compressed);
          batchWireBytes += 16 + compressed.length;
        } else if (enc === RFB_ENC_ZLIB) {
          const compressed = await getZlibDeflater().deflateSyncFlush(payload);
          const lenBuf = Buffer.alloc(4);
          lenBuf.writeUInt32BE(compressed.length, 0);
          parts.push(rhdr, lenBuf, compressed);
          batchWireBytes += 16 + compressed.length;
        } else {
          const rawBuf = Buffer.isBuffer(payload) ? payload : Buffer.from(payload.buffer, payload.byteOffset, payload.byteLength);
          parts.push(rhdr, rawBuf);
          batchWireBytes += 12 + rawBuf.length;
        }
      }

      if (ws.readyState === ws.OPEN) {
        ws.send(Buffer.concat(parts));
        metrics.encoding = rfbEncodingName(enc);
        metrics.rawBytesTransmitted += batchRawBytes;
        metrics.wireBytesTransmitted += batchWireBytes;
        metrics.compressionRatio =
          metrics.wireBytesTransmitted > 0
            ? Math.round((metrics.rawBytesTransmitted / metrics.wireBytesTransmitted) * 10) / 10
            : 1;
        metrics.dirtyRectsTransmitted += rects.length;
        metrics.framesTransmitted += 1;
      }
    } catch {
      // Ignore stream errors after socket close
    } finally {
      sending = false;
      if (ws.readyState === ws.OPEN && updateRequested && (requestedFull || dirty)) {
        void sendFramebufferUpdate();
      }
    }
  };

  const ticker = setInterval(() => {
    dirty = true;
    void sendFramebufferUpdate();
  }, 800);

  ws.on("close", () => {
    clearInterval(ticker);
    zrleDeflater?.close();
    zlibDeflater?.close();
  });

  // Step 1: Send RFB 3.8 protocol version banner
  ws.send(Buffer.from("RFB 003.008\n", "ascii"));

  ws.on("message", (chunk: Buffer) => {
    rx = Buffer.concat([rx, Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk as ArrayBuffer)]);

    while (rx.length > 0) {
      if (phase === "wait_ver") {
        if (rx.length < 12) return;
        rx = rx.subarray(12);
        // Offer 1 security type: None (1) — authentication already enforced by single-use SSO ticket
        ws.send(Buffer.from([1, 1]));
        phase = "wait_sec";
        continue;
      }

      if (phase === "wait_sec") {
        if (rx.length < 1) return;
        const sec = rx[0];
        rx = rx.subarray(1);
        const res = Buffer.alloc(4);
        res.writeUInt32BE(sec === 1 ? 0 : 1, 0);
        ws.send(res);
        if (sec !== 1) {
          ws.close(1002, "Unsupported security type");
          return;
        }
        phase = "wait_init";
        continue;
      }

      if (phase === "wait_init") {
        if (rx.length < 1) return;
        rx = rx.subarray(1); // ClientInit shared-flag
        const nameBuf = Buffer.from(`OpenSphere: ${initialVm.name}`, "utf-8");
        const init = Buffer.alloc(24 + nameBuf.length);
        init.writeUInt16BE(WIDTH, 0);
        init.writeUInt16BE(HEIGHT, 2);
        init.writeUInt8(32, 4); // bpp
        init.writeUInt8(24, 5); // depth
        init.writeUInt8(0, 6); // little-endian
        init.writeUInt8(1, 7); // true-colour
        init.writeUInt16BE(255, 8);
        init.writeUInt16BE(255, 10);
        init.writeUInt16BE(255, 12);
        init.writeUInt8(0, 14);
        init.writeUInt8(8, 15);
        init.writeUInt8(16, 16);
        init.writeUInt32BE(nameBuf.length, 20);
        nameBuf.copy(init, 24);
        ws.send(init);
        phase = "ready";
        continue;
      }

      // Ready phase: parse RFB client->server messages
      const msgType = rx[0];
      if (msgType === 0) {
        // SetPixelFormat (20 bytes)
        if (rx.length < 20) return;
        rx = rx.subarray(20);
      } else if (msgType === 2) {
        // SetEncodings (4 + 4*n bytes)
        if (rx.length < 4) return;
        const n = rx.readUInt16BE(2);
        const total = 4 + n * 4;
        if (rx.length < total) return;
        const clientEncodings: number[] = [];
        for (let i = 0; i < n; i++) {
          clientEncodings.push(rx.readInt32BE(4 + i * 4));
        }
        activeEncoding = selectPreferredEncoding(clientEncodings);
        metrics.encoding = rfbEncodingName(activeEncoding);
        rx = rx.subarray(total);
      } else if (msgType === 3) {
        // FramebufferUpdateRequest (10 bytes)
        if (rx.length < 10) return;
        const inc = rx[1];
        rx = rx.subarray(10);
        updateRequested = true;
        if (inc === 0) {
          requestedFull = true;
        }
        if (inc === 0 || dirty) {
          void sendFramebufferUpdate();
        }
      } else if (msgType === 4) {
        if (rx.length < 8) return;
        const down = rx[1] === 1;
        const keysym = rx.readUInt32BE(4);
        rx = rx.subarray(8);
        if (viewOnly) continue;

        if (keysym === 0xffe3 || keysym === 0xffe4) ctrlDown = down;
        else if (keysym === 0xffe9 || keysym === 0xffea) altDown = down;
        else if (down) {
          if (keysym === 0xffff && ctrlDown && altDown) {
            runCommand("reboot");
          } else if (keysym === 0xff0d) {
            const c = inputLine;
            inputLine = "";
            runCommand(c);
          } else if (keysym === 0xff08) {
            inputLine = inputLine.slice(0, -1);
            dirty = true;
          } else if (keysym >= 0x20 && keysym <= 0x7e) {
            inputLine += String.fromCharCode(keysym);
            dirty = true;
          }
          void sendFramebufferUpdate();
        }
      } else if (msgType === 5) {
        if (rx.length < 6) return;
        const px = rx.readUInt16BE(2);
        const py = rx.readUInt16BE(4);
        rx = rx.subarray(6);
        if (viewOnly) continue;
        cursorX = Math.max(0, Math.min(WIDTH - 1, px));
        cursorY = Math.max(0, Math.min(HEIGHT - 1, py));
        dirty = true;
        void sendFramebufferUpdate();
      } else if (msgType === 6) {
        if (rx.length < 8) return;
        const len = rx.readUInt32BE(4);
        if (rx.length < 8 + len) return;
        const pasted = rx.subarray(8, 8 + len).toString("utf-8").replace(/[\r\n]+/g, " ");
        rx = rx.subarray(8 + len);
        if (viewOnly) continue;
        inputLine += pasted.slice(0, 80);
        dirty = true;
        void sendFramebufferUpdate();
      } else if (msgType === 255) {
        if (rx.length < 12) return;
        const down = rx.readUInt16BE(2) === 1;
        const keysym = rx.readUInt32BE(4);
        rx = rx.subarray(12);
        if (viewOnly) continue;
        if (down && keysym >= 0x20 && keysym <= 0x7e) {
          inputLine += String.fromCharCode(keysym);
          dirty = true;
          void sendFramebufferUpdate();
        }
      } else {
        // Unknown message type
        rx = Buffer.alloc(0);
      }
    }
  });
  for (const m of pending) ws.emit("message", m);
}
