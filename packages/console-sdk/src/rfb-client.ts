/**
 * Clean-room RFC 6143 (RFB 3.8) binary WebSocket client.
 * Supports ZRLE (16), Zlib (6), CopyRect (1), Raw (0), and DesktopSize (-223) pseudo-encoding
 * with a zero-dependency synchronous RFC 1950/1951 streaming zlib inflate state machine.
 * MIT License.
 */

export type ConsoleState = "disconnected" | "connecting" | "handshaking" | "connected" | "error";

export interface ConsoleStats {
  width: number;
  height: number;
  framesReceived: number;
  bytesReceived: number;
  fps: number;
  kbps: number;
  desktopName: string;
  state: ConsoleState;
  encoding: string;
  rawBytesDecoded: number;
  wireBytesReceived: number;
  compressionRatio: number;
  dirtyRects: number;
}

export interface RfbClientCallbacks {
  onStateChange?: (state: ConsoleState, detail?: string) => void;
  onResize?: (width: number, height: number, desktopName: string) => void;
  onFrameRect?: (x: number, y: number, w: number, h: number, rgba: Uint8ClampedArray) => void;
  onCopyRect?: (srcX: number, srcY: number, dstX: number, dstY: number, w: number, h: number) => void;
  onClipboard?: (text: string) => void;
  onStats?: (stats: ConsoleStats) => void;
  preferredEncodings?: number[];
  /** JPEG decoder for Tight JpegCompression rects (default: the browser's createImageBitmap + OffscreenCanvas). */
  decodeJpeg?: (jpeg: Uint8Array, w: number, h: number) => Promise<Uint8ClampedArray>;
  /**
   * Paint a decoded image directly (Tight JPEG rects). When set and `decodeJpeg` is not, JPEGs are decoded with
   * createImageBitmap, all in parallel, and drawn in wire order without a round trip through RGBA arrays.
   */
  onImageRect?: (x: number, y: number, w: number, h: number, image: ImageBitmap) => void;
}

export const RFB_ENC_RAW = 0;
export const RFB_ENC_COPYRECT = 1;
export const RFB_ENC_ZLIB = 6;
export const RFB_ENC_TIGHT = 7;
export const RFB_ENC_ZRLE = 16;
export const RFB_ENC_DESKTOP_SIZE = -223;
/** Tight JPEG quality pseudo-encodings: -32 + level (0-9). ESXi only uses Tight when one is offered. */
export const RFB_ENC_JPEG_QUALITY_9 = -23;

export function encodingName(enc: number): string {
  switch (enc) {
    case RFB_ENC_ZRLE:
      return "ZRLE";
    case RFB_ENC_TIGHT:
      return "Tight";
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

// ============================================================================
// Pure-TypeScript RFC 1950 + RFC 1951 Streaming Zlib Inflater (MIT Clean-Room)
// Supports persistent 32 KiB sliding window across Z_SYNC_FLUSH boundaries.
// ============================================================================

interface HuffTree {
  counts: Int32Array;
  symbols: Uint16Array;
}

const CL_ORDER = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];
const LEN_BASE = [
  3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258,
];
const LEN_EXTRA = [
  0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE = [
  1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145,
  8193, 12289, 16385, 24577,
];
const DIST_EXTRA = [
  0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13,
];

function buildHuffTree(lengths: Uint8Array, count: number): HuffTree {
  const counts = new Int32Array(16);
  for (let i = 0; i < count; i++) {
    counts[lengths[i]]++;
  }
  const offsets = new Int32Array(16);
  for (let len = 1; len < 15; len++) {
    offsets[len + 1] = offsets[len] + counts[len];
  }
  const symbols = new Uint16Array(count);
  for (let sym = 0; sym < count; sym++) {
    const len = lengths[sym];
    if (len !== 0) {
      symbols[offsets[len]++] = sym;
    }
  }
  return { counts, symbols };
}

const FIXED_LIT_TREE: HuffTree = (() => {
  const lengths = new Uint8Array(288);
  lengths.fill(8, 0, 144);
  lengths.fill(9, 144, 256);
  lengths.fill(7, 256, 280);
  lengths.fill(8, 280, 288);
  return buildHuffTree(lengths, 288);
})();

const FIXED_DIST_TREE: HuffTree = (() => {
  const lengths = new Uint8Array(32);
  lengths.fill(5);
  return buildHuffTree(lengths, 32);
})();

export class ZlibInflateStream {
  private window = new Uint8Array(32768);
  private winPos = 0;
  private headerParsed = false;
  private finished = false;
  private bitBuf = 0;
  private bitCount = 0;

  reset(): void {
    this.window.fill(0);
    this.winPos = 0;
    this.headerParsed = false;
    this.finished = false;
    this.bitBuf = 0;
    this.bitCount = 0;
  }

  inflate(chunk: Uint8Array): Uint8Array {
    if (chunk.length === 0) return new Uint8Array(0);
    let pos = 0;
    let out = new Uint8Array(Math.max(4096, chunk.length * 4));
    let outLen = 0;

    const ensureOut = (extra: number): void => {
      const needed = outLen + extra;
      if (needed <= out.length) return;
      let nextCap = out.length * 2;
      while (nextCap < needed) nextCap *= 2;
      const next = new Uint8Array(nextCap);
      next.set(out.subarray(0, outLen), 0);
      out = next;
    };

    const emitByte = (b: number): void => {
      if (outLen >= out.length) ensureOut(1);
      out[outLen++] = b;
      this.window[this.winPos] = b;
      this.winPos = (this.winPos + 1) & 0x7fff;
    };

    const readBit = (): number => {
      if (this.bitCount === 0) {
        if (pos >= chunk.length) throw new Error("Unexpected EOF in deflate bit stream");
        this.bitBuf = chunk[pos++];
        this.bitCount = 8;
      }
      const bit = this.bitBuf & 1;
      this.bitBuf >>>= 1;
      this.bitCount--;
      return bit;
    };

    const readBits = (n: number): number => {
      while (this.bitCount < n) {
        if (pos >= chunk.length) throw new Error("Unexpected EOF in deflate bit stream");
        this.bitBuf |= chunk[pos++] << this.bitCount;
        this.bitCount += 8;
      }
      const val = this.bitBuf & ((1 << n) - 1);
      this.bitBuf >>>= n;
      this.bitCount -= n;
      return val;
    };

    const alignByte = (): void => {
      this.bitBuf = 0;
      this.bitCount = 0;
    };

    const decodeHuff = (tree: HuffTree): number => {
      let code = 0;
      let first = 0;
      let index = 0;
      for (let len = 1; len <= 15; len++) {
        code |= readBit();
        const count = tree.counts[len];
        if (code - count < first) {
          return tree.symbols[index + (code - first)];
        }
        index += count;
        first = (first + count) << 1;
        code <<= 1;
      }
      throw new Error("Invalid Huffman code in deflate stream");
    };

    // Parse RFC 1950 2-byte zlib header once at stream start
    if (!this.headerParsed) {
      if (chunk.length < 2) throw new Error("Truncated zlib header");
      const cmf = chunk[pos++];
      const flg = chunk[pos++];
      if ((cmf & 0x0f) !== 8 || ((cmf << 8) | flg) % 31 !== 0) {
        throw new Error(`Invalid zlib header: 0x${cmf.toString(16)} 0x${flg.toString(16)}`);
      }
      if ((flg & 0x20) !== 0) {
        if (pos + 4 > chunk.length) throw new Error("Truncated zlib FDICT");
        pos += 4;
      }
      this.headerParsed = true;
    }

    while (!this.finished && (pos < chunk.length || this.bitCount >= 3)) {
      const bfinal = readBits(1);
      const btype = readBits(2);

      if (btype === 0) {
        // Stored (uncompressed) block; Z_SYNC_FLUSH ends with a 0-length stored block (00 00 ff ff)
        alignByte();
        if (pos + 4 > chunk.length) throw new Error("Truncated stored block header");
        const len = chunk[pos] | (chunk[pos + 1] << 8);
        const nlen = chunk[pos + 2] | (chunk[pos + 3] << 8);
        pos += 4;
        if ((len ^ 0xffff) !== nlen) {
          throw new Error("Corrupted stored block length check");
        }
        if (pos + len > chunk.length) throw new Error("Truncated stored block payload");
        ensureOut(len);
        for (let i = 0; i < len; i++) {
          emitByte(chunk[pos++]);
        }
      } else if (btype === 1 || btype === 2) {
        let litTree: HuffTree;
        let distTree: HuffTree;

        if (btype === 1) {
          litTree = FIXED_LIT_TREE;
          distTree = FIXED_DIST_TREE;
        } else {
          const hlit = readBits(5) + 257;
          const hdist = readBits(5) + 1;
          const hclen = readBits(4) + 4;
          const clLens = new Uint8Array(19);
          for (let i = 0; i < hclen; i++) {
            clLens[CL_ORDER[i]] = readBits(3);
          }
          const clTree = buildHuffTree(clLens, 19);
          const totalCodes = hlit + hdist;
          const codeLens = new Uint8Array(totalCodes);
          let ci = 0;
          while (ci < totalCodes) {
            const sym = decodeHuff(clTree);
            if (sym < 16) {
              codeLens[ci++] = sym;
            } else if (sym === 16) {
              if (ci === 0) throw new Error("Invalid repeat code 16 at start");
              const rep = readBits(2) + 3;
              const prev = codeLens[ci - 1];
              for (let r = 0; r < rep && ci < totalCodes; r++) codeLens[ci++] = prev;
            } else if (sym === 17) {
              const rep = readBits(3) + 3;
              for (let r = 0; r < rep && ci < totalCodes; r++) codeLens[ci++] = 0;
            } else if (sym === 18) {
              const rep = readBits(7) + 11;
              for (let r = 0; r < rep && ci < totalCodes; r++) codeLens[ci++] = 0;
            } else {
              throw new Error(`Invalid code-length symbol ${sym}`);
            }
          }
          litTree = buildHuffTree(codeLens.subarray(0, hlit), hlit);
          distTree = buildHuffTree(codeLens.subarray(hlit, totalCodes), hdist);
        }

        while (true) {
          const sym = decodeHuff(litTree);
          if (sym < 256) {
            emitByte(sym);
          } else if (sym === 256) {
            break;
          } else {
            const lenIdx = sym - 257;
            if (lenIdx < 0 || lenIdx >= LEN_BASE.length) {
              throw new Error(`Invalid length symbol ${sym}`);
            }
            const length = LEN_BASE[lenIdx] + (LEN_EXTRA[lenIdx] ? readBits(LEN_EXTRA[lenIdx]) : 0);
            const distSym = decodeHuff(distTree);
            if (distSym >= DIST_BASE.length) {
              throw new Error(`Invalid distance symbol ${distSym}`);
            }
            const dist = DIST_BASE[distSym] + (DIST_EXTRA[distSym] ? readBits(DIST_EXTRA[distSym]) : 0);
            ensureOut(length);
            for (let k = 0; k < length; k++) {
              const b = this.window[(this.winPos - dist) & 0x7fff];
              out[outLen++] = b;
              this.window[this.winPos] = b;
              this.winPos = (this.winPos + 1) & 0x7fff;
            }
          }
        }
      } else {
        throw new Error(`Invalid deflate block type ${btype}`);
      }

      if (bfinal === 1) {
        alignByte();
        // Skip optional trailing 4-byte Adler-32 checksum on Z_FINISH streams
        if (pos + 4 <= chunk.length) pos += 4;
        this.finished = true;
        break;
      }
    }

    return out.subarray(0, outLen);
  }
}

/**
 * Decodes an uncompressed RFC 6143 ZRLE payload (3-byte CPIXEL [R, G, B]) into
 * an RGBA Uint8ClampedArray ready for Canvas 2D ImageData.
 * Supports subencodings 0 (raw CPIXEL), 1 (solid), 2..16 (packed palette),
 * 128 (plain RLE), and 130..255 (palette RLE).
 */
export function decodeZrlePayload(payload: Uint8Array, w: number, h: number): Uint8ClampedArray {
  const rgba = new Uint8ClampedArray(w * h * 4);
  let pos = 0;

  const readRunLen = (): number => {
    let run = 1;
    while (true) {
      if (pos >= payload.length) throw new Error("ZRLE unexpected EOF in run length");
      const b = payload[pos++];
      run += b;
      if (b !== 255) break;
    }
    return run;
  };

  for (let ty = 0; ty < h; ty += 64) {
    const th = Math.min(64, h - ty);
    for (let tx = 0; tx < w; tx += 64) {
      const tw = Math.min(64, w - tx);
      if (pos >= payload.length) throw new Error("ZRLE unexpected EOF at tile header");
      const sub = payload[pos++];

      if (sub === 0) {
        // Raw CPIXEL (3 bytes RGB per pixel)
        for (let py = 0; py < th; py++) {
          let dst = ((ty + py) * w + tx) * 4;
          for (let px = 0; px < tw; px++) {
            rgba[dst] = payload[pos++];
            rgba[dst + 1] = payload[pos++];
            rgba[dst + 2] = payload[pos++];
            rgba[dst + 3] = 255;
            dst += 4;
          }
        }
      } else if (sub === 1) {
        // Solid color CPIXEL
        const r = payload[pos++];
        const g = payload[pos++];
        const b = payload[pos++];
        for (let py = 0; py < th; py++) {
          let dst = ((ty + py) * w + tx) * 4;
          for (let px = 0; px < tw; px++) {
            rgba[dst] = r;
            rgba[dst + 1] = g;
            rgba[dst + 2] = b;
            rgba[dst + 3] = 255;
            dst += 4;
          }
        }
      } else if (sub >= 2 && sub <= 16) {
        // Packed palette (1/2/4 bpp, MSB-first, padded per row)
        const palSize = sub;
        const palR = new Uint8Array(palSize);
        const palG = new Uint8Array(palSize);
        const palB = new Uint8Array(palSize);
        for (let i = 0; i < palSize; i++) {
          palR[i] = payload[pos++];
          palG[i] = payload[pos++];
          palB[i] = payload[pos++];
        }
        const bpp = palSize === 2 ? 1 : palSize <= 4 ? 2 : 4;
        const mask = (1 << bpp) - 1;
        for (let py = 0; py < th; py++) {
          let dst = ((ty + py) * w + tx) * 4;
          let byte = 0;
          let bitsLeft = 0;
          for (let px = 0; px < tw; px++) {
            if (bitsLeft === 0) {
              byte = payload[pos++];
              bitsLeft = 8;
            }
            bitsLeft -= bpp;
            const idx = (byte >> bitsLeft) & mask;
            rgba[dst] = palR[idx];
            rgba[dst + 1] = palG[idx];
            rgba[dst + 2] = palB[idx];
            rgba[dst + 3] = 255;
            dst += 4;
          }
        }
      } else if (sub === 128) {
        // Plain RLE
        const total = tw * th;
        let pix = 0;
        while (pix < total) {
          const r = payload[pos++];
          const g = payload[pos++];
          const b = payload[pos++];
          const run = readRunLen();
          for (let k = 0; k < run && pix < total; k++, pix++) {
            const py = (pix / tw) | 0;
            const px = pix - py * tw;
            const dst = ((ty + py) * w + tx + px) * 4;
            rgba[dst] = r;
            rgba[dst + 1] = g;
            rgba[dst + 2] = b;
            rgba[dst + 3] = 255;
          }
        }
      } else if (sub >= 130 && sub <= 255) {
        // Palette RLE
        const palSize = sub - 128;
        const palR = new Uint8Array(palSize);
        const palG = new Uint8Array(palSize);
        const palB = new Uint8Array(palSize);
        for (let i = 0; i < palSize; i++) {
          palR[i] = payload[pos++];
          palG[i] = payload[pos++];
          palB[i] = payload[pos++];
        }
        const total = tw * th;
        let pix = 0;
        while (pix < total) {
          const b0 = payload[pos++];
          const idx = b0 & 0x7f;
          const run = (b0 & 0x80) !== 0 ? readRunLen() : 1;
          const r = palR[idx];
          const g = palG[idx];
          const b = palB[idx];
          for (let k = 0; k < run && pix < total; k++, pix++) {
            const py = (pix / tw) | 0;
            const px = pix - py * tw;
            const dst = ((ty + py) * w + tx + px) * 4;
            rgba[dst] = r;
            rgba[dst + 1] = g;
            rgba[dst + 2] = b;
            rgba[dst + 3] = 255;
          }
        }
      } else {
        throw new Error(`Unsupported ZRLE subencoding ${sub}`);
      }
    }
  }

  return rgba;
}

/** Tight "compact length": 1-3 bytes, 7 bits each, little-endian. Returns null when more bytes are needed. */
function readCompactLength(dv: DataView, off: number): { len: number; size: number } | null {
  if (off >= dv.byteLength) return null;
  const b0 = dv.getUint8(off);
  let len = b0 & 0x7f;
  if (!(b0 & 0x80)) return { len, size: 1 };
  if (off + 1 >= dv.byteLength) return null;
  const b1 = dv.getUint8(off + 1);
  len |= (b1 & 0x7f) << 7;
  if (!(b1 & 0x80)) return { len, size: 2 };
  if (off + 2 >= dv.byteLength) return null;
  len |= dv.getUint8(off + 2) << 14;
  return { len, size: 3 };
}

/** One parsed Tight rectangle (RFB community spec, "Tight Encoding"); pixels are in server byte order. */
type TightRect =
  | { kind: "pixels"; rgba: Uint8ClampedArray }
  | { kind: "jpeg"; data: Uint8Array }
  | { kind: "need-more" };

/**
 * Parse one Tight rectangle body starting at `off` (just after the 12-byte rect header). TPIXELs are 3 bytes (the client
 * only accepts 32bpp/depth-24/8-bit-channel formats). `streams` are the four persistent zlib streams.
 */
export function parseTightRect(
  dv: DataView,
  off: number,
  w: number,
  h: number,
  streams: ZlibInflateStream[],
): { rect: TightRect; consumed: number } {
  const start = off;
  const need = { rect: { kind: "need-more" } as TightRect, consumed: 0 };
  if (off >= dv.byteLength) return need;
  const cc = dv.getUint8(off++);
  const type = cc >> 4;
  const px = (rgba: Uint8ClampedArray, i: number, b: Uint8Array, j: number) => {
    rgba[i] = b[j];
    rgba[i + 1] = b[j + 1];
    rgba[i + 2] = b[j + 2];
    rgba[i + 3] = 255;
  };
  if (type === 0x08) {
    // FillCompression: one TPIXEL
    if (off + 3 > dv.byteLength) return need;
    const c = new Uint8Array(dv.buffer, dv.byteOffset + off, 3);
    const rgba = new Uint8ClampedArray(w * h * 4);
    for (let i = 0; i < rgba.length; i += 4) px(rgba, i, c, 0);
    for (let s = 0; s < 4; s++) if (cc & (1 << s)) streams[s].reset();
    return { rect: { kind: "pixels", rgba }, consumed: off + 3 - start };
  }
  if (type === 0x09) {
    const cl = readCompactLength(dv, off);
    if (!cl || off + cl.size + cl.len > dv.byteLength) return need;
    off += cl.size;
    for (let s = 0; s < 4; s++) if (cc & (1 << s)) streams[s].reset();
    return { rect: { kind: "jpeg", data: new Uint8Array(dv.buffer, dv.byteOffset + off, cl.len).slice() }, consumed: off + cl.len - start };
  }
  if (type & 0x08) throw new Error(`Unsupported Tight compression type 0x${type.toString(16)}`);

  // BasicCompression
  const streamId = type & 0x03;
  let filter = 0;
  if (type & 0x04) {
    if (off >= dv.byteLength) return need;
    filter = dv.getUint8(off++);
  }
  let palette: Uint8Array | null = null;
  let dataSize = w * h * 3;
  if (filter === 1) {
    if (off >= dv.byteLength) return need;
    const n = dv.getUint8(off++) + 1;
    if (off + n * 3 > dv.byteLength) return need;
    palette = new Uint8Array(dv.buffer, dv.byteOffset + off, n * 3).slice();
    off += n * 3;
    dataSize = n === 2 ? h * Math.ceil(w / 8) : w * h;
  } else if (filter !== 0 && filter !== 2) {
    throw new Error(`Unsupported Tight filter ${filter}`);
  }
  let data: Uint8Array;
  if (dataSize < 12) {
    if (off + dataSize > dv.byteLength) return need;
    data = new Uint8Array(dv.buffer, dv.byteOffset + off, dataSize).slice();
    off += dataSize;
    for (let s = 0; s < 4; s++) if (cc & (1 << s)) streams[s].reset();
  } else {
    const cl = readCompactLength(dv, off);
    if (!cl || off + cl.size + cl.len > dv.byteLength) return need;
    off += cl.size;
    for (let s = 0; s < 4; s++) if (cc & (1 << s)) streams[s].reset();
    data = streams[streamId].inflate(new Uint8Array(dv.buffer, dv.byteOffset + off, cl.len));
    off += cl.len;
  }
  if (data.length < dataSize) throw new Error(`Tight rect short decode: ${data.length} < ${dataSize}`);

  const rgba = new Uint8ClampedArray(w * h * 4);
  if (palette) {
    if (palette.length === 6) {
      const rowBytes = Math.ceil(w / 8);
      for (let y = 0; y < h; y++) {
        for (let x = 0; x < w; x++) {
          const bit = (data[y * rowBytes + (x >> 3)] >> (7 - (x & 7))) & 1;
          px(rgba, (y * w + x) * 4, palette, bit * 3);
        }
      }
    } else {
      for (let i = 0; i < w * h; i++) px(rgba, i * 4, palette, data[i] * 3);
    }
  } else if (filter === 2) {
    // Gradient: value = data + clamp(left + up - upleft), per channel
    for (let y = 0; y < h; y++) {
      for (let x = 0; x < w; x++) {
        const i = (y * w + x) * 4;
        for (let c = 0; c < 3; c++) {
          const left = x > 0 ? rgba[i - 4 + c] : 0;
          const up = y > 0 ? rgba[i - w * 4 + c] : 0;
          const ul = x > 0 && y > 0 ? rgba[i - w * 4 - 4 + c] : 0;
          const p = Math.max(0, Math.min(255, left + up - ul));
          rgba[i + c] = (p + data[(y * w + x) * 3 + c]) & 0xff;
        }
        rgba[i + 3] = 255;
      }
    }
  } else {
    for (let i = 0; i < w * h; i++) px(rgba, i * 4, data, i * 3);
  }
  return { rect: { kind: "pixels", rgba }, consumed: off - start };
}

async function browserDecodeJpeg(jpeg: Uint8Array, w: number, h: number): Promise<Uint8ClampedArray> {
  const bmp = await createImageBitmap(new Blob([jpeg as BlobPart], { type: "image/jpeg" }));
  const canvas = new OffscreenCanvas(w, h);
  const ctx = canvas.getContext("2d")!;
  ctx.drawImage(bmp, 0, 0);
  bmp.close();
  return ctx.getImageData(0, 0, w, h).data;
}

class ByteQueue {
  private buf: Uint8Array = new Uint8Array(0);
  private offset = 0;
  private end = 0;

  push(chunk: Uint8Array): void {
    if (chunk.length === 0) return;
    const remaining = this.end - this.offset;
    if (remaining === 0) {
      if (this.buf.length >= chunk.length) {
        this.buf.set(chunk, 0);
        this.offset = 0;
        this.end = chunk.length;
      } else {
        const cap = Math.max(chunk.length, 16_384);
        this.buf = new Uint8Array(cap);
        this.buf.set(chunk, 0);
        this.offset = 0;
        this.end = chunk.length;
      }
      return;
    }
    if (this.end + chunk.length <= this.buf.length) {
      this.buf.set(chunk, this.end);
      this.end += chunk.length;
      return;
    }
    if (remaining + chunk.length <= this.buf.length) {
      this.buf.copyWithin(0, this.offset, this.end);
      this.offset = 0;
      this.end = remaining;
      this.buf.set(chunk, this.end);
      this.end += chunk.length;
      return;
    }
    const nextCap = Math.max(this.buf.length * 2, remaining + chunk.length, 16_384);
    const next = new Uint8Array(nextCap);
    next.set(this.buf.subarray(this.offset, this.end), 0);
    next.set(chunk, remaining);
    this.buf = next;
    this.offset = 0;
    this.end = remaining + chunk.length;
  }

  get length(): number {
    return this.end - this.offset;
  }

  peekView(): DataView {
    return new DataView(this.buf.buffer, this.buf.byteOffset + this.offset, this.end - this.offset);
  }

  readBytes(n: number): Uint8Array {
    const out = this.buf.subarray(this.offset, this.offset + n);
    this.offset += n;
    if (this.offset === this.end) {
      this.offset = 0;
      this.end = 0;
    }
    return out;
  }
}

type Phase = "version" | "sec_types" | "sec_result" | "server_init" | "normal";

export class RfbClient {
  private ws: WebSocket | null = null;
  private queue = new ByteQueue();
  private phase: Phase = "version";
  private state: ConsoleState = "disconnected";
  private width = 0;
  private height = 0;
  private desktopName = "";
  /** The server sends BGRX (red-shift 16) and kept that format: swap to RGBA before painting. */
  private swapRedBlue = false;
  private framesReceived = 0;
  private bytesReceived = 0;
  private windowFrames = 0;
  private windowBytes = 0;
  private activeEncoding = "ZRLE";
  private rawBytesDecoded = 0;
  private wireBytesReceived = 0;
  private dirtyRects = 0;
  private statsTimer: ReturnType<typeof setInterval> | null = null;
  private callbacks: RfbClientCallbacks;

  // Persistent RFC 1950/1951 decompression streams per connection
  private zlibStream = new ZlibInflateStream();
  private zrleStream = new ZlibInflateStream();
  private tightStreams = [new ZlibInflateStream(), new ZlibInflateStream(), new ZlibInflateStream(), new ZlibInflateStream()];
  /** Pending async paints (JPEG decodes). While set, every later paint queues behind it so rects land in wire order. */
  private paintChain: Promise<void> | null = null;

  private paint(fn: () => void | Promise<void>): void {
    if (!this.paintChain) {
      const r = fn();
      if (!(r instanceof Promise)) return;
      this.paintChain = r;
    } else {
      this.paintChain = this.paintChain.then(fn);
    }
    const mine = this.paintChain.catch(() => undefined);
    this.paintChain = mine;
    void mine.then(() => {
      if (this.paintChain === mine) this.paintChain = null;
    });
  }

  // Incremental FramebufferUpdate parsing state
  private pendingRects = 0;
  private inFbUpdate = false;

  constructor(callbacks: RfbClientCallbacks = {}) {
    this.callbacks = callbacks;
  }

  connect(wsUrl: string): void {
    this.disconnect();
    this.queue = new ByteQueue();
    this.zlibStream.reset();
    this.zrleStream.reset();
    for (const s of this.tightStreams) s.reset();
    this.paintChain = null;
    this.phase = "version";
    this.inFbUpdate = false;
    this.pendingRects = 0;
    this.framesReceived = 0;
    this.bytesReceived = 0;
    this.windowFrames = 0;
    this.windowBytes = 0;
    this.rawBytesDecoded = 0;
    this.wireBytesReceived = 0;
    this.dirtyRects = 0;
    this.activeEncoding = "Raw";
    this.setState("connecting");

    const ws = new WebSocket(wsUrl);
    ws.binaryType = "arraybuffer";
    this.ws = ws;

    ws.onopen = () => {
      this.setState("handshaking");
      this.startStatsLoop();
    };

    ws.onmessage = (ev: MessageEvent) => {
      const data = ev.data instanceof ArrayBuffer ? new Uint8Array(ev.data) : new Uint8Array(0);
      if (data.length === 0) return;
      this.bytesReceived += data.length;
      this.windowBytes += data.length;
      this.queue.push(data);
      this.pump();
    };

    ws.onerror = () => {
      this.setState("error", "WebSocket transport error");
    };

    ws.onclose = (ev: CloseEvent) => {
      this.stopStatsLoop();
      if (this.state !== "error") {
        this.setState("disconnected", ev.reason || `code ${ev.code}`);
      }
      this.ws = null;
    };
  }

  disconnect(): void {
    this.stopStatsLoop();
    if (this.ws) {
      try {
        this.ws.close(1000, "client disconnect");
      } catch {
        // ignore close errors
      }
      this.ws = null;
    }
    this.setState("disconnected");
  }

  sendKey(keysym: number, down: boolean): void {
    if (!this.isReady()) return;
    const msg = new Uint8Array(8);
    const dv = new DataView(msg.buffer);
    dv.setUint8(0, 4); // KeyEvent
    dv.setUint8(1, down ? 1 : 0);
    dv.setUint32(4, keysym >>> 0, false);
    this.ws!.send(msg);
  }

  sendPointer(x: number, y: number, buttonMask: number): void {
    if (!this.isReady()) return;
    const cx = Math.max(0, Math.min(this.width - 1, Math.round(x)));
    const cy = Math.max(0, Math.min(this.height - 1, Math.round(y)));
    const msg = new Uint8Array(6);
    const dv = new DataView(msg.buffer);
    dv.setUint8(0, 5); // PointerEvent
    dv.setUint8(1, buttonMask & 0xff);
    dv.setUint16(2, cx, false);
    dv.setUint16(4, cy, false);
    this.ws!.send(msg);
  }

  sendClipboard(text: string): void {
    if (!this.isReady()) return;
    const enc = new TextEncoder().encode(text);
    const msg = new Uint8Array(8 + enc.length);
    const dv = new DataView(msg.buffer);
    dv.setUint8(0, 6); // ClientCutText
    dv.setUint32(4, enc.length, false);
    msg.set(enc, 8);
    this.ws!.send(msg);
  }

  requestUpdate(incremental: boolean): void {
    if (!this.isReady()) return;
    const msg = new Uint8Array(10);
    const dv = new DataView(msg.buffer);
    dv.setUint8(0, 3); // FramebufferUpdateRequest
    dv.setUint8(1, incremental ? 1 : 0);
    dv.setUint16(2, 0, false);
    dv.setUint16(4, 0, false);
    dv.setUint16(6, this.width, false);
    dv.setUint16(8, this.height, false);
    this.ws!.send(msg);
  }

  getStats(): ConsoleStats {
    const compressionRatio =
      this.wireBytesReceived > 0 && this.rawBytesDecoded > 0
        ? Math.round((this.rawBytesDecoded / this.wireBytesReceived) * 10) / 10
        : 1;
    return {
      width: this.width,
      height: this.height,
      framesReceived: this.framesReceived,
      bytesReceived: this.bytesReceived,
      fps: this.windowFrames,
      kbps: Math.round((this.windowBytes * 8) / 1000),
      desktopName: this.desktopName,
      state: this.state,
      encoding: this.activeEncoding,
      rawBytesDecoded: this.rawBytesDecoded,
      wireBytesReceived: this.wireBytesReceived,
      compressionRatio,
      dirtyRects: this.dirtyRects,
    };
  }

  private isReady(): boolean {
    return this.ws !== null && this.ws.readyState === WebSocket.OPEN && this.phase === "normal";
  }

  private setState(state: ConsoleState, detail?: string): void {
    this.state = state;
    this.callbacks.onStateChange?.(state, detail);
  }

  private startStatsLoop(): void {
    this.stopStatsLoop();
    this.statsTimer = setInterval(() => {
      this.callbacks.onStats?.(this.getStats());
      this.windowFrames = 0;
      this.windowBytes = 0;
    }, 1000);
  }

  private stopStatsLoop(): void {
    if (this.statsTimer) {
      clearInterval(this.statsTimer);
      this.statsTimer = null;
    }
  }

  /** Swap bytes 0 and 2 of every pixel in place (BGRX server data to the canvas's RGBA). */
  private toCanvasOrder(rgba: Uint8ClampedArray): Uint8ClampedArray {
    if (!this.swapRedBlue) return rgba;
    for (let i = 0; i + 2 < rgba.length; i += 4) {
      const r = rgba[i + 2];
      rgba[i + 2] = rgba[i];
      rgba[i] = r;
    }
    return rgba;
  }

  private sendEncodingsAndFormat(sendPixelFormat = true): void {
    if (sendPixelFormat) this.sendRgbaPixelFormat();
    this.sendEncodings();
  }

  private sendRgbaPixelFormat(): void {
    // SetPixelFormat: 32bpp, depth 24, little-endian, true-colour, RGBA (R<<0, G<<8, B<<16)
    const pf = new Uint8Array(20);
    const pdv = new DataView(pf.buffer);
    pdv.setUint8(0, 0); // SetPixelFormat
    pdv.setUint8(4, 32); // bits-per-pixel
    pdv.setUint8(5, 24); // depth
    pdv.setUint8(6, 0); // big-endian = false
    pdv.setUint8(7, 1); // true-colour = true
    pdv.setUint16(8, 255, false); // red-max
    pdv.setUint16(10, 255, false); // green-max
    pdv.setUint16(12, 255, false); // blue-max
    pdv.setUint8(14, 0); // red-shift
    pdv.setUint8(15, 8); // green-shift
    pdv.setUint8(16, 16); // blue-shift
    this.ws!.send(pf);
  }

  private sendEncodings(): void {
    // SetEncodings: ZRLE (16), Zlib (6), CopyRect (1), Raw (0), DesktopSize (-223)
    const encs = this.callbacks.preferredEncodings ?? [
      RFB_ENC_ZRLE,
      RFB_ENC_ZLIB,
      RFB_ENC_COPYRECT,
      RFB_ENC_RAW,
      RFB_ENC_DESKTOP_SIZE,
    ];
    const em = new Uint8Array(4 + encs.length * 4);
    const edv = new DataView(em.buffer);
    edv.setUint8(0, 2);
    edv.setUint16(2, encs.length, false);
    encs.forEach((e, i) => edv.setInt32(4 + i * 4, e, false));
    this.ws!.send(em);
  }

  private pump(): void {
    while (this.queue.length > 0) {
      if (this.phase === "version") {
        if (this.queue.length < 12) return;
        const ver = new TextDecoder().decode(this.queue.readBytes(12));
        if (!ver.startsWith("RFB ")) {
          this.setState("error", `Invalid RFB banner: ${ver}`);
          this.disconnect();
          return;
        }
        this.ws!.send(new TextEncoder().encode("RFB 003.008\n"));
        this.phase = "sec_types";
        continue;
      }

      if (this.phase === "sec_types") {
        if (this.queue.length < 1) return;
        const n = this.queue.peekView().getUint8(0);
        if (this.queue.length < 1 + n) return;
        this.queue.readBytes(1);
        const types = this.queue.readBytes(n);
        if (!types.includes(1)) {
          this.setState("error", "Server does not offer RFB SecurityType None (1)");
          this.disconnect();
          return;
        }
        this.ws!.send(new Uint8Array([1]));
        this.phase = "sec_result";
        continue;
      }

      if (this.phase === "sec_result") {
        if (this.queue.length < 4) return;
        const status = this.queue.peekView().getUint32(0, false);
        this.queue.readBytes(4);
        if (status !== 0) {
          this.setState("error", `RFB security handshake failed (${status})`);
          this.disconnect();
          return;
        }
        // ClientInit: shared-flag = 1
        this.ws!.send(new Uint8Array([1]));
        this.phase = "server_init";
        continue;
      }

      if (this.phase === "server_init") {
        if (this.queue.length < 24) return;
        const dv = this.queue.peekView();
        const nameLen = dv.getUint32(20, false);
        if (this.queue.length < 24 + nameLen) return;
        this.width = dv.getUint16(0, false);
        this.height = dv.getUint16(2, false);
        // Decode in the server's own pixel format when it is 32bpp little-endian true colour with 8-bit channels in
        // RGBX or BGRX order (RFC 6143 lets the client keep it). Some servers, ESXi WEBMKS among them, ignore SetPixelFormat.
        const native =
          dv.getUint8(4) === 32 && dv.getUint8(6) === 0 && dv.getUint8(7) === 1 &&
          dv.getUint16(8, false) === 255 && dv.getUint16(10, false) === 255 && dv.getUint16(12, false) === 255 &&
          dv.getUint8(15) === 8;
        const rs = dv.getUint8(14), bs = dv.getUint8(16);
        const keepNative = native && ((rs === 0 && bs === 16) || (rs === 16 && bs === 0));
        this.swapRedBlue = keepNative && rs === 16;
        this.queue.readBytes(24);
        this.desktopName = new TextDecoder().decode(this.queue.readBytes(nameLen));
        this.phase = "normal";
        this.setState("connected");
        this.callbacks.onResize?.(this.width, this.height, this.desktopName);
        this.sendEncodingsAndFormat(!keepNative);
        this.requestUpdate(false);
        continue;
      }

      // Normal protocol messages
      if (!this.inFbUpdate) {
        const msgType = this.queue.peekView().getUint8(0);
        if (msgType === 0) {
          // FramebufferUpdate
          if (this.queue.length < 4) return;
          const dv = this.queue.peekView();
          this.pendingRects = dv.getUint16(2, false);
          this.queue.readBytes(4);
          this.inFbUpdate = true;
          if (this.pendingRects === 0) {
            this.inFbUpdate = false;
            this.requestUpdate(true);
          }
          continue;
        }
        if (msgType === 2) {
          // Bell
          this.queue.readBytes(1);
          continue;
        }
        if (msgType === 3) {
          // ServerCutText
          if (this.queue.length < 8) return;
          const len = this.queue.peekView().getUint32(4, false);
          if (this.queue.length < 8 + len) return;
          this.queue.readBytes(8);
          const text = new TextDecoder().decode(this.queue.readBytes(len));
          this.callbacks.onClipboard?.(text);
          continue;
        }
        // Unknown message type — stop parsing to avoid desync
        return;
      }

      // Parse rectangles inside FramebufferUpdate
      while (this.pendingRects > 0) {
        if (this.queue.length < 12) return;
        const dv = this.queue.peekView();
        const x = dv.getUint16(0, false);
        const y = dv.getUint16(2, false);
        const w = dv.getUint16(4, false);
        const h = dv.getUint16(6, false);
        const enc = dv.getInt32(8, false);

        if (enc === RFB_ENC_DESKTOP_SIZE) {
          this.queue.readBytes(12);
          this.width = w;
          this.height = h;
          this.callbacks.onResize?.(w, h, this.desktopName);
          this.pendingRects--;
          continue;
        }
        if (enc === RFB_ENC_COPYRECT) {
          if (this.queue.length < 16) return;
          this.queue.readBytes(12);
          const cdv = this.queue.peekView();
          const srcX = cdv.getUint16(0, false);
          const srcY = cdv.getUint16(2, false);
          this.queue.readBytes(4);
          this.rawBytesDecoded += w * h * 4;
          this.wireBytesReceived += 4;
          this.dirtyRects++;
          this.paint(() => this.callbacks.onCopyRect?.(srcX, srcY, x, y, w, h));
          this.pendingRects--;
          continue;
        }
        if (enc === RFB_ENC_RAW) {
          const byteLen = w * h * 4;
          if (this.queue.length < 12 + byteLen) return;
          this.queue.readBytes(12);
          const raw = this.queue.readBytes(byteLen);
          const rgba = new Uint8ClampedArray(byteLen);
          rgba.set(raw);
          for (let i = 3; i < byteLen; i += 4) rgba[i] = 255;
          this.activeEncoding = encodingName(RFB_ENC_RAW);
          this.rawBytesDecoded += byteLen;
          this.wireBytesReceived += byteLen;
          this.dirtyRects++;
          const px = this.toCanvasOrder(rgba);
          this.paint(() => this.callbacks.onFrameRect?.(x, y, w, h, px));
          this.pendingRects--;
          continue;
        }
        if (enc === RFB_ENC_ZLIB) {
          if (this.queue.length < 16) return;
          const compLen = dv.getUint32(12, false);
          if (this.queue.length < 16 + compLen) return;
          this.queue.readBytes(16);
          const compressed = this.queue.readBytes(compLen);
          try {
            const raw = this.zlibStream.inflate(compressed);
            const byteLen = w * h * 4;
            if (raw.length < byteLen) {
              throw new Error(`Zlib rect short decode: ${raw.length} < ${byteLen}`);
            }
            const rgba = new Uint8ClampedArray(byteLen);
            rgba.set(raw.subarray(0, byteLen));
            for (let i = 3; i < byteLen; i += 4) rgba[i] = 255;
            this.activeEncoding = encodingName(RFB_ENC_ZLIB);
            this.rawBytesDecoded += byteLen;
            this.wireBytesReceived += 4 + compLen;
            this.dirtyRects++;
            const px = this.toCanvasOrder(rgba);
            this.paint(() => this.callbacks.onFrameRect?.(x, y, w, h, px));
          } catch (err) {
            this.setState("error", err instanceof Error ? err.message : "Zlib decode error");
            this.disconnect();
            return;
          }
          this.pendingRects--;
          continue;
        }
        if (enc === RFB_ENC_ZRLE) {
          if (this.queue.length < 16) return;
          const compLen = dv.getUint32(12, false);
          if (this.queue.length < 16 + compLen) return;
          this.queue.readBytes(16);
          const compressed = this.queue.readBytes(compLen);
          try {
            const payload = this.zrleStream.inflate(compressed);
            const rgba = decodeZrlePayload(payload, w, h);
            this.activeEncoding = encodingName(RFB_ENC_ZRLE);
            this.rawBytesDecoded += w * h * 4;
            this.wireBytesReceived += 4 + compLen;
            this.dirtyRects++;
            const px = this.toCanvasOrder(rgba);
            this.paint(() => this.callbacks.onFrameRect?.(x, y, w, h, px));
          } catch (err) {
            this.setState("error", err instanceof Error ? err.message : "ZRLE decode error");
            this.disconnect();
            return;
          }
          this.pendingRects--;
          continue;
        }
        if (enc === RFB_ENC_TIGHT) {
          let parsed: ReturnType<typeof parseTightRect>;
          try {
            parsed = parseTightRect(dv, 12, w, h, this.tightStreams);
          } catch (err) {
            this.setState("error", err instanceof Error ? err.message : "Tight decode error");
            this.disconnect();
            return;
          }
          const rect = parsed.rect;
          if (rect.kind === "need-more") return;
          this.queue.readBytes(12 + parsed.consumed);
          this.activeEncoding = encodingName(RFB_ENC_TIGHT);
          this.rawBytesDecoded += w * h * 4;
          this.wireBytesReceived += parsed.consumed;
          this.dirtyRects++;
          if (rect.kind === "pixels") {
            const px = this.toCanvasOrder(rect.rgba);
            this.paint(() => this.callbacks.onFrameRect?.(x, y, w, h, px));
          } else {
            // JPEG pixels are true RGB whatever the session's pixel format: no red/blue swap.
            // Decoding starts now (in parallel with later rects); only the paint waits its turn.
            const data = rect.data;
            if (this.callbacks.onImageRect && !this.callbacks.decodeJpeg) {
              const bitmap = createImageBitmap(new Blob([data as BlobPart], { type: "image/jpeg" })).catch(() => null);
              this.paint(async () => {
                const bmp = await bitmap;
                if (!bmp) return;
                this.callbacks.onImageRect!(x, y, w, h, bmp);
                bmp.close();
              });
            } else {
              const decoded = (this.callbacks.decodeJpeg ?? browserDecodeJpeg)(data, w, h).catch(() => null);
              this.paint(async () => {
                const px = await decoded;
                if (px) this.callbacks.onFrameRect?.(x, y, w, h, px);
              });
            }
          }
          this.pendingRects--;
          continue;
        }
        // Unsupported encoding
        this.setState("error", `Unsupported RFB encoding ${enc}`);
        this.disconnect();
        return;
      }

      if (this.pendingRects === 0) {
        this.inFbUpdate = false;
        this.framesReceived++;
        this.windowFrames++;
        if (this.framesReceived === 1) {
          this.callbacks.onStats?.(this.getStats());
        }
        this.requestUpdate(true);
      }
    }
  }
}
