/**
 * Clean-room X11 KeySym mapper for RFC 6143 (RFB 3.8) KeyEvent messages.
 * MIT License — zero third-party or proprietary code.
 */

const SPECIAL_KEYSYMS: Record<string, number> = {
  Backspace: 0xff08,
  Tab: 0xff09,
  Enter: 0xff0d,
  Escape: 0xff1b,
  Insert: 0xff63,
  Delete: 0xffff,
  Home: 0xff50,
  End: 0xff57,
  PageUp: 0xff55,
  PageDown: 0xff56,
  ArrowLeft: 0xff51,
  ArrowUp: 0xff52,
  ArrowRight: 0xff53,
  ArrowDown: 0xff54,
  F1: 0xffbe,
  F2: 0xffbf,
  F3: 0xffc0,
  F4: 0xffc1,
  F5: 0xffc2,
  F6: 0xffc3,
  F7: 0xffc4,
  F8: 0xffc5,
  F9: 0xffc6,
  F10: 0xffc7,
  F11: 0xffc8,
  F12: 0xffc9,
  Shift: 0xffe1,
  ShiftLeft: 0xffe1,
  ShiftRight: 0xffe2,
  Control: 0xffe3,
  ControlLeft: 0xffe3,
  ControlRight: 0xffe4,
  Meta: 0xffe7,
  MetaLeft: 0xffe7,
  MetaRight: 0xffe8,
  Alt: 0xffe9,
  AltLeft: 0xffe9,
  AltRight: 0xffea,
  CapsLock: 0xffe5,
  Space: 0x0020,
};

export const KEYSYM_CTRL_L = 0xffe3;
export const KEYSYM_ALT_L = 0xffe9;
export const KEYSYM_DELETE = 0xffff;

export function domEventToKeysym(e: { key: string; code?: string }): number | null {
  if (e.code && e.code in SPECIAL_KEYSYMS) {
    return SPECIAL_KEYSYMS[e.code];
  }
  if (e.key in SPECIAL_KEYSYMS) {
    return SPECIAL_KEYSYMS[e.key];
  }
  if (e.key.length === 1) {
    const cp = e.key.codePointAt(0)!;
    if (cp >= 0x20 && cp <= 0x7e) return cp;
    if (cp >= 0xa0 && cp <= 0xff) return cp;
    // Standard X11 Unicode keysym mapping for BMP codepoints
    return 0x01000000 | cp;
  }
  return null;
}

export const KEYSYM_SHIFT_L = 0xffe1;
const US_SHIFTED = new Set([..."~!@#$%^&*()_+{}|:\"<>?"].map((c) => c.codePointAt(0)!));

/**
 * True when a US-layout keyboard needs Shift to produce this keysym (A-Z and the shifted symbols). VNC servers such as
 * QEMU map keysyms to physical keys and rely on the client holding Shift; without it "!" arrives as "1".
 */
export function needsShift(keysym: number): boolean {
  return (keysym >= 0x41 && keysym <= 0x5a) || US_SHIFTED.has(keysym);
}

/** Key events (keysym, down) that type `text`, wrapping characters that need Shift in Shift down/up. */
export function textToKeyEvents(text: string): Array<[number, boolean]> {
  const out: Array<[number, boolean]> = [];
  for (const ch of text) {
    const ks = charToKeysym(ch);
    if (needsShift(ks)) out.push([KEYSYM_SHIFT_L, true], [ks, true], [ks, false], [KEYSYM_SHIFT_L, false]);
    else out.push([ks, true], [ks, false]);
  }
  return out;
}

export const RFB_ENC_QEMU_EXTENDED_KEY = -258;

/** Full DOM KeyboardEvent.code to XT/AT Set-1 scancode table for QEMU Extended Key Event (-258). */
export const DOM_CODE_TO_XT_SCANCODE: Record<string, number> = {
  Escape: 0x01, Digit1: 0x02, Digit2: 0x03, Digit3: 0x04, Digit4: 0x05, Digit5: 0x06,
  Digit6: 0x07, Digit7: 0x08, Digit8: 0x09, Digit9: 0x0a, Digit0: 0x0b, Minus: 0x0c, Equal: 0x0d, Backspace: 0x0e,
  Tab: 0x0f, KeyQ: 0x10, KeyW: 0x11, KeyE: 0x12, KeyR: 0x13, KeyT: 0x14, KeyY: 0x15, KeyU: 0x16, KeyI: 0x17, KeyO: 0x18, KeyP: 0x19,
  BracketLeft: 0x1a, BracketRight: 0x1b, Enter: 0x1c, ControlLeft: 0x1d,
  KeyA: 0x1e, KeyS: 0x1f, KeyD: 0x20, KeyF: 0x21, KeyG: 0x22, KeyH: 0x23, KeyJ: 0x24, KeyK: 0x25, KeyL: 0x26,
  Semicolon: 0x27, Quote: 0x28, Backquote: 0x29, ShiftLeft: 0x2a, Backslash: 0x2b,
  KeyZ: 0x2c, KeyX: 0x2d, KeyC: 0x2e, KeyV: 0x2f, KeyB: 0x30, KeyN: 0x31, KeyM: 0x32,
  Comma: 0x33, Period: 0x34, Slash: 0x35, ShiftRight: 0x36, NumpadMultiply: 0x37, AltLeft: 0x38, Space: 0x39, CapsLock: 0x3a,
  F1: 0x3b, F2: 0x3c, F3: 0x3d, F4: 0x3e, F5: 0x3f, F6: 0x40, F7: 0x41, F8: 0x42, F9: 0x43, F10: 0x44,
  NumLock: 0x45, ScrollLock: 0x46, Numpad7: 0x47, Numpad8: 0x48, Numpad9: 0x49, NumpadSubtract: 0x4a,
  Numpad4: 0x4b, Numpad5: 0x4c, Numpad6: 0x4d, NumpadAdd: 0x4e, Numpad1: 0x4f, Numpad2: 0x50, Numpad3: 0x51,
  Numpad0: 0x52, NumpadDecimal: 0x53, IntlBackslash: 0x56, F11: 0x57, F12: 0x58, IntlRo: 0x73, IntlYen: 0x7d,
  NumpadEnter: 0x9c, ControlRight: 0x9d, NumpadDivide: 0xb5, PrintScreen: 0xb7, AltRight: 0xb8,
  Home: 0xc7, ArrowUp: 0xc8, PageUp: 0xc9, ArrowLeft: 0xcb, ArrowRight: 0xcd, End: 0xcf, ArrowDown: 0xd0, PageDown: 0xd1,
  Insert: 0xd2, Delete: 0xd3, MetaLeft: 0xdb, MetaRight: 0xdc, ContextMenu: 0xdd,
};

export function domCodeToXtScancode(code: string): number | null {
  return DOM_CODE_TO_XT_SCANCODE[code] ?? null;
}

/** Encode a 12-byte RFB QEMU Extended Key Event message (type 255, submessage 0). */
export function encodeQemuExtendedKeyEvent(down: boolean, keysym: number, xtScancode: number): Uint8Array {
  const out = new Uint8Array(12);
  const view = new DataView(out.buffer);
  out[0] = 255;
  out[1] = 0;
  view.setUint16(2, down ? 1 : 0, false);
  view.setUint32(4, keysym >>> 0, false);
  view.setUint32(8, xtScancode >>> 0, false);
  return out;
}

export function charToKeysym(ch: string): number {
  if (ch === "\n" || ch === "\r") return 0xff0d;
  if (ch === "\t") return 0xff09;
  const cp = ch.codePointAt(0) ?? 0x20;
  if (cp >= 0x20 && cp <= 0x7e) return cp;
  return 0x01000000 | cp;
}
