/**
 * @opensphere/console-sdk — Clean-Room Open-Source HTML5 VM Console SDK (MIT)
 * Drop-in open alternative to proprietary WebMKS / HTML Console SDKs.
 */

import {
  charToKeysym,
  domCodeToXtScancode,
  domEventToKeysym,
  DOM_CODE_TO_XT_SCANCODE,
  encodeQemuExtendedKeyEvent,
  KEYSYM_ALT_L,
  KEYSYM_CTRL_L,
  KEYSYM_DELETE,
  KEYSYM_SHIFT_L,
  needsShift,
  RFB_ENC_QEMU_EXTENDED_KEY,
  textToKeyEvents,
} from "./keycodes.js";
import {
  RfbClient,
  ZlibInflateStream,
  decodeZrlePayload,
  encodingName,
  RFB_ENC_RAW,
  RFB_ENC_COPYRECT,
  RFB_ENC_ZLIB,
  RFB_ENC_TIGHT,
  RFB_ENC_JPEG_QUALITY_9,
  RFB_ENC_ZRLE,
  RFB_ENC_DESKTOP_SIZE,
  type ConsoleState,
  type ConsoleStats,
  type RfbClientCallbacks,
} from "./rfb-client.js";

export type { ConsoleState, ConsoleStats, RfbClientCallbacks };
export {
  RfbClient,
  ZlibInflateStream,
  decodeZrlePayload,
  encodingName,
  RFB_ENC_RAW,
  RFB_ENC_COPYRECT,
  RFB_ENC_ZLIB,
  RFB_ENC_TIGHT,
  RFB_ENC_JPEG_QUALITY_9,
  RFB_ENC_ZRLE,
  RFB_ENC_DESKTOP_SIZE,
  RFB_ENC_QEMU_EXTENDED_KEY,
  DOM_CODE_TO_XT_SCANCODE,
  domCodeToXtScancode,
  encodeQemuExtendedKeyEvent,
  domEventToKeysym,
  charToKeysym,
};

export interface OpenConsoleOptions {
  rescale?: boolean;
  changeResolution?: boolean;
  enableKeyboard?: boolean;
  enableMouse?: boolean;
  /** Map printable keyboard input before it is converted to an RFB keysym. */
  mapKey?: (key: string, event: KeyboardEvent) => string;
  /** The user pressed and released Ctrl+Alt+Shift to leave the guest: move focus out of the canvas. */
  onReleaseKeyboard?: () => void;
  preferredEncodings?: number[];
  onStateChange?: (state: ConsoleState, detail?: string) => void;
  onStats?: (stats: ConsoleStats) => void;
  onClipboard?: (text: string) => void;
}

export class OpenConsoleInstance {
  private container: HTMLElement;
  private canvas: HTMLCanvasElement;
  private ctx: CanvasRenderingContext2D;
  private client: RfbClient;
  private opts: Required<Pick<OpenConsoleOptions, "rescale" | "enableKeyboard" | "enableMouse">>;
  private buttonMask = 0;
  private boundKeyDown: (e: KeyboardEvent) => void;
  private boundKeyUp: (e: KeyboardEvent) => void;
  private boundMouseMove: (e: MouseEvent) => void;
  private boundMouseDown: (e: MouseEvent) => void;
  private boundMouseUp: (e: MouseEvent) => void;
  private boundWheel: (e: WheelEvent) => void;
  private boundContextMenu: (e: MouseEvent) => void;

  constructor(container: HTMLElement, options: OpenConsoleOptions = {}) {
    this.container = container;
    this.opts = {
      rescale: options.rescale ?? true,
      enableKeyboard: options.enableKeyboard ?? true,
      enableMouse: options.enableMouse ?? true,
    };

    this.container.classList.add("os-console-host");
    this.canvas = document.createElement("canvas");
    this.canvas.className = "os-console-canvas";
    this.canvas.tabIndex = 0;
    this.canvas.width = 800;
    this.canvas.height = 500;
    this.container.replaceChildren(this.canvas);

    const ctx = this.canvas.getContext("2d");
    if (!ctx) throw new Error("Canvas 2D context unavailable");
    this.ctx = ctx;

    this.client = new RfbClient({
      preferredEncodings: options.preferredEncodings,
      onStateChange: options.onStateChange,
      onStats: options.onStats,
      onClipboard: options.onClipboard,
      onResize: (w, h) => {
        this.canvas.width = w;
        this.canvas.height = h;
      },
      onFrameRect: (x, y, w, h, rgba) => {
        const img = new ImageData(rgba as Uint8ClampedArray<ArrayBuffer>, w, h);
        this.ctx.putImageData(img, x, y);
      },
      onImageRect: (x, y, w, h, image) => {
        this.ctx.drawImage(image, 0, 0, w, h, x, y, w, h);
      },
      onCopyRect: (srcX, srcY, dstX, dstY, w, h) => {
        this.ctx.drawImage(this.canvas, srcX, srcY, w, h, dstX, dstY, w, h);
      },
    });

    // Shift state as the guest sees it, and keys we wrapped in a synthetic Shift (key events without a Shift keydown,
    // e.g. from IMEs, on-screen keyboards or automation, would otherwise reach the guest unshifted: "!" -> "1").
    let shiftHeld = false;
    const synthesizedShift = new Set<number>();
    const pressedKeys = new Map<string, number>();
    // Ctrl+Alt+Shift pressed and let go with no other key leaves the guest. Combinations such as Ctrl+Alt+Shift+F1 still reach it.
    let releaseArmed = false;
    const keysymFor = (e: KeyboardEvent): number | null => {
      const key = e.key.length === 1 && options.mapKey ? options.mapKey(e.key, e) : e.key;
      return domEventToKeysym({ key, code: e.code });
    };
    this.boundKeyDown = (e) => {
      if (!this.opts.enableKeyboard) return;
      const isModifier = e.key === "Control" || e.key === "Alt" || e.key === "Shift";
      releaseArmed = isModifier && e.ctrlKey && e.altKey && e.shiftKey && !e.getModifierState("AltGraph");
      const identity = e.code || e.key;
      const ks = pressedKeys.get(identity) ?? keysymFor(e);
      if (ks === null) return;
      pressedKeys.set(identity, ks);
      e.preventDefault();
      if (ks === 0xffe1 || ks === 0xffe2) shiftHeld = true;
      if (needsShift(ks) && !shiftHeld && !e.shiftKey) {
        this.client.sendKey(KEYSYM_SHIFT_L, true);
        synthesizedShift.add(ks);
      }
      this.client.sendKey(ks, true);
    };
    this.boundKeyUp = (e) => {
      if (!this.opts.enableKeyboard) return;
      const identity = e.code || e.key;
      const ks = pressedKeys.get(identity) ?? keysymFor(e);
      if (ks === null) return;
      pressedKeys.delete(identity);
      e.preventDefault();
      this.client.sendKey(ks, false);
      if (ks === 0xffe1 || ks === 0xffe2) shiftHeld = false;
      if (synthesizedShift.delete(ks)) this.client.sendKey(KEYSYM_SHIFT_L, false);
      if (releaseArmed && options.onReleaseKeyboard) {
        releaseArmed = false;
        // The other keyups go to whatever takes focus next, so the guest gets them now.
        for (const held of pressedKeys.values()) this.client.sendKey(held, false);
        pressedKeys.clear();
        shiftHeld = false;
        options.onReleaseKeyboard();
      }
    };
    this.boundMouseMove = (e) => this.handlePointer(e);
    this.boundMouseDown = (e) => {
      this.canvas.focus();
      this.buttonMask |= 1 << (e.button === 1 ? 1 : e.button === 2 ? 2 : 0);
      this.handlePointer(e);
    };
    this.boundMouseUp = (e) => {
      this.buttonMask &= ~(1 << (e.button === 1 ? 1 : e.button === 2 ? 2 : 0));
      this.handlePointer(e);
    };
    this.boundWheel = (e) => {
      if (!this.opts.enableMouse) return;
      // The guest has only a vertical wheel. Sideways scrolling and Shift+wheel stay with the page, which pans with them.
      if (e.shiftKey || Math.abs(e.deltaX) >= Math.abs(e.deltaY)) return;
      e.preventDefault();
      const bit = e.deltaY < 0 ? 1 << 3 : 1 << 4;
      const { x, y } = this.canvasCoords(e);
      this.client.sendPointer(x, y, this.buttonMask | bit);
      this.client.sendPointer(x, y, this.buttonMask);
    };
    this.boundContextMenu = (e) => e.preventDefault();

    this.canvas.addEventListener("keydown", this.boundKeyDown);
    this.canvas.addEventListener("keyup", this.boundKeyUp);
    this.canvas.addEventListener("mousemove", this.boundMouseMove);
    this.canvas.addEventListener("mousedown", this.boundMouseDown);
    this.canvas.addEventListener("mouseup", this.boundMouseUp);
    this.canvas.addEventListener("wheel", this.boundWheel, { passive: false });
    this.canvas.addEventListener("contextmenu", this.boundContextMenu);
  }

  connect(wsUrl: string): void {
    this.client.connect(wsUrl);
    this.canvas.focus();
  }

  disconnect(): void {
    this.client.disconnect();
  }

  sendKey(keysym: number, down: boolean): void {
    this.client.sendKey(keysym, down);
  }

  sendCAD(): void {
    this.client.sendKey(KEYSYM_CTRL_L, true);
    this.client.sendKey(KEYSYM_ALT_L, true);
    this.client.sendKey(KEYSYM_DELETE, true);
    this.client.sendKey(KEYSYM_DELETE, false);
    this.client.sendKey(KEYSYM_ALT_L, false);
    this.client.sendKey(KEYSYM_CTRL_L, false);
  }

  sendInputString(text: string): void {
    for (const [ks, down] of textToKeyEvents(text)) this.client.sendKey(ks, down);
  }

  sendClipboard(text: string): void {
    this.client.sendClipboard(text);
  }

  capturePng(): string {
    return this.canvas.toDataURL("image/png");
  }

  async toggleFullscreen(): Promise<void> {
    if (document.fullscreenElement) {
      await document.exitFullscreen();
    } else {
      await this.container.requestFullscreen();
    }
  }

  focus(): void {
    this.canvas.focus();
  }

  getStats(): ConsoleStats {
    return this.client.getStats();
  }

  destroy(): void {
    this.disconnect();
    this.canvas.removeEventListener("keydown", this.boundKeyDown);
    this.canvas.removeEventListener("keyup", this.boundKeyUp);
    this.canvas.removeEventListener("mousemove", this.boundMouseMove);
    this.canvas.removeEventListener("mousedown", this.boundMouseDown);
    this.canvas.removeEventListener("mouseup", this.boundMouseUp);
    this.canvas.removeEventListener("wheel", this.boundWheel);
    this.canvas.removeEventListener("contextmenu", this.boundContextMenu);
    this.container.replaceChildren();
  }

  private canvasCoords(e: MouseEvent): { x: number; y: number } {
    const rect = this.canvas.getBoundingClientRect();
    const scaleX = rect.width > 0 ? this.canvas.width / rect.width : 1;
    const scaleY = rect.height > 0 ? this.canvas.height / rect.height : 1;
    return {
      x: (e.clientX - rect.left) * scaleX,
      y: (e.clientY - rect.top) * scaleY,
    };
  }

  private handlePointer(e: MouseEvent): void {
    if (!this.opts.enableMouse) return;
    const { x, y } = this.canvasCoords(e);
    this.client.sendPointer(x, y, this.buttonMask);
  }
}

export const OpenConsole = {
  createConsole(container: HTMLElement, options?: OpenConsoleOptions): OpenConsoleInstance {
    return new OpenConsoleInstance(container, options);
  },
};
