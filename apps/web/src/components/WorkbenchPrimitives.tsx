import React, { useEffect, useRef, useState } from "react";

const graphemeSegmenter =
  typeof Intl !== "undefined" && "Segmenter" in Intl
    ? new Intl.Segmenter(undefined, { granularity: "grapheme" })
    : null;

function splitGraphemes(text: string): string[] {
  if (!graphemeSegmenter) return Array.from(text);
  return Array.from(graphemeSegmenter.segment(text), (s) => s.segment);
}

/**
 * Grapheme-safe middle truncation (`06-typography-layout.md` §10):
 * keeps both prefix and version/node/extension suffix visible (`ds-vc-host-…-nvme01`).
 */
export function middleTruncate(raw: string, maxGraphemes = 28): string {
  const gs = splitGraphemes(raw);
  if (gs.length <= maxGraphemes) return raw;
  const tailLen = Math.max(6, Math.floor((maxGraphemes - 1) * 0.42));
  const headLen = Math.max(6, maxGraphemes - 1 - tailLen);
  return `${gs.slice(0, headLen).join("")}…${gs.slice(gs.length - tailLen).join("")}`;
}

export type AccentSeed = "cryo" | "alabaster" | "cobalt" | "emerald" | "amber" | "violet";
export type SurfaceSeed = "obsidian" | "graphite" | "daylight";
export type ContrastSeed = "standard" | "high";

export interface ThreeSeedTheme {
  accent: AccentSeed;
  surface: SurfaceSeed;
  contrast: ContrastSeed;
}

const THEME_STORE_KEY = "opensphere.theme.seeds.v5";

export function loadThreeSeedTheme(): ThreeSeedTheme {
  try {
    const raw = localStorage.getItem(THEME_STORE_KEY);
    if (raw) {
      const p = JSON.parse(raw) as Partial<ThreeSeedTheme>;
      if (p.accent && p.surface && p.contrast) return p as ThreeSeedTheme;
    }
  } catch {
    /* ignore */
  }
  return { accent: "cryo", surface: "obsidian", contrast: "standard" };
}

export function saveThreeSeedTheme(t: ThreeSeedTheme): void {
  try {
    localStorage.setItem(THEME_STORE_KEY, JSON.stringify(t));
  } catch {
    /* ignore */
  }
}

const ACCENT_HUES: Record<Exclude<AccentSeed, "cryo" | "alabaster">, { hue: number; chroma: number }> = {
  cobalt: { hue: 230, chroma: 0.145 },
  emerald: { hue: 156, chroma: 0.14 },
  amber: { hue: 76, chroma: 0.14 },
  violet: { hue: 205, chroma: 0.135 },
};

function buildSiliconRackTokens(seed: ThreeSeedTheme, isLight: boolean, hi: boolean): Record<string, string> {
  const mono = seed.accent === "alabaster";
  if (isLight) {
    return {
      "--bg-canvas": "#f3f6f8",
      "--bg-surface": "#ffffff",
      "--bg-elevated": "#e8eef2",
      "--bg-subtle": "#dce4ea",
      "--fg-primary": "#0e1419",
      "--fg-secondary": hi ? "#18222b" : "#354350",
      "--fg-muted": hi ? "#354350" : "#566573",
      "--border-subtle": `rgba(14, 20, 25, ${hi ? 0.22 : 0.13})`,
      "--border-strong": `rgba(14, 20, 25, ${hi ? 0.38 : 0.28})`,
      "--accent-solid": mono ? "#0e1419" : "#0a7b67",
      "--accent-hover": "#0e1419",
      "--accent-fg": "#ffffff",
      "--brand-accent": mono ? "#0e1419" : "#086857",
      "--accent-tint": mono ? "rgba(14, 20, 25, 0.08)" : "rgba(10, 123, 103, 0.11)",
    };
  }
  const gr = seed.surface === "graphite";
  return {
    "--bg-canvas": gr ? "#11161b" : "#0b0e11",
    "--bg-surface": gr ? "#171e25" : "#11161b",
    "--bg-elevated": gr ? "#1f2831" : "#171e25",
    "--bg-subtle": "#24303b",
    "--fg-primary": "#e8eef2",
    "--fg-secondary": hi ? "#e8eef2" : "#b8c4ce",
    "--fg-muted": hi ? "#b8c4ce" : "#8997a4",
    "--border-subtle": `rgba(232, 238, 242, ${hi ? 0.22 : 0.13})`,
    "--border-strong": `rgba(232, 238, 242, ${hi ? 0.42 : 0.3})`,
    "--accent-solid": mono ? "#e8eef2" : "#1ed6b5",
    "--accent-hover": "#e8eef2",
    "--accent-fg": "#061915",
    "--brand-accent": mono ? "#e8eef2" : "#1ed6b5",
    "--accent-tint": mono ? "rgba(232, 238, 242, 0.12)" : "rgba(30, 214, 181, 0.14)",
  };
}

function buildChromaticRackTokens(
  accent: Exclude<AccentSeed, "cryo" | "alabaster">,
  surface: SurfaceSeed,
  isLight: boolean,
  hi: boolean,
): Record<string, string> {
  const { hue, chroma } = ACCENT_HUES[accent];
  const nc = 0.008;
  if (isLight) {
    return {
      "--bg-canvas": `oklch(96.5% ${nc * 0.6} ${hue})`,
      "--bg-surface": `oklch(99% ${nc * 0.4} ${hue})`,
      "--bg-elevated": `oklch(94.2% ${nc * 0.8} ${hue})`,
      "--bg-subtle": `oklch(91.5% ${nc} ${hue})`,
      "--fg-primary": `oklch(15% 0.01 ${hue})`,
      "--fg-secondary": `oklch(${hi ? 28 : 35}% 0.012 ${hue})`,
      "--fg-muted": `oklch(${hi ? 38 : 45}% 0.011 ${hue})`,
      "--border-subtle": `oklch(0% 0 0 / ${hi ? 0.2 : 0.12})`,
      "--border-strong": `oklch(0% 0 0 / ${hi ? 0.34 : 0.24})`,
      "--accent-solid": `oklch(44% ${chroma} ${hue})`,
      "--accent-hover": `oklch(39% ${chroma} ${hue})`,
      "--accent-fg": `oklch(98.5% 0.004 ${hue})`,
      "--brand-accent": `oklch(48% ${chroma} ${hue})`,
      "--accent-tint": "oklch(0% 0 0 / 0.055)",
    };
  }
  const baseL = surface === "graphite" ? 15.6 : 13.0;
  return {
    "--bg-canvas": `oklch(${baseL}% ${nc} ${hue})`,
    "--bg-surface": `oklch(${baseL + 3.2}% ${nc + 0.001} ${hue})`,
    "--bg-elevated": `oklch(${baseL + 6.6}% ${nc + 0.002} ${hue})`,
    "--bg-subtle": `oklch(${baseL + 10.0}% ${nc + 0.003} ${hue})`,
    "--fg-primary": `oklch(${hi ? 98 : 95.5}% 0.004 ${hue})`,
    "--fg-secondary": `oklch(${hi ? 85 : 78}% 0.006 ${hue})`,
    "--fg-muted": `oklch(${hi ? 71 : 63}% 0.007 ${hue})`,
    "--border-subtle": `oklch(100% 0 0 / ${hi ? 0.2 : 0.12})`,
    "--border-strong": `oklch(100% 0 0 / ${hi ? 0.32 : 0.22})`,
    "--accent-solid": `oklch(76% ${chroma * 0.85} ${hue})`,
    "--accent-hover": `oklch(82% ${chroma * 0.85} ${hue})`,
    "--accent-fg": `oklch(14% 0.02 ${hue})`,
    "--brand-accent": `oklch(68% ${chroma} ${hue})`,
    "--accent-tint": "oklch(100% 0 0 / 0.068)",
  };
}

export function applyThreeSeedTheme(seed: ThreeSeedTheme): void {
  if (typeof document === "undefined") return;
  const root = document.documentElement;
  const isLight = seed.surface === "daylight";
  const hi = seed.contrast === "high";
  root.setAttribute("data-theme", isLight ? "light" : "dark");
  root.style.colorScheme = isLight ? "light" : "dark";
  const tokens =
    seed.accent === "cryo" || seed.accent === "alabaster"
      ? buildSiliconRackTokens(seed, isLight, hi)
      : buildChromaticRackTokens(seed.accent, seed.surface, isLight, hi);
  for (const [key, val] of Object.entries(tokens)) {
    root.style.setProperty(key, val);
  }
}

export function AppearancePopover(props: {
  seed: ThreeSeedTheme;
  onChange: (next: ThreeSeedTheme) => void;
  onClose: () => void;
}) {
  const { seed, onChange, onClose } = props;
  const accents: Array<{ id: AccentSeed; label: string; swatch: string }> = [
    { id: "cryo", label: "Cryo Phosphor", swatch: "#1ed6b5" },
    { id: "alabaster", label: "Titanium Monochrome", swatch: "#e8eef2" },
    { id: "cobalt", label: "Cobalt", swatch: "oklch(65% 0.145 230)" },
    { id: "emerald", label: "Emerald", swatch: "oklch(70% 0.14 156)" },
    { id: "amber", label: "Amber", swatch: "oklch(75% 0.14 76)" },
    { id: "violet", label: "Glacier", swatch: "oklch(68% 0.135 205)" },
  ];
  return (
    <div className="action-popover" role="menu" aria-label="Appearance settings" style={{ minWidth: 244, padding: 10, gap: 10 }} onMouseLeave={onClose}>
      <div style={{ fontSize: 11.5, fontWeight: 600, color: "var(--fg-secondary)" }}>Appearance</div>
      <div style={{ display: "flex", flexDirection: "column", gap: 5 }}>
        <span style={{ fontSize: 11, color: "var(--fg-muted)" }}>Surface</span>
        <div className="vmtree-seg" style={{ display: "grid", gridTemplateColumns: "repeat(3, 1fr)" }}>
          {(["obsidian", "graphite", "daylight"] as const).map((s) => (
            <button
              key={s}
              type="button"
              className={`vmtree-seg-btn ${seed.surface === s ? "active" : ""}`}
              style={{ justifyContent: "center", textTransform: "capitalize" }}
              onClick={() => onChange({ ...seed, surface: s })}
            >
              {s}
            </button>
          ))}
        </div>
      </div>
      <div style={{ display: "flex", flexDirection: "column", gap: 5 }}>
        <span style={{ fontSize: 11, color: "var(--fg-muted)" }}>Accent</span>
        <div style={{ display: "flex", gap: 6 }}>
          {accents.map((a) => (
            <button
              key={a.id}
              type="button"
              aria-label={`Accent ${a.label}`}
              data-tooltip={a.label}
              data-tooltip-tier="fast"
              onClick={() => onChange({ ...seed, accent: a.id })}
              style={{
                width: 24,
                height: 24,
                borderRadius: 6,
                border: seed.accent === a.id ? "2px solid var(--fg-primary)" : "1px solid var(--border-strong)",
                background: a.swatch,
                cursor: "pointer",
              }}
            />
          ))}
        </div>
      </div>
      <div style={{ display: "flex", flexDirection: "column", gap: 5 }}>
        <span style={{ fontSize: 11, color: "var(--fg-muted)" }}>Contrast</span>
        <div className="vmtree-seg" style={{ display: "grid", gridTemplateColumns: "repeat(2, 1fr)" }}>
          {(["standard", "high"] as const).map((c) => (
            <button
              key={c}
              type="button"
              className={`vmtree-seg-btn ${seed.contrast === c ? "active" : ""}`}
              style={{ justifyContent: "center", textTransform: "capitalize" }}
              onClick={() => onChange({ ...seed, contrast: c })}
            >
              {c}
            </button>
          ))}
        </div>
      </div>
    </div>
  );
}

/**
 * Dual-affordance pane splitter (`04-components.md` §7 & `05-motion.md` §24, §46):
 * - 1:1 pointer drag writes CSS variable directly to `gridRef.current.style` (0 React re-renders per frame).
 * - Click (< 4px drag slop) collapses or restores the pane.
 */
export function PaneSplitter(props: {
  side: "left" | "right";
  cssVar: "--sidebar-w" | "--assist-w";
  minPx: number;
  maxPx: number;
  defaultPx: number;
  storageKey: string;
  shortcutLabel: string;
  gridRef: React.RefObject<HTMLDivElement | null>;
  onToggleCollapse: () => void;
}) {
  const dragRef = useRef<{ startX: number; startW: number; moved: boolean } | null>(null);

  const readCurrentWidth = (): number => {
    const el = props.gridRef.current;
    if (!el) return props.defaultPx;
    const v = parseFloat(el.style.getPropertyValue(props.cssVar));
    return Number.isFinite(v) && v > 0 ? v : props.defaultPx;
  };

  return (
    <div
      role="separator"
      aria-orientation="vertical"
      aria-label={props.side === "left" ? "Resize or collapse inventory sidebar" : "Resize or close assistant"}
      tabIndex={0}
      className="os-pane-splitter"
      data-tooltip={`Drag to resize · Click to toggle`}
      data-shortcut={props.shortcutLabel}
      data-tooltip-tier="fast"
      onKeyDown={(e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          props.onToggleCollapse();
        } else if (e.key === "ArrowLeft" || e.key === "ArrowRight") {
          e.preventDefault();
          const dir = e.key === "ArrowRight" ? 1 : -1;
          const mult = props.side === "left" ? dir : -dir;
          const next = Math.max(props.minPx, Math.min(props.maxPx, readCurrentWidth() + mult * 16));
          props.gridRef.current?.style.setProperty(props.cssVar, `${next}px`);
          try {
            localStorage.setItem(props.storageKey, String(next));
          } catch {
            /* ignore */
          }
        }
      }}
      onPointerDown={(e) => {
        if (e.button !== 0) return;
        e.currentTarget.setPointerCapture(e.pointerId);
        dragRef.current = { startX: e.clientX, startW: readCurrentWidth(), moved: false };
      }}
      onPointerMove={(e) => {
        const d = dragRef.current;
        if (!d) return;
        const dx = e.clientX - d.startX;
        if (!d.moved && Math.abs(dx) < 5) return;
        d.moved = true;
        const delta = props.side === "left" ? dx : -dx;
        const clamped = Math.max(props.minPx, Math.min(props.maxPx, Math.round(d.startW + delta)));
        props.gridRef.current?.style.setProperty(props.cssVar, `${clamped}px`);
      }}
      onPointerUp={(e) => {
        const d = dragRef.current;
        dragRef.current = null;
        if (e.currentTarget.hasPointerCapture(e.pointerId)) {
          e.currentTarget.releasePointerCapture(e.pointerId);
        }
        if (!d) return;
        if (!d.moved) {
          props.onToggleCollapse();
        } else {
          try {
            localStorage.setItem(props.storageKey, String(readCurrentWidth()));
          } catch {
            /* ignore */
          }
        }
      }}
    />
  );
}

/**
 * Familiarity-tiered roving tooltip layer (`05-motion.md` §21 & `08-quality-floor.md` §10):
 * - Initial hover waits 520ms on daily chrome or 160ms on `[data-tooltip-tier="fast"]`.
 * - Roving across neighboring `[data-tooltip]` targets opens in 0ms with 0 slide motion.
 * - Instant 0ms dismissal on Escape or pointerdown.
 */
export function RovingTooltipLayer() {
  const [tip, setTip] = useState<{ label: string; shortcut?: string; x: number; y: number; instant: boolean } | null>(null);
  const timerRef = useRef<number | null>(null);
  const warmUntilRef = useRef<number>(0);
  const activeElRef = useRef<HTMLElement | null>(null);

  useEffect(() => {
    const clearTimer = () => {
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
        timerRef.current = null;
      }
    };

    const showFor = (target: HTMLElement, instant: boolean) => {
      const label = target.getAttribute("data-tooltip");
      if (!label) return;
      const shortcut = target.getAttribute("data-shortcut") || undefined;
      const rect = target.getBoundingClientRect();
      const x = Math.max(12, Math.min(window.innerWidth - 220, Math.round(rect.left + rect.width / 2)));
      const below = rect.bottom + 34 < window.innerHeight;
      const y = below ? Math.round(rect.bottom + 7) : Math.round(rect.top - 32);
      warmUntilRef.current = Date.now() + 900;
      setTip({ label, shortcut, x, y, instant });
    };

    const onOver = (e: PointerEvent) => {
      if (e.pointerType === "touch") return;
      const el = (e.target as HTMLElement | null)?.closest?.("[data-tooltip]") as HTMLElement | null;
      if (el === activeElRef.current) return;
      clearTimer();
      activeElRef.current = el;
      if (!el) {
        if (tip) warmUntilRef.current = Date.now() + 650;
        setTip(null);
        return;
      }
      const isWarm = Date.now() < warmUntilRef.current;
      if (isWarm) {
        showFor(el, true);
      } else {
        const delayMs = el.getAttribute("data-tooltip-tier") === "fast" ? 160 : 520;
        timerRef.current = window.setTimeout(() => showFor(el, false), delayMs);
      }
    };

    const dismissNow = () => {
      clearTimer();
      activeElRef.current = null;
      setTip(null);
    };

    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") dismissNow();
    };

    document.addEventListener("pointerover", onOver, { passive: true });
    document.addEventListener("pointerdown", dismissNow, { passive: true });
    document.addEventListener("scroll", dismissNow, { passive: true, capture: true });
    window.addEventListener("keydown", onKey);
    return () => {
      clearTimer();
      document.removeEventListener("pointerover", onOver);
      document.removeEventListener("pointerdown", dismissNow);
      document.removeEventListener("scroll", dismissNow, true);
      window.removeEventListener("keydown", onKey);
    };
  }, [tip]);

  if (!tip) return null;
  return (
    <div
      role="tooltip"
      className={`os-roving-tooltip ${tip.instant ? "instant" : ""}`}
      style={{ left: tip.x, top: tip.y }}
    >
      <span>{tip.label}</span>
      {tip.shortcut && <kbd className="kbd-hint">{tip.shortcut}</kbd>}
    </div>
  );
}
