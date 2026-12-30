import test from "node:test";
import assert from "node:assert/strict";
import { applyThreeSeedTheme, loadThreeSeedTheme, saveThreeSeedTheme } from "../apps/web/src/components/WorkbenchPrimitives.js";

function installDomStubs() {
  const store = new Map<string, string>();
  const props = new Map<string, string>();
  const attrs = new Map<string, string>();

  const prevStorage = (globalThis as Record<string, unknown>).localStorage;
  const prevDoc = (globalThis as Record<string, unknown>).document;

  (globalThis as Record<string, unknown>).localStorage = {
    getItem: (k: string) => store.get(k) ?? null,
    setItem: (k: string, v: string) => {
      store.set(k, v);
    },
    removeItem: (k: string) => {
      store.delete(k);
    },
    clear: () => {
      store.clear();
    },
  };

  const styleObj: Record<string, unknown> = {
    colorScheme: "",
    setProperty: (k: string, v: string) => {
      props.set(k, v);
    },
    getPropertyValue: (k: string) => props.get(k) ?? "",
  };

  (globalThis as Record<string, unknown>).document = {
    documentElement: {
      style: styleObj,
      setAttribute: (k: string, v: string) => {
        attrs.set(k, v);
      },
      getAttribute: (k: string) => attrs.get(k) ?? null,
    },
  };

  return {
    store,
    props,
    attrs,
    styleObj,
    restore() {
      (globalThis as Record<string, unknown>).localStorage = prevStorage;
      (globalThis as Record<string, unknown>).document = prevDoc;
    },
  };
}

test("ThreeSeedTheme defaults to Silicon Rack cryo + obsidian and recovers from corrupt storage", () => {
  const env = installDomStubs();
  try {
    assert.deepEqual(loadThreeSeedTheme(), {
      accent: "cryo",
      surface: "obsidian",
      contrast: "standard",
    });

    env.store.set("opensphere.theme.seeds.v5", "{broken-json");
    assert.deepEqual(loadThreeSeedTheme(), {
      accent: "cryo",
      surface: "obsidian",
      contrast: "standard",
    });

    env.store.set("opensphere.theme.seeds.v5", JSON.stringify({ accent: "cryo" }));
    assert.deepEqual(loadThreeSeedTheme(), {
      accent: "cryo",
      surface: "obsidian",
      contrast: "standard",
    });

    saveThreeSeedTheme({ accent: "cobalt", surface: "daylight", contrast: "high" });
    assert.deepEqual(loadThreeSeedTheme(), {
      accent: "cobalt",
      surface: "daylight",
      contrast: "high",
    });
  } finally {
    env.restore();
  }
});

test("applyThreeSeedTheme writes Silicon Rack dark, daylight, monochrome, and OKLCH tokens", () => {
  const env = installDomStubs();
  try {
    applyThreeSeedTheme({ accent: "cryo", surface: "obsidian", contrast: "standard" });
    assert.equal(env.attrs.get("data-theme"), "dark");
    assert.equal(env.styleObj.colorScheme, "dark");
    assert.equal(env.props.get("--bg-canvas"), "#0b0e11");
    assert.equal(env.props.get("--accent-solid"), "#1ed6b5");
    assert.equal(env.props.get("--accent-fg"), "#061915");

    applyThreeSeedTheme({ accent: "cryo", surface: "daylight", contrast: "high" });
    assert.equal(env.attrs.get("data-theme"), "light");
    assert.equal(env.styleObj.colorScheme, "light");
    assert.equal(env.props.get("--bg-canvas"), "#f3f6f8");
    assert.equal(env.props.get("--accent-solid"), "#0a7b67");
    assert.equal(env.props.get("--fg-secondary"), "#18222b");

    applyThreeSeedTheme({ accent: "alabaster", surface: "graphite", contrast: "high" });
    assert.equal(env.props.get("--bg-canvas"), "#11161b");
    assert.equal(env.props.get("--accent-solid"), "#e8eef2");

    applyThreeSeedTheme({ accent: "emerald", surface: "obsidian", contrast: "standard" });
    assert.match(env.props.get("--accent-solid") ?? "", /^oklch\(/);
  } finally {
    env.restore();
  }
});
