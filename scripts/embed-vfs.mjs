import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const TARGET = path.join(ROOT, "apps/server/src/embedded-vfs.generated.ts");

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".json": "application/json",
  ".woff2": "font/woff2",
};

const STUB = `export interface EmbeddedAssetPayload {
  readonly contentType: string;
  readonly immutable: boolean;
  readonly base64: string;
}

export const EMBEDDED_BUNDLE: {
  readonly schemaSql: string;
  readonly skillMd: string | null;
  readonly webAssets: Readonly<Record<string, EmbeddedAssetPayload>>;
} = {
  schemaSql: "",
  skillMd: null,
  webAssets: {},
};
`;

function walk(dir, prefix = "") {
  const out = {};
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    const abs = path.join(dir, ent.name);
    const rel = prefix ? `${prefix}/${ent.name}` : ent.name;
    if (ent.isDirectory()) {
      Object.assign(out, walk(abs, rel));
    } else if (ent.isFile()) {
      const ext = path.extname(ent.name).toLowerCase();
      const raw = fs.readFileSync(abs);
      out[rel] = {
        contentType: MIME[ext] || "application/octet-stream",
        immutable: rel.startsWith("assets/"),
        base64: raw.toString("base64"),
      };
    }
  }
  return out;
}

if (process.argv.includes("--reset")) {
  fs.writeFileSync(TARGET, STUB, "utf8");
  console.log("[embed-vfs] reset embedded-vfs.generated.ts to clean dev stub");
} else {
  const schemaPath = path.join(ROOT, "apps/server/src/db/schema.sql");
  const skillPath = path.join(ROOT, "skills/opensphere/SKILL.md");
  const webDist = path.join(ROOT, "apps/web/dist");

  if (!fs.existsSync(path.join(webDist, "index.html"))) {
    throw new Error(`apps/web/dist/index.html not found at ${webDist}; run npm run build:web first`);
  }

  const schemaSql = fs.readFileSync(schemaPath, "utf8");
  const skillMd = fs.existsSync(skillPath) ? fs.readFileSync(skillPath, "utf8") : null;
  const webAssets = walk(webDist);

  const code = `export interface EmbeddedAssetPayload {
  readonly contentType: string;
  readonly immutable: boolean;
  readonly base64: string;
}

export const EMBEDDED_BUNDLE: {
  readonly schemaSql: string;
  readonly skillMd: string | null;
  readonly webAssets: Readonly<Record<string, EmbeddedAssetPayload>>;
} = ${JSON.stringify({ schemaSql, skillMd, webAssets }, null, 2)};
`;

  fs.writeFileSync(TARGET, code, "utf8");
  console.log(`[embed-vfs] embedded schema.sql + ${Object.keys(webAssets).length} web dist asset(s) into ${path.relative(ROOT, TARGET)}`);
}
