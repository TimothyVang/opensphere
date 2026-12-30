/**
 * Default credentials: persisted (file-backed) databases must not ship well-known passwords or client
 * secrets; in-memory databases keep the fixed dev values the other suites rely on.
 */
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { createOpenSphereApp } from "../apps/server/src/index.js";

const scratchRoot = path.resolve(".scratch", "tmp");

async function withEnv(overrides: Record<string, string | undefined>, fn: () => Promise<void>): Promise<void> {
  const saved = { ...process.env };
  for (const [k, v] of Object.entries(overrides)) {
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
  try {
    await fn();
  } finally {
    for (const k of Object.keys(process.env)) if (!(k in saved)) delete process.env[k];
    Object.assign(process.env, saved);
  }
}

/** Start an app while capturing everything written via console.error during creation. */
async function startCapturing(dbPath: string) {
  const captured: string[] = [];
  const original = console.error;
  console.error = (...args: unknown[]) => {
    captured.push(args.map(String).join(" "));
  };
  let app;
  try {
    app = createOpenSphereApp({ dbPath, enableTelemetryTimer: false });
  } finally {
    console.error = original;
  }
  const port = await app.listen(0, "127.0.0.1");
  return { app, base: `http://127.0.0.1:${port}`, stderr: captured.join("\n") };
}

const login = (base: string, username: string, password: string) =>
  fetch(`${base}/api/v1/auth/login`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ username, password }),
  });

const clientCredentials = (base: string, clientId: string, secret: string) =>
  fetch(`${base}/oauth2/token`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ grant_type: "client_credentials", client_id: clientId, client_secret: secret, scope: "opensphere:api" }),
  });

function withTempDb(fn: (dbPath: string) => Promise<void>): Promise<void> {
  fs.mkdirSync(scratchRoot, { recursive: true });
  const dir = fs.mkdtempSync(path.join(scratchRoot, "cred-"));
  return fn(path.join(dir, "opensphere.sqlite")).finally(() => fs.rmSync(dir, { recursive: true, force: true }));
}

test("file-backed DB rejects old defaults and prints working generated credentials once", () =>
  withEnv({ OPENSPHERE_ADMIN_PASSWORD: undefined, OPENSPHERE_AGENT_CLIENT_SECRET: undefined }, () =>
    withTempDb(async (dbPath) => {
      const { app, base, stderr } = await startCapturing(dbPath);
      try {
        assert.match(stderr, /first-run credentials/);
        assert.match(stderr, /shown ONCE/);
        assert.match(stderr, /OPENSPHERE_ADMIN_PASSWORD/);
        assert.equal((await login(base, "admin", "OpenSphere!2026")).status, 401);
        assert.equal((await login(base, "operator", "Operator!2026")).status, 401);
        assert.notEqual((await clientCredentials(base, "opensphere-ai-agent", "opensphere-agent-secret-2026")).status, 200);
        assert.notEqual((await clientCredentials(base, "opensphere-automation", "opensphere-dev-client-secret")).status, 200);

        const adminPass = /user\s+admin\s+(\S+)/.exec(stderr)?.[1];
        assert.ok(adminPass, "banner lists the admin password");
        const ok = await login(base, "admin", adminPass);
        assert.equal(ok.status, 200);
        assert.ok(((await ok.json()) as { access_token?: string }).access_token);

        const agentSecret = /client\s+opensphere-ai-agent\s+(\S+)/.exec(stderr)?.[1];
        assert.ok(agentSecret, "banner lists the agent client secret");
        assert.equal((await clientCredentials(base, "opensphere-ai-agent", agentSecret)).status, 200);
      } finally {
        await app.close();
      }

      // Second start on the same file: no reseed, no banner.
      const again = await startCapturing(dbPath);
      try {
        assert.doesNotMatch(again.stderr, /first-run credentials/);
      } finally {
        await again.app.close();
      }
    }),
  ));

test("env-provided admin password and agent secret are used and never printed", () => {
  const adminPass = "Env-Admin-Pass-" + Date.now();
  const agentSecret = "env-agent-secret-" + Date.now();
  return withEnv({ OPENSPHERE_ADMIN_PASSWORD: adminPass, OPENSPHERE_AGENT_CLIENT_SECRET: agentSecret }, () =>
    withTempDb(async (dbPath) => {
      const { app, base, stderr } = await startCapturing(dbPath);
      try {
        assert.ok(!stderr.includes(adminPass), "env admin password must not be printed");
        assert.ok(!stderr.includes(agentSecret), "env agent secret must not be printed");
        assert.doesNotMatch(stderr, /user\s+admin\s/);
        assert.equal((await login(base, "admin", adminPass)).status, 200);
        assert.equal((await clientCredentials(base, "opensphere-ai-agent", agentSecret)).status, 200);
        // Other seeded users still get random credentials, so the banner still appears for them.
        assert.match(stderr, /user\s+operator\s+\S+/);
      } finally {
        await app.close();
      }
    }),
  );
});

test("in-memory DB keeps fixed dev credentials and prints nothing", () =>
  withEnv({ OPENSPHERE_ADMIN_PASSWORD: undefined, OPENSPHERE_AGENT_CLIENT_SECRET: undefined }, async () => {
    const { app, base, stderr } = await startCapturing(":memory:");
    try {
      assert.doesNotMatch(stderr, /first-run credentials/);
      for (const [u, p] of [
        ["admin", "OpenSphere!2026"],
        ["operator", "Operator!2026"],
        ["analyst", "Analyst!2026"],
        ["auditor", "Auditor!2026"],
      ]) {
        assert.equal((await login(base, u, p)).status, 200, `${u} dev login`);
      }
      assert.equal((await clientCredentials(base, "opensphere-ai-agent", "opensphere-agent-secret-2026")).status, 200);
    } finally {
      await app.close();
    }
  }));
