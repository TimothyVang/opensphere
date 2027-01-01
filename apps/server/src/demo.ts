import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { createOpenSphereApp } from "./index.js";

/** Serve MCP as newline-delimited JSON-RPC until the client closes stdin. stdout carries protocol messages only. */
async function serveStdio(app: ReturnType<typeof createOpenSphereApp>, stop: Promise<void>): Promise<void> {
  const principal = app.sso.verifyBearer(`Bearer ${app.sso.createApiToken("usr-admin", "mcp-stdio", "Administrator", "admin", 1).token}`);
  if (!principal) throw new Error("The sample administrator could not be authenticated.");
  const lines = createInterface({ input: process.stdin, crlfDelay: Infinity });
  void stop.then(() => lines.close());
  const pending = new Set<Promise<void>>();
  const reply = async (line: string) => {
    let message: unknown;
    try {
      message = JSON.parse(line);
    } catch {
      process.stdout.write('{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error"}}\n');
      return;
    }
    const response = await app.mcp.handle(message, principal, { transport: "stdio" });
    if (response) process.stdout.write(`${JSON.stringify(response)}\n`);
  };
  for await (const line of lines) {
    if (!line.trim()) continue;
    const task = reply(line).finally(() => pending.delete(task));
    pending.add(task);
  }
  await Promise.all(pending);
}

async function runDemo(): Promise<void> {
  const stdio = process.argv.includes("--stdio");
  if (!stdio && !existsSync(new URL("../../web/dist/index.html", import.meta.url))) {
    throw new Error("The web console is not built. Run npm run build, then npm run demo.");
  }

  for (const name of Object.keys(process.env)) {
    if (/^OPENSPHERE_/i.test(name)) delete process.env[name];
  }
  process.env.OPENSPHERE_TEST_FIXTURES = "1";
  process.env.OPENSPHERE_ENABLE_LIVE_DRIVERS = "0";
  process.env.OPENSPHERE_BROWSER = "off";

  const dataDir = mkdtempSync(join(tmpdir(), "opensphere-demo-"));
  try {
    const app = createOpenSphereApp({
      dbPath: join(dataDir, "opensphere.sqlite"),
      host: "127.0.0.1",
      port: 0,
      sampleExercise: { vm_id: "vm-101", baseline: "clean-baseline" },
      mcpToolProfile: process.argv.includes("--full-tool-list") ? "full" : "core",
    });
    const { promise: stop, resolve } = Promise.withResolvers<void>();
    process.once("SIGINT", resolve);
    process.once("SIGTERM", resolve);
    try {
      if (stdio) {
        await serveStdio(app, stop);
      } else {
        await app.listen();
        console.log(`OpenSphere demo: ${app.getIssuer()}`);
        console.log("Sign in as admin with the generated password above. Press Ctrl+C to discard the demo.");
        await stop;
      }
    } finally {
      await app.close();
    }
  } finally {
    rmSync(dataDir, { recursive: true, force: true });
  }
}

try {
  await runDemo();
} catch (error) {
  console.error(error instanceof Error ? error.message : error);
  process.exitCode = 1;
}
