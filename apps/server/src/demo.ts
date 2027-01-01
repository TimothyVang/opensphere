import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createOpenSphereApp } from "./index.js";

async function runDemo(): Promise<void> {
  if (!existsSync(new URL("../../web/dist/index.html", import.meta.url))) {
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
    });
    const { promise: stop, resolve } = Promise.withResolvers<void>();
    process.once("SIGINT", resolve);
    process.once("SIGTERM", resolve);
    try {
      await app.listen();
      console.log(`OpenSphere demo: ${app.getIssuer()}`);
      console.log("Sign in as admin with the generated password above. Press Ctrl+C to discard the demo.");
      await stop;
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
