import os from "node:os";
import { execFile } from "node:child_process";
import { createOpenSphereApp } from "../apps/server/src/index.js";

const app = createOpenSphereApp();
await app.listen();
const base = app.getIssuer();

if (process.platform === "linux" && process.env.NOTIFY_SOCKET) {
  execFile("systemd-notify", ["--ready", `--status=OpenSphere v3.0.0 listening on ${base}`], () => undefined);
}

console.log(`OpenSphere v3.0.0 AI-Native Control Plane listening on ${base}`);
console.log(`MCP JSON-RPC:   ${base}/mcp`);
console.log(`Agent Card:     ${base}/.well-known/agent.json`);
console.log(`OIDC Discovery: ${base}/.well-known/openid-configuration`);
console.log(`OpenCA Root CA: ${base}/api/v1/pki/ca.pem`);
console.log(`Prometheus:     ${base}/metrics`);

if (os.getPriority() > os.constants.priority.PRIORITY_NORMAL) {
  console.warn(
    "[opensphere] running below normal process priority; start the server at normal priority (task priority 4).",
  );
}

const graceful = (sig: string) => {
  console.log(`[opensphere] received ${sig}, draining connections and releasing HA lease...`);
  void app.close().then(() => {
    process.exitCode = 0;
  });
};
process.once("SIGINT", () => graceful("SIGINT"));
process.once("SIGTERM", () => graceful("SIGTERM"));
