import { createHash, timingSafeEqual } from "node:crypto";
import { readFileSync } from "node:fs";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { QualificationJournal, QualificationRun, readQualificationConfig } from "./qualification-run.js";
import { QualificationError, requireEvidence } from "./qualification-soap.js";

const loopback = "127.0.0.1";
const maxBody = 4096;
const approvalPattern = /^[a-f0-9]{64}$/;

function setting(name: string) {
  const value = process.env[`OPENSPHERE_QUALIFICATION_${name}`];
  requireEvidence(value, "missing_qualification_setting");
  return value;
}

async function body(req: IncomingMessage): Promise<Record<string, unknown>> {
  requireEvidence(req.headers["content-type"] === "application/json", "expected_json");
  const length = req.headers["content-length"];
  requireEvidence(length && /^\d{1,4}$/.test(length) && Number(length) <= maxBody, "invalid_body_length");
  const chunks: Buffer[] = [];
  let bytes = 0;
  for await (const chunk of req) {
    bytes += chunk.length;
    requireEvidence(bytes <= maxBody, "body_too_large");
    chunks.push(chunk);
  }
  let result: unknown;
  try {
    result = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(Buffer.concat(chunks, bytes))) as unknown;
  } catch {
    throw new QualificationError("invalid_json");
  }
  requireEvidence(result !== null && typeof result === "object" && !Array.isArray(result), "expected_object");
  return result as Record<string, unknown>;
}

function send(res: ServerResponse, status: number, result: unknown) {
  if (res.destroyed) return;
  const json = JSON.stringify(result);
  res.writeHead(status, {
    "content-type": "application/json", "content-length": Buffer.byteLength(json),
    "cache-control": "no-store", "connection": "close", "x-content-type-options": "nosniff",
  }).end(json);
}

function hash(value: string) {
  return createHash("sha256").update(value).digest();
}

async function main() {
  const [mode, ...extra] = process.argv.slice(2);
  requireEvidence(extra.length === 0 && (mode === "init" || mode === "read-only" || mode === "write"), "expected_init_read_only_or_write");
  const config = readQualificationConfig(JSON.parse(readFileSync(setting("RESERVATION"), "utf8")));
  if (mode === "init") {
    new QualificationJournal(setting("JOURNAL"), config, true).close();
    console.log(JSON.stringify({ state: "journal_initialized" }));
    return;
  }
  const port = process.env.OPENSPHERE_QUALIFICATION_PORT ?? "0";
  requireEvidence(/^\d{1,5}$/.test(port) && Number(port) <= 65535 && Number(port) !== 8443, "invalid_loopback_port");
  const token = setting("TOKEN");
  requireEvidence(approvalPattern.test(token), "invalid_loopback_token");
  const tokenHash = hash(`Bearer ${token}`);
  const credentials = { username: setting("USERNAME"), password: setting("PASSWORD") };
  if (mode === "write") requireEvidence(setting("ARM_RESERVATION") === config.reservationId, "reservation_not_armed");
  const journal = new QualificationJournal(setting("JOURNAL"), config);
  const run = new QualificationRun(config, journal, credentials, mode === "write");
  let handlers = 0;
  let httpClosed = false;
  function closeDrainedJournal() {
    if (httpClosed && handlers === 0) journal.close();
  }
  const server = createServer({ maxHeaderSize: 4096, requestTimeout: 5000, headersTimeout: 5000, connectionsCheckingInterval: 1000 },
    async (req, res) => {
      handlers++;
      try {
        await handle(req, res);
      } finally {
        handlers--;
        closeDrainedJournal();
      }
    });

  async function handle(req: IncomingMessage, res: ServerResponse) {
    const address = server.address();
    if (!address || typeof address === "string" || req.socket.remoteAddress !== loopback
      || req.headers.host !== `${loopback}:${address.port}` || req.headers.origin !== undefined) {
      send(res, 403, { error: "loopback_only" });
      return;
    }
    const authorization = req.headers.authorization;
    if (!authorization || !timingSafeEqual(hash(authorization), tokenHash)) {
      send(res, 401, { error: "unauthorized" });
      return;
    }
    try {
      if (req.method === "GET" && req.url === "/status") return send(res, 200, run.status());
      if (req.method !== "POST" || !["/preflight", "/execute", "/reconcile", "/cleanup"].includes(req.url ?? "")) {
        return send(res, 404, { error: "unknown_operation" });
      }
      const input = await body(req);
      if (req.url === "/preflight" || req.url === "/reconcile") {
        requireEvidence(Object.keys(input).length === 0, "unexpected_parameters");
        const result = req.url === "/preflight" ? await run.preflight() : await run.reconcile();
        return send(res, 200, result);
      }
      const { digest } = input;
      requireEvidence(Object.keys(input).length === 1 && typeof digest === "string" && approvalPattern.test(digest), "expected_plan_digest");
      const result = req.url === "/execute" ? await run.execute(digest) : await run.cleanup(digest);
      return send(res, 202, result);
    } catch (error) {
      if (error instanceof QualificationError) return send(res, 409, { error: error.code });
      send(res, 500, { error: "qualification_operation_failed" });
    }
  }

  server.maxConnections = 16;
  let shuttingDown = false;
  const shutdown = () => {
    if (shuttingDown) return;
    shuttingDown = true;
    server.close(() => {
      httpClosed = true;
      closeDrainedJournal();
    });
  };
  server.on("error", () => {
    console.error("qualification_listener_failed");
    process.exitCode = 1;
    shutdown();
  });
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
  server.listen(Number(port), loopback, () => {
    const address = server.address();
    if (address && typeof address === "object") console.log(JSON.stringify({ mode, url: `http://${loopback}:${address.port}` }));
  });
}

main().catch(error => {
  console.error(error instanceof QualificationError ? error.code : "qualification_startup_failed");
  process.exitCode = 1;
});
