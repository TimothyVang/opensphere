import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import test, { type TestContext } from "node:test";
import { promisify } from "node:util";
import { instanceUuid, placement, principal, startOracle, type FaultMode, type Oracle } from "./fixtures/vcenter-qualification.js";

const exec = promisify(execFile);
const entry = ["--import", "tsx", "apps/server/src/drivers/vcenter/qualification-listener.ts"];
const scratchRoot = join(".scratch", "tmp");
const sha = "a".repeat(40);

type Plan = { digest: string; expires: number; scratch: { name: string; marker: string; vmx: string; spec: string; createArgs: string } };
type Data = { phase?: string; plan?: Plan; error?: string; outcome?: string; task?: { type: string; id: string }; createTask?: { type: string; id: string }; absentAt?: number; inventoryPresent?: boolean; directoryPresent?: boolean; awaitingReceipt?: boolean; notDispatched?: string; taskState?: string };

async function fixture(t: TestContext, oracle: Oracle, configOverride: object = {}) {
  await mkdir(scratchRoot, { recursive: true });
  const root = await mkdtemp(join(scratchRoot, "vcenter-qualification-"));
  const stops: (() => Promise<void>)[] = [];
  t.after(async () => {
    await Promise.all(stops.map(stop => stop()));
    await rm(root, { recursive: true, force: true, maxRetries: 4 });
  });
  const reservation = join(root, "reservation.json");
  const journal = join(root, "journal.sqlite");
  const token = randomBytes(32).toString("hex");
  const now = Date.now();
  const config = {
    reservationId: "test-reservation", owner: "Fixture owner", healthAndLicenseReceipt: "fixture-health", isolation: { verifier: "Fixture reviewer", receipt: "fixture-isolation" },
    scopeReceipt: "fixture-scope", trustReceipt: "fixture-pin", candidateSha: sha,
    limits: { vms: 1, vcpus: 1, memoryMiB: 128, disks: 0, nics: 0 },
    endpoint: oracle.endpoint, fingerprint: oracle.fingerprint, instanceUuid, principal,
    notBefore: now - 1000, createBefore: now + 90_000, cleanupBefore: now + 600_000,
    placement, ...configOverride,
  };
  await writeFile(reservation, JSON.stringify(config));
  const env = {
    ...process.env,
    OPENSPHERE_QUALIFICATION_RESERVATION: reservation, OPENSPHERE_QUALIFICATION_JOURNAL: journal,
    OPENSPHERE_QUALIFICATION_PORT: "0", OPENSPHERE_QUALIFICATION_TOKEN: token,
    OPENSPHERE_QUALIFICATION_ARM_RESERVATION: config.reservationId,
    OPENSPHERE_QUALIFICATION_USERNAME: principal, OPENSPHERE_QUALIFICATION_PASSWORD: "only-fixture-password",
    NODE_TLS_REJECT_UNAUTHORIZED: "1",
  };
  const invoke = (mode: string, extra: Record<string, string> = {}) => exec(process.execPath, [...entry, mode], { env: { ...env, ...extra }, timeout: 10_000 });
  async function init() {
    const initialized = await invoke("init");
    assert.equal(JSON.parse(initialized.stdout).state, "journal_initialized");
  }
  async function listen(mode: "read-only" | "write" = "write", extra: Record<string, string> = {}, imports: string[] = [], ipc = false) {
    const child = spawn(process.execPath, [...imports.flatMap(path => ["--import", path]), ...entry, mode], {
      env: { ...env, ...extra }, stdio: ["ignore", "pipe", "pipe", ...(ipc ? ["ipc" as const] : [])],
    });
    const exited = once(child, "exit");
    const { stdout: output, stderr } = child;
    assert.ok(output && stderr);
    let failure = "";
    stderr.setEncoding("utf8").on("data", part => { failure += part; });
    const stop = async () => {
      if (child.exitCode === null && child.signalCode === null) child.kill();
      await exited;
    };
    stops.push(stop);
    const url = await new Promise<string>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("qualification listener startup timeout")), 10_000);
      void exited.then(([code]) => { clearTimeout(timer); reject(new Error(`qualification listener exited (${code}): ${failure}`)); });
      let stdout = "";
      output.setEncoding("utf8").on("data", part => {
        stdout += part;
        const eol = stdout.indexOf("\n");
        if (eol < 0) return;
        clearTimeout(timer);
        try {
          const ready = JSON.parse(stdout.slice(0, eol));
          assert.equal(ready.mode, mode);
          assert.match(ready.url, /^http:\/\/127\.0\.0\.1:\d+$/);
          assert.notEqual(new URL(ready.url).port, "8443");
          resolve(ready.url);
        } catch (error) {
          reject(error);
        }
      });
    });
    async function request(path: string, input?: unknown, headers: Record<string, string> = {}, signal?: AbortSignal) {
      const response = await fetch(`${url}${path}`, {
        method: input === undefined ? "GET" : "POST",
        headers: { authorization: `Bearer ${token}`, ...(input === undefined ? {} : { "content-type": "application/json" }), ...headers },
        body: input === undefined ? undefined : JSON.stringify(input),
        signal: signal ? AbortSignal.any([signal, AbortSignal.timeout(20_000)]) : AbortSignal.timeout(20_000),
      });
      const raw = await response.text();
      assert.doesNotMatch(raw, /PRIVATE-UPSTREAM-TEXT|only-fixture-password|qualification-fixture-key/);
      return { status: response.status, data: JSON.parse(raw) as Data };
    }
    async function preflight() {
      const { status, data } = await request("/preflight", {});
      assert.equal(status, 200, JSON.stringify(data));
      assert.equal(data.phase, "planned");
      assert.ok(data.plan);
      return data.plan;
    }
    return { url, request, preflight, stop, child, exited, stderr: () => failure };
  }
  return { listen, invoke, init, config, reservation, journal, root };
}

async function withOracle(t: TestContext, certIp?: string) {
  const oracle = await startOracle(certIp);
  t.after(oracle.close);
  return oracle;
}

function exactDispatch(oracle: Oracle, plan: Plan) {
  const expectedSpec = `<name>${plan.scratch.name}</name><version>vmx-19</version><guestId>otherGuest64</guestId><annotation>${plan.scratch.marker}</annotation><files><vmPathName>${plan.scratch.vmx}</vmPathName></files><numCPUs>1</numCPUs><memoryMB>128</memoryMB>`;
  const args = `<_this type="Folder">group-v14</_this><config>${expectedSpec}</config><pool type="ResourcePool">resgroup-13</pool><host type="HostSystem">host-11</host>`;
  assert.equal(plan.scratch.spec, expectedSpec);
  assert.equal(plan.scratch.createArgs, args);
  assert.deepEqual(oracle.writes.filter(write => write.op === "CreateVM_Task"), [{ op: "CreateVM_Task", args }]);
}

test("operator listener: preflight is read-only; exact create is one-shot across listeners, restart and teardown", { timeout: 45_000 }, async t => {
  const oracle = await withOracle(t);
  const f = await fixture(t, oracle);
  await f.init();
  const readonly = await f.listen("read-only");
  assert.equal((await readonly.request("/status", undefined, { authorization: "" })).status, 401);
  assert.equal((await readonly.request("/status", undefined, { origin: "http://example.test" })).status, 403);
  assert.equal((await readonly.request("/mcp", {})).status, 404);
  const p = await readonly.preflight();
  assert.deepEqual(oracle.writes, []);
  assert.equal((await readonly.request("/execute", { digest: p.digest })).data.error, "writes_disabled");
  await readonly.stop();
  await assert.rejects(f.invoke("init"), /qualification_startup_failed/);
  await assert.rejects(f.invoke("write", { OPENSPHERE_QUALIFICATION_ARM_RESERVATION: "different" }), /reservation_not_armed/);
  const a = await f.listen();
  const b = await f.listen();
  await assert.rejects(f.invoke("read-only", { OPENSPHERE_QUALIFICATION_PORT: new URL(a.url).port }),
    { code: 1, stderr: /qualification_listener_failed/ });
  assert.equal((await a.request("/execute", { digest: "0".repeat(64) })).data.error, "plan_digest_mismatch");
  assert.equal((await a.request("/execute", { digest: p.digest, host: "host-elsewhere" })).data.error, "expected_plan_digest");
  oracle.modes.mount = "readOnly";
  assert.equal((await a.request("/execute", { digest: p.digest })).status, 409);
  oracle.modes.mount = "readWrite";
  oracle.modes.defaultDevice = "VirtualSIOController";
  assert.equal((await a.request("/execute", { digest: p.digest })).data.error, "scratch_plan_changed");
  oracle.modes.defaultDevice = "VirtualPCIController";
  assert.deepEqual(oracle.writes, []);
  const submitted = await Promise.all([a, b].map(listener => listener.request("/execute", { digest: p.digest })));
  assert.deepEqual(submitted.map(result => result.status).sort(), [202, 409]);
  assert.equal(submitted.find(result => result.status === 202)?.data.task?.type, "Task");
  exactDispatch(oracle, p);
  const unrelated = await fixture(t, oracle, { reservationId: "unrelated-fixture-reservation" });
  await unrelated.init();
  const unrelatedReader = await unrelated.listen("read-only");
  const unrelatedPlan = await unrelatedReader.preflight();
  assert.notEqual(unrelatedPlan.scratch.vmx, p.scratch.vmx);
  await unrelatedReader.stop();
  await Promise.all([a.stop(), b.stop()]);
  const after = await f.listen();
  assert.equal((await after.request("/status")).data.phase, "creating");
  assert.equal((await after.request("/execute", { digest: p.digest })).status, 409);
  assert.equal((await after.request("/reconcile", {})).data.phase, "created");
  for (const key of ["changeAnnotation", "poweredOn", "addNic", "extraFile", "movedParent", "externalLayout", "missingLayout"] as const) {
    oracle.modes[key] = true;
    assert.equal((await after.request("/cleanup", { digest: p.digest })).status, 409, key);
    oracle.modes[key] = false;
    assert.equal(oracle.writes.length, 1);
  }
  for (const directory of ["snapshotDirectory", "suspendDirectory", "logDirectory", "ftMetadataDirectory"] as const) {
    oracle.modes.externalDirectory = directory;
    const refused = await after.request("/cleanup", { digest: p.digest });
    assert.equal(refused.status, 409);
    assert.equal(refused.data.error, "external_vm_file_directory", directory);
    assert.equal(oracle.writes.length, 1);
  }
  oracle.modes.externalDirectory = undefined;
  oracle.modes.retainedDirectory = true;
  const cleanup = await after.request("/cleanup", { digest: p.digest });
  assert.equal(cleanup.status, 202, JSON.stringify(cleanup.data));
  assert.equal(cleanup.data.task?.type, "Task");
  assert.equal(cleanup.data.createTask?.type, "Task");
  assert.deepEqual(oracle.writes[1], { op: "Destroy_Task", args: '<_this type="VirtualMachine">vm-24</_this>' });
  oracle.modes.badAbsence = true;
  assert.equal((await after.request("/reconcile", {})).data.error, "wrong_missing_object");
  oracle.modes.badAbsence = false;
  oracle.modes.absenceAnnotation = "conflicting";
  assert.equal((await after.request("/reconcile", {})).data.error, "invalid_structure_type");
  oracle.modes.absenceAnnotation = "matching";
  const pending = await after.request("/reconcile", {});
  assert.equal(pending.data.phase, "destroying");
  assert.equal(pending.data.directoryPresent, true);
  oracle.modes.retainedDirectory = false;
  oracle.modes.bogusFolder = true;
  for (const synchronousSearchFault of [false, true]) {
    oracle.modes.synchronousSearchFault = synchronousSearchFault;
    assert.equal((await after.request("/reconcile", {})).data.error, "datastore_search_failed");
    assert.equal((await after.request("/status")).data.phase, "destroying");
  }
  oracle.modes.bogusFolder = false;
  oracle.modes.absenceAnnotation = undefined;
  oracle.modes.searchAnnotation = "conflicting";
  assert.equal((await after.request("/reconcile", {})).data.error, "invalid_structure_type");
  oracle.modes.searchAnnotation = undefined;
  const final = await after.request("/reconcile", {});
  assert.equal(final.data.phase, "cleaned");
  assert.ok(final.data.absentAt);
  assert.equal((await after.request("/cleanup", { digest: p.digest })).status, 409);
  assert.equal(oracle.writes.length, 2);
  console.log("qualification loopback trace: plan only → one exact create across two processes → restart → blocked unsafe cleanup → one destroy → inventory and datastore absent");
});

test("preflight refuses missing, inconsistent, inaccessible and ambiguous upstream evidence", { timeout: 40_000 }, async t => {
  const oracle = await withOracle(t);
  const f = await fixture(t, oracle);
  await f.init();
  const listener = await f.listen();
  const cases = [
    ["wrongHostRef", true], ["omitHostProperty", true], ["duplicateDatastore", true], ["foreignPool", true],
    ["connection", "disconnected"], ["health", "red"], ["freeSpace", 0], ["mount", "readOnly"],
    ["mounted", "false"], ["mounted", "0"], ["mounted", "yes"], ["mountedType", "xsd:string"],
    ["privilege", false], ["nameOccupied", true],
    ["defaultDevice", "VirtualVmxnet3"], ["defaultDevice", "FutureUnknownDevice"], ["compatibility", "warning"],
    ["compatibility", "foreign"], ["compatibility", "multiple"], ["bogusFolder", true],
    ["untypedSearchTaskFault", true], ["principal", "wrong@vsphere.local"],
    ["instanceUuid", "6a353a35-38fa-4506-97bc-e9944741ce62"], ["redirect", true], ["dtd", true], ["foreignXml", true],
  ] as const;
  const modes: Record<string, unknown> = oracle.modes;
  for (const [key, value] of cases) {
    const before = modes[key];
    modes[key] = value;
    const refused = await listener.request("/preflight", {});
    modes[key] = before;
    assert.equal(refused.status, 409, `${key}=${value}: ${JSON.stringify(refused.data)}`);
    assert.equal((await listener.request("/status")).data.phase, "reserved");
    assert.equal(oracle.writes.length, 0, key);
  }
  oracle.modes.mounted = "1";
  await listener.preflight();
  oracle.modes.mounted = undefined;
  const plan = await listener.preflight();
  oracle.modes.mounted = "false";
  assert.equal((await listener.request("/execute", { digest: plan.digest })).data.error, "host_mount");
  assert.equal((await listener.request("/status")).data.phase, "planned");
  assert.deepEqual(oracle.writes, []);
});

test("reservation init requires all receipts, independent review and exact one-VM zero-NIC limits", { timeout: 25_000 }, async t => {
  const oracle = await withOracle(t);
  const f = await fixture(t, oracle);
  for (const key of ["scopeReceipt", "healthAndLicenseReceipt", "trustReceipt", "isolation"] as const) {
    await writeFile(f.reservation, JSON.stringify({ ...f.config, [key]: undefined }));
    await assert.rejects(f.invoke("init"), /invalid_reservation_config/, key);
  }
  for (const [key, value] of Object.entries({ nics: 1, disks: 1, vms: 2, vcpus: 2, memoryMiB: 256 })) {
    await writeFile(f.reservation, JSON.stringify({ ...f.config, limits: { ...f.config.limits, [key]: value } }));
    await assert.rejects(f.invoke("init"), /invalid_reservation_config/, key);
  }
  await writeFile(f.reservation, JSON.stringify({ ...f.config, isolation: { ...f.config.isolation, verifier: " fixture OWNER " } }));
  await assert.rejects(f.invoke("init"), /independent_isolation_review_required/);
  await writeFile(f.reservation, JSON.stringify(f.config));
  await f.init();
  assert.deepEqual(oracle.calls, []);
});

test("trusted CA verifies the IP SAN before sending SOAP", async t => {
  for (const certIp of ["127.0.0.2", "127.0.0.1"]) {
    const oracle = await withOracle(t, certIp);
    oracle.modes.synchronousSearchFault = true;
    const f = await fixture(t, oracle, { fingerprint: undefined });
    await f.init();
    const caFile = join(f.root, "fixture-ca.pem");
    await writeFile(caFile, oracle.caPem);
    const listener = await f.listen("read-only", { NODE_EXTRA_CA_CERTS: caFile });
    if (certIp === "127.0.0.1") {
      await listener.preflight();
      assert.ok(oracle.calls.includes("Login"));
    } else {
      assert.equal((await listener.request("/preflight", {})).data.error, "soap_request_failed");
      assert.deepEqual(oracle.calls, []);
    }
    assert.deepEqual(oracle.writes, []);
  }
});

test("logout failure does not hide a principal refusal, preflight or recorded create task", async t => {
  const oracle = await withOracle(t);
  const f = await fixture(t, oracle);
  await f.init();
  const listener = await f.listen();
  oracle.modes.logoutFault = true;
  oracle.modes.principal = "wrong@vsphere.local";
  assert.equal((await listener.request("/preflight", {})).data.error, "principal_mismatch");
  assert.equal((await listener.request("/status")).data.phase, "reserved");
  assert.deepEqual(oracle.writes, []);
  oracle.modes.principal = principal;
  const p = await listener.preflight();
  const result = await listener.request("/execute", { digest: p.digest });
  assert.equal(result.status, 202);
  assert.equal(result.data.outcome, "task_recorded");
  assert.equal(result.data.task?.type, "Task");
  assert.equal((await listener.request("/status")).data.task?.id, result.data.task.id);
  exactDispatch(oracle, p);
  await listener.stop();
  assert.equal(oracle.calls.filter(op => op === "Logout").length, 3);
  assert.equal(listener.stderr().match(/qualification_logout_failed/g)?.length, 3);
  assert.doesNotMatch(listener.stderr(), /PRIVATE-UPSTREAM-TEXT|only-fixture-password|qualification-fixture-key/);
});

test("pin and default certificate validation reject an untrusted target before SOAP; journal binds target identity", async t => {
  const oracle = await withOracle(t);
  for (const fingerprint of ["F0".repeat(32), undefined]) {
    const f = await fixture(t, oracle, { fingerprint });
    await f.init();
    const o = await f.listen();
    assert.equal((await o.request("/preflight", {})).status, 409);
    await o.stop();
    assert.deepEqual(oracle.calls, []);
    await writeFile(f.reservation, JSON.stringify({ ...f.config, candidateSha: "b".repeat(40) }));
    await assert.rejects(f.invoke("read-only"), /journal_reservation_mismatch/);
  }
});

test("expired authorization and altered durable bytes cannot submit", { timeout: 25_000 }, async t => {
  const oracle = await withOracle(t);
  const f = await fixture(t, oracle);
  await f.init();
  const clock = join(f.root, "clock");
  await writeFile(clock, "0");
  const preload = "data:text/javascript," + encodeURIComponent(
    "import {readFileSync} from 'node:fs';const now=Date.now;Date.now=()=>now()+Number(readFileSync(process.env.FIXTURE_CLOCK,'utf8'));");
  const o = await f.listen("write", { FIXTURE_CLOCK: clock }, [preload]);
  const p = await o.preflight();
  const db = new DatabaseSync(f.journal);
  try {
    const row = db.prepare("SELECT state FROM reservation").get();
    assert.equal(typeof row?.state, "string");
    const corrupted = JSON.parse(String(row!.state));
    corrupted.plan.scratch.createArgs += "<unapproved/>";
    db.prepare("UPDATE reservation SET state=?").run(JSON.stringify(corrupted));
    assert.equal((await o.request("/execute", { digest: p.digest })).data.error, "plan_digest_mismatch");
    db.prepare("UPDATE reservation SET state=?").run(String(row!.state));
  } finally {
    db.close();
  }
  await writeFile(clock, "100000");
  assert.equal((await o.request("/execute", { digest: p.digest })).data.error, "outside_reservation_window");
  assert.deepEqual(oracle.writes, []);
});

function expireAfterClaim(phase: "creating" | "destroying", at: "cas" | "tls") {
  return "data:text/javascript," + encodeURIComponent(`
    import { DatabaseSync } from 'node:sqlite';
    import tls from 'node:tls';
    import { syncBuiltinESMExports } from 'node:module';
    let armed = false, expired = false;
    const now = Date.now;
    Date.now = () => now() + (expired ? 1_000_000 : 0);
    const prepare = DatabaseSync.prototype.prepare;
    DatabaseSync.prototype.prepare = function (sql) {
      const statement = prepare.call(this, sql);
      if (!sql.startsWith('UPDATE reservation SET revision')) return statement;
      const run = statement.run;
      statement.run = (json, ...args) => {
        const result = run.call(statement, json, ...args);
        const state = JSON.parse(json);
        if (result.changes === 1 && state.awaitingReceipt && state.phase === ${JSON.stringify(phase)}) {
          ${at === "cas" ? "expired = true;" : "armed = true;"}
        }
        return result;
      };
      return statement;
    };
    const connect = tls.connect;
    tls.connect = (...args) => {
      const socket = connect(...args);
      if (armed) {
        armed = false;
        socket.prependOnceListener('secureConnect', () => { expired = true; });
      }
      return socket;
    };
    syncBuiltinESMExports();
  `);
}

for (const [phase, point, endpoint] of [
  ["creating", "cas", "/execute"], ["destroying", "tls", "/cleanup"],
] as const) {
  test(`expiration at ${point} consumes the ${phase} claim without dispatch or later reconciliation`, async t => {
    const oracle = await withOracle(t);
    const f = await fixture(t, oracle);
    await f.init();
    const listener = await f.listen("write", {}, [expireAfterClaim(phase, point)]);
    const p = await listener.preflight();
    if (phase === "destroying") {
      assert.equal((await listener.request("/execute", { digest: p.digest })).data.outcome, "task_recorded");
      assert.equal((await listener.request("/reconcile", {})).data.phase, "created");
    }
    const result = await listener.request(endpoint, { digest: p.digest });
    assert.equal(result.status, 202);
    assert.equal(result.data.phase, phase);
    assert.equal(result.data.outcome, "submission_window_closed");
    assert.equal(result.data.awaitingReceipt, undefined);
    assert.equal(result.data.task, undefined);
    await listener.stop();
    if (phase === "destroying") oracle.forgetScratch();
    const restarted = await f.listen();
    assert.equal((await restarted.request("/status")).data.notDispatched, "submission_window_closed");
    const calls = oracle.calls.length;
    const reconciled = await restarted.request("/reconcile", {});
    assert.equal(reconciled.data.phase, phase);
    assert.equal(reconciled.data.outcome, "submission_window_closed");
    assert.equal((await restarted.request(endpoint, { digest: p.digest })).status, 409);
    assert.equal(oracle.calls.length, calls);
    assert.deepEqual(oracle.writes.map(write => write.op), phase === "creating" ? [] : ["CreateVM_Task"]);
  });
}

for (const [phase, op, path, outcome] of [
  ["creating", "CreateVM_Task", "/execute", "creation_not_verified"],
  ["destroying", "Destroy_Task", "/cleanup", "cleanup_not_verified"],
] as const) {
  test(`reconciliation waits for a contradictory ${op} receipt`, async t => {
    const oracle = await withOracle(t);
    const f = await fixture(t, oracle);
    await f.init();
    const issuer = await f.listen();
    const observer = await f.listen("read-only");
    const p = await issuer.preflight();
    if (phase === "destroying") {
      assert.equal((await issuer.request("/execute", { digest: p.digest })).data.outcome, "task_recorded");
      assert.equal((await observer.request("/reconcile", {})).data.phase, "created");
    }
    const entered = Promise.withResolvers<void>();
    const release = Promise.withResolvers<void>();
    oracle.modes.contradictoryTask = true;
    oracle.modes.beforeMutationReply = async operation => {
      assert.equal(operation, op);
      entered.resolve();
      await release.promise;
    };
    const attempt = issuer.request(path, { digest: p.digest });
    try {
      await Promise.race([entered.promise, attempt.then(result => assert.fail(`no pending write: ${JSON.stringify(result.data)}`))]);
      const calls = oracle.calls.length;
      const pending = await observer.request("/reconcile", {});
      assert.equal(pending.data.phase, phase);
      assert.equal(pending.data.awaitingReceipt, true);
      assert.equal(pending.data.outcome, "awaiting_submission_receipt");
      assert.equal(oracle.calls.length, calls);
      assert.equal((await issuer.request("/cleanup", { digest: p.digest })).status, 409);
    } finally {
      release.resolve();
      await attempt;
    }
    assert.equal((await attempt).data.outcome, "task_recorded");
    const reconciled = await observer.request("/reconcile", {});
    assert.equal(reconciled.data.phase, phase);
    assert.equal(reconciled.data.taskState, "error");
    assert.equal(reconciled.data.outcome, outcome);
    assert.equal(reconciled.data.inventoryPresent, phase === "creating");
    assert.equal(reconciled.data.directoryPresent, phase === "creating");
  });
}

const shutdownOnMessage = "data:text/javascript," + encodeURIComponent(`
  import { Server } from 'node:http';
  const close = Server.prototype.close;
  Server.prototype.close = function (callback) {
    return close.call(this, (error) => {
      callback(error);
      process.emit('SIGINT');
      process.send(error ? 'http_close_failed' : 'http_closed', () => process.disconnect());
    });
  };
  const listen = Server.prototype.listen;
  Server.prototype.listen = function (...args) {
    process.once('message', source => {
      if (source === 'signal') {
        process.emit('SIGTERM');
        process.emit('SIGTERM');
      } else {
        const error = Object.assign(new Error('accept failed'), { code: 'EMFILE', syscall: 'accept' });
        this.emit('error', error);
        this.emit('error', error);
      }
    });
    return listen.apply(this, args);
  };
`);

for (const source of ["signal", "accept error"] as const) {
  test(`disconnect and ${source} drain the issuer through durable receipt settlement`, { timeout: 25_000 }, async t => {
    const oracle = await withOracle(t);
    const f = await fixture(t, oracle);
    await f.init();
    const issuer = await f.listen("write", {}, [shutdownOnMessage], true);
    const plan = await issuer.preflight();
    const entered = Promise.withResolvers<void>();
    const release = Promise.withResolvers<void>();
    oracle.modes.beforeMutationReply = async op => {
      assert.equal(op, "CreateVM_Task");
      entered.resolve();
      await release.promise;
    };
    const disconnect = new AbortController();
    const attempt = issuer.request("/execute", { digest: plan.digest }, {}, disconnect.signal);
    try {
      await Promise.race([entered.promise, attempt.then(result => assert.fail(`no pending write: ${JSON.stringify(result.data)}`))]);
      disconnect.abort();
      await assert.rejects(attempt, { name: "AbortError" });
      const closed = once(issuer.child, "message", { signal: AbortSignal.timeout(4_000) });
      issuer.child.send(source);
      const [ack] = await Promise.race([closed, issuer.exited.then(([code]) => assert.fail(`early issuer exit: ${code}`))]);
      assert.equal(ack, "http_closed");
    } finally {
      release.resolve();
      await attempt.catch(() => {});
    }
    assert.deepEqual(await issuer.exited, [source === "signal" ? 0 : 1, null], issuer.stderr());
    if (source === "accept error") assert.match(issuer.stderr(), /qualification_listener_failed/);
    const restarted = await f.listen("read-only");
    const receipt = (await restarted.request("/status")).data;
    assert.equal(receipt.phase, "creating");
    assert.equal(receipt.awaitingReceipt, undefined);
    assert.equal(receipt.task?.type, "Task");
    assert.equal((await restarted.request("/reconcile", {})).data.phase, "created");
    exactDispatch(oracle, plan);
  });
}

for (const [operation, override, expected] of [
  ["CreateVM_Task", { descriptionId: "VirtualMachine.clone" }, "task_operation_mismatch"],
  ["Destroy_Task", { descriptionId: "VirtualMachine.unregister" }, "task_operation_mismatch"],
  ["Destroy_Task", { name: "UnregisterVM" }, "task_operation_mismatch"],
  ["Destroy_Task", { entity: '<entity type="VirtualMachine">vm-98</entity>' }, "task_target_mismatch"],
] as const) {
  test(`${operation} reconciliation rejects contradictory ${Object.keys(override)[0]}`, async t => {
    const oracle = await withOracle(t);
    const f = await fixture(t, oracle);
    await f.init();
    const issuer = await f.listen();
    const plan = await issuer.preflight();
    oracle.modes.receiptOverride[operation] = override;
    assert.equal((await issuer.request("/execute", { digest: plan.digest })).data.outcome, "task_recorded");
    if (operation === "Destroy_Task") {
      assert.equal((await issuer.request("/reconcile", {})).data.phase, "created");
      assert.deepEqual(oracle.scratchPresence(), { inventory: true, directory: true });
      assert.equal((await issuer.request("/cleanup", { digest: plan.digest })).data.outcome, "task_recorded");
      assert.deepEqual(oracle.scratchPresence(), { inventory: false, directory: false });
      assert.deepEqual(oracle.writes.map(write => write.op), ["CreateVM_Task", "Destroy_Task"]);
    } else {
      assert.deepEqual(oracle.scratchPresence(), { inventory: true, directory: true });
      exactDispatch(oracle, plan);
    }
    await issuer.stop();
    const observer = await f.listen("read-only");
    const refused = await observer.request("/reconcile", {});
    assert.equal(refused.status, 409);
    assert.equal(refused.data.error, expected);
    const receipt = (await observer.request("/status")).data;
    assert.equal(receipt.phase, operation === "CreateVM_Task" ? "creating" : "destroying");
    assert.equal(receipt.task?.type, "Task");
    assert.equal(receipt.absentAt, undefined);
  });
}

for (const mode of ["malformed", "fault", "wrong_task", "drop"] satisfies FaultMode[]) {
  test(`an indeterminate ${mode} create reply consumes the claim without proving absence`, { timeout: 20_000 }, async t => {
    const oracle = await withOracle(t);
    const f = await fixture(t, oracle);
    await f.init();
    const o = await f.listen();
    const p = await o.preflight();
    oracle.modes.createFault = mode;
    const response = await o.request("/execute", { digest: p.digest });
    assert.equal(response.status, 202);
    assert.equal(response.data.outcome, "submission_uncertain");
    assert.equal(response.data.task, undefined);
    await o.stop();
    const restarted = await f.listen();
    const pending = await restarted.request("/reconcile", {});
    assert.equal(pending.data.phase, "creating");
    assert.equal(pending.data.outcome, "creation_not_verified");
    assert.equal(pending.data.inventoryPresent, false);
    assert.equal(pending.data.directoryPresent, false);
    for (const path of ["/execute", "/cleanup"]) assert.equal((await restarted.request(path, { digest: p.digest })).status, 409);
    assert.equal((await restarted.request("/preflight", {})).status, 409);
    exactDispatch(oracle, p);
  });
}

test("lost write replies reconcile by proven ownership and exact absence without reissuing writes", { timeout: 25_000 }, async t => {
  const oracle = await withOracle(t);
  const f = await fixture(t, oracle);
  await f.init();
  const a = await f.listen();
  const p = await a.preflight();
  oracle.modes.commitOnDrop = true;
  oracle.modes.createFault = "drop";
  oracle.modes.destroyFault = "drop";
  assert.equal((await a.request("/execute", { digest: p.digest })).data.outcome, "submission_uncertain");
  await a.stop();
  const b = await f.listen();
  assert.equal((await b.request("/reconcile", {})).data.phase, "created");
  assert.equal((await b.request("/cleanup", { digest: p.digest })).data.outcome, "submission_uncertain");
  assert.equal((await b.request("/cleanup", { digest: p.digest })).status, 409);
  assert.equal((await b.request("/reconcile", {})).data.phase, "cleaned");
  assert.deepEqual(oracle.writes.map(write => write.op), ["CreateVM_Task", "Destroy_Task"]);
});
