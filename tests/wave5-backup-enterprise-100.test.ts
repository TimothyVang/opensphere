process.env.OPENSPHERE_TEST_FIXTURES = "1";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { createOpenSphereApp } from "../apps/server/src/index.js";
import { buildParityServerContext } from "../apps/server/src/virtualization/parity-context.js";
import {
  backupReposRestHandler,
  createBackupRepository,
  deleteBackupPointWithWormGuard,
  evaluateGfsRetention,
  garbageCollectRepository,
  prepareInstantRecovery,
  pruneBackupPolicy,
  restoreFromDeduplicatedBackup,
  signS3RequestV4,
  storeDeduplicatedBackup,
  verifyBackupRepository,
} from "../apps/server/src/virtualization/backup-repos.js";
import { backupStreamServerDeps, planChainRestore, startBackupPoint, startChainRestore } from "../apps/server/src/virtualization/backup-stream.js";
import { backupStreamDeps, handleBackupStreamRoute, withGuestFreeze } from "../apps/hostd/src/backup-stream.js";
import { guestAgentDeps } from "../apps/hostd/src/guest-agent.js";
import type { HostVmRecord } from "../apps/hostd/src/index.js";
import { unpackAndVerifyOvaFileStreaming } from "../apps/server/src/virtualization/vcenter-ovf-backup.js";

test("SPEC-07: Off-host S3 SigV4 Object Lock WORM repository, 4 MiB chunk dedup + AES-256-GCM encryption, bit-rot detection, GFS policy prune, mark-and-sweep GC, staged Instant Recovery & FLR", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "opensphere-w5-s07-"));
  const s3Requests: Array<{
    method: string;
    url: string;
    auth: string | undefined;
    amzDate: string | undefined;
    amzSha256: string | undefined;
    wormMode: string | undefined;
    retainUntil: string | undefined;
    bodySha256: string;
  }> = [];
  const s3Srv = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const body = Buffer.concat(chunks);
      s3Requests.push({
        method: req.method || "GET",
        url: req.url || "",
        auth: req.headers.authorization as string | undefined,
        amzDate: req.headers["x-amz-date"] as string | undefined,
        amzSha256: req.headers["x-amz-content-sha256"] as string | undefined,
        wormMode: req.headers["x-amz-object-lock-mode"] as string | undefined,
        retainUntil: req.headers["x-amz-object-lock-retain-until-date"] as string | undefined,
        bodySha256: crypto.createHash("sha256").update(body).digest("hex"),
      });
      res.writeHead(200);
      res.end();
    });
  });
  await new Promise<void>((r) => s3Srv.listen(0, "127.0.0.1", r));
  const s3Port = (s3Srv.address() as { port: number }).port;

  let app: ReturnType<typeof createOpenSphereApp> | undefined;
  try {
    app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false });
    const ctx = buildParityServerContext({
      db: app.db.sqlite,
      dbPath: path.join(dir, "test.sqlite"),
      sso: app.sso,
      fleet: app.fleet,
      sdn: app.sdn,
      drivers: app.fleet.getDriverRegistry(),
    });

    // 1. Create encrypted S3 Object Lock COMPLIANCE WORM repository with SigV4 credentials
    const repo = createBackupRepository(
      ctx,
      {
        name: "offsite-s3-worm",
        kind: "s3",
        endpoint: `http://127.0.0.1:${s3Port}`,
        bucket_or_path: "opensphere-vault",
        region: "us-west-2",
        access_key: "AKIAOPENSPHERE01",
        secret_key: "SuperSecretS3SigningKey2026!",
        encryption_passphrase: "UltraSecretBackupKey2026!",
        worm_mode: "COMPLIANCE",
        worm_retention_days: 30,
      },
      "admin",
    );
    assert.equal(repo.object_lock_mode, "COMPLIANCE");
    assert.equal(repo.encrypted, true);
    assert.equal(repo.has_credentials, true);
    assert.equal("credentials_enc" in repo, false, "createBackupRepository MUST strip credentials_enc from response");
    assert.equal("encryption_key_enc" in repo, false, "createBackupRepository MUST strip encryption_key_enc from response");

    const dbRow = app.db.sqlite
      .prepare("SELECT credentials_enc, encryption_key_enc FROM backup_repositories WHERE id = ?")
      .get(repo.id) as { credentials_enc: string; encryption_key_enc: string };
    assert.ok(dbRow.encryption_key_enc.startsWith("enc:v1:"), "Repository encryption key must be encrypted at rest in SQLite");
    assert.ok(dbRow.credentials_enc.startsWith("enc:v1:"), "Repository S3 credentials must be encrypted at rest in SQLite");

    // Verify deterministic SigV4 signing helper format
    const sigSample = signS3RequestV4({
      method: "PUT",
      url: `http://127.0.0.1:${s3Port}/opensphere-vault/test.bin`,
      payload: Buffer.from("hello"),
      credentials: { access_key: "AKIAOPENSPHERE01", secret_key: "SuperSecretS3SigningKey2026!", region: "us-west-2" },
      now: new Date("2026-12-03T01:02:03.000Z"),
    });
    assert.equal(sigSample["x-amz-date"], "20261203T010203Z");
    assert.match(
      sigSample.Authorization!,
      /^AWS4-HMAC-SHA256 Credential=AKIAOPENSPHERE01\/20261203\/us-west-2\/s3\/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=[0-9a-f]{64}$/,
    );

    // 2. Store two backups with shared blocks -> proves dedup + AES-256-GCM + SigV4 + chunk & manifest S3 PUTs + WORM headers!
    const sharedBlock = Buffer.alloc(16384, 0x41);
    const unique1 = Buffer.alloc(16384, 0x42);
    const unique2 = Buffer.alloc(16384, 0x43);
    const payload1 = Buffer.concat([sharedBlock, unique1]);
    const payload2 = Buffer.concat([sharedBlock, unique2]);

    const m1 = await storeDeduplicatedBackup(
      ctx,
      repo.id,
      {
        point_id: "pt-w5-1",
        vm_id: "vm-101",
        vm_name: "ubuntu-app-01",
        data: payload1,
        chunk_size: 16384,
        files_index: [{ path: "/etc/nginx/nginx.conf", size: 512, sha256: "abc123" }],
      },
      "admin",
    );
    assert.equal(m1.encrypted, true);
    assert.equal(m1.chunks.length, 2);
    const putChunks1 = s3Requests.filter((r) => r.method === "PUT" && r.url.includes("/chunks/"));
    const putManifest1 = s3Requests.filter((r) => r.method === "PUT" && r.url.includes("/manifests/pt-w5-1.json"));
    assert.equal(putChunks1.length, 2, "2 unique chunks uploaded on first backup");
    assert.equal(putManifest1.length, 1, "Manifest JSON uploaded to S3 on first backup");
    for (const req of s3Requests) {
      assert.equal(req.wormMode, "COMPLIANCE");
      assert.ok(req.retainUntil);
      assert.match(req.auth || "", /^AWS4-HMAC-SHA256 Credential=AKIAOPENSPHERE01\/\d{8}\/us-west-2\/s3\/aws4_request, SignedHeaders=.*, Signature=[0-9a-f]{64}$/);
      assert.match(req.amzDate || "", /^\d{8}T\d{6}Z$/);
      assert.equal(req.amzSha256, req.bodySha256);
    }

    const m2 = await storeDeduplicatedBackup(
      ctx,
      repo.id,
      { point_id: "pt-w5-2", vm_id: "vm-101", vm_name: "ubuntu-app-01", data: payload2, chunk_size: 16384 },
      "admin",
    );
    assert.equal(m2.dedup_saved_bytes, 16384, "Identical chunk must be deduplicated instead of re-uploaded");
    assert.equal(
      s3Requests.filter((r) => r.method === "PUT" && r.url.includes("/chunks/")).length,
      3,
      "Only 1 new unique chunk uploaded on second backup",
    );
    assert.equal(
      s3Requests.filter((r) => r.method === "PUT" && r.url.includes("/manifests/pt-w5-2.json")).length,
      1,
      "Second backup manifest uploaded to S3",
    );

    // 3. Round-trip decrypt/decompress/verify + staged Instant Recovery overlay (no fabricated nbd:// URL!) + FLR
    const restored = restoreFromDeduplicatedBackup(ctx, repo.id, "pt-w5-1");
    assert.deepEqual(restored.data, payload1);
    assert.equal(restored.manifest.files_index?.[0]?.path, "/etc/nginx/nginx.conf");

    const ir = prepareInstantRecovery(ctx, repo.id, "pt-w5-1", "ubuntu-instant-dr", "admin");
    assert.equal(ir.status, "staged_overlay");
    assert.equal("nbd_export" in ir, false, "Must NOT emit a fabricated nbd:// URL when no NBD server is listening");
    assert.deepEqual(ir.disk_paths, [ir.base_image, ir.cow_overlay]);
    assert.ok(fs.existsSync(ir.base_image) && fs.existsSync(ir.cow_overlay));

    // 4. Bit-rot verification passes cleanly, then catches 1-byte tamper in stored chunk!
    const okVerify = verifyBackupRepository(ctx, repo.id, "admin");
    assert.equal(okVerify.ok, true);
    assert.equal(okVerify.checked_points, 2);

    const chunkHash = m2.chunks[1]!.sha256;
    const chunkPath = path.join(dir, "backup-repos", repo.id, "chunks", chunkHash.slice(0, 2), `${chunkHash}.chk`);
    const origBytes = fs.readFileSync(chunkPath);
    const corrupted = Buffer.from(origBytes);
    corrupted[0] ^= 0xff;
    fs.writeFileSync(chunkPath, corrupted);
    const badVerify = verifyBackupRepository(ctx, repo.id, "admin");
    assert.equal(badVerify.ok, false, "Scrub MUST detect 1-byte bit-rot/tamper");
    fs.writeFileSync(chunkPath, origBytes);

    // 5. Fail-closed WORM immutability refuses deletion before retention expires, then allows after expiry + signed S3 DELETEs + GC!
    await assert.rejects(() => deleteBackupPointWithWormGuard(ctx, "pt-w5-1", "admin"), /WORM immutability lock active/);
    const futureMs = Date.now() + 31 * 86_400_000;
    const deleted = await deleteBackupPointWithWormGuard(ctx, "pt-w5-2", "admin", futureMs);
    assert.equal(deleted.deleted, true);
    const manifestDeleteReq = s3Requests.find((r) => r.method === "DELETE" && r.url.includes("/manifests/pt-w5-2.json"));
    assert.ok(manifestDeleteReq, "Deleting backup point must send signed S3 DELETE for its manifest");
    assert.match(manifestDeleteReq.auth || "", /^AWS4-HMAC-SHA256 Credential=AKIAOPENSPHERE01\//);

    const gc = await garbageCollectRepository(ctx, repo.id, "admin");
    assert.equal(gc.removed_chunks, 1, "Mark-and-sweep GC must reclaim unreferenced chunk from deleted backup");
    const chunkDeleteReq = s3Requests.find((r) => r.method === "DELETE" && r.url.includes(`/chunks/${chunkHash.slice(0, 2)}/${chunkHash}.chk`));
    assert.ok(chunkDeleteReq, "GC must send signed S3 DELETE for unreferenced chunk");
    assert.match(chunkDeleteReq.auth || "", /^AWS4-HMAC-SHA256 Credential=AKIAOPENSPHERE01\//);

    // 6. GFS retention evaluation + real backup policy prune (and REST route POST /api/v1/backup-policies/:id/prune)
    const now = Date.UTC(2026, 11, 2, 12, 0, 0);
    const gfs = evaluateGfsRetention(
      [
        { id: "p1", created_at: new Date(now).toISOString(), worm_retain_until: null },
        { id: "p2", created_at: new Date(now - 2 * 86_400_000).toISOString(), worm_retain_until: null },
        { id: "p3", created_at: new Date(now - 10 * 86_400_000).toISOString(), worm_retain_until: new Date(now + 86_400_000).toISOString() },
        { id: "p4", created_at: new Date(now - 11 * 86_400_000).toISOString(), worm_retain_until: null },
      ],
      { keep_hourly: 1, keep_daily: 1, keep_weekly: 0, keep_monthly: 0, keep_yearly: 0 },
      now,
    );
    assert.ok(gfs.worm_protected.some((p) => p.id === "p3"));
    assert.ok(gfs.prune.some((p) => p.id === "p4"));

    // Wire up policy & test pruneBackupPolicy + REST POST /api/v1/backup-policies/:id/prune
    const localRepo = createBackupRepository(
      ctx,
      { name: "local-gfs-repo", kind: "local-dir", endpoint: "file://local", bucket_or_path: path.join(dir, "local-gfs") },
      "admin",
    );
    app.db.sqlite
      .prepare(
        `INSERT INTO backup_policies (id, name, repo_id, selector_json, schedule_cron, quiesce_mode, keep_last, keep_daily, keep_weekly, keep_monthly, immutable_days, enabled, created_at)
         VALUES ('pol-gfs-1', 'gfs-test', ?, '{}', '0 2 * * *', 'best_effort', 1, 2, 0, 0, 0, 1, ?)`,
      )
      .run(localRepo.id, new Date(now).toISOString());
    const insertChain = app.db.sqlite.prepare(
      `INSERT INTO backup_chains (id, vm_id, disk_key, kind, base_id, parent_id, change_source, change_id, bytes, archive_path, status, created_at, completed_at, repo_id, immutable_until)
       VALUES (?, 'vm-101', 'disk0', 'full', ?, NULL, 'none', 'c', 128, NULL, 'complete', ?, ?, ?, ?)`,
    );
    insertChain.run("gp-1", "gp-1", new Date(now).toISOString(), new Date(now).toISOString(), localRepo.id, null);
    insertChain.run("gp-2", "gp-2", new Date(now - 2 * 86_400_000).toISOString(), new Date(now - 2 * 86_400_000).toISOString(), localRepo.id, null);
    insertChain.run("gp-3", "gp-3", new Date(now - 10 * 86_400_000).toISOString(), new Date(now - 10 * 86_400_000).toISOString(), localRepo.id, new Date(now + 86_400_000).toISOString());
    insertChain.run("gp-4", "gp-4", new Date(now - 11 * 86_400_000).toISOString(), new Date(now - 11 * 86_400_000).toISOString(), localRepo.id, null);

    const dryPrune = await pruneBackupPolicy(ctx, "pol-gfs-1", { dry_run: true, now_ms: now }, "admin");
    assert.deepEqual(dryPrune.worm_protected, ["gp-3"]);
    assert.deepEqual(dryPrune.prune, ["gp-4"]);
    assert.deepEqual(dryPrune.deleted, []);

    // Also verify REST route POST /api/v1/backup-policies/:id/prune
    let restPruneStatus = 0;
    let restPruneJson: Record<string, unknown> = {};
    const handled = await backupReposRestHandler(ctx, {
      req: {} as never,
      res: {} as never,
      url: new URL("http://127.0.0.1/api/v1/backup-policies/pol-gfs-1/prune"),
      pathname: "/api/v1/backup-policies/pol-gfs-1/prune",
      method: "POST",
      clientIp: "127.0.0.1",
      requireAuth: () => ({ username: "admin", role: "Administrator", sub: "admin", authMethod: "test" } as never),
      readJsonBody: async () => ({ now_ms: now }),
      readRawBuffer: async () => Buffer.alloc(0),
      sendJson: (st, data) => {
        restPruneStatus = st;
        restPruneJson = data as Record<string, unknown>;
      },
      sendProblem: (st, title, detail) => {
        restPruneStatus = st;
        restPruneJson = { title, detail };
      },
      replyIdem: (st, data) => {
        restPruneStatus = st;
        restPruneJson = data as Record<string, unknown>;
      },
    });
    assert.equal(handled, true);
    assert.equal(restPruneStatus, 200);
    assert.deepEqual(restPruneJson.deleted, ["gp-4"]);
    assert.equal(app.db.sqlite.prepare("SELECT id FROM backup_chains WHERE id = 'gp-4'").get(), undefined);
    assert.ok(app.db.sqlite.prepare("SELECT id FROM backup_chains WHERE id = 'gp-3'").get(), "WORM-locked point must survive policy prune");
  } finally {
    await app?.close();
    await new Promise<void>((r) => s3Srv.close(() => r()));
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("SPEC-07: Real QGA fsfreeze/fsthaw quiescing, hostd bandwidth_mbps/diskKey forwarding, kvm-ssh full/incremental restore & zero-buffer streaming OVA unpack", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "opensphere-w5-stream-"));
  const origQuiesce = backupStreamDeps.quiesceGuest;
  const origRunning = backupStreamDeps.isRunning;
  const origRunHostd = backupStreamDeps.run;
  const origQgaSocketFor = guestAgentDeps.socketFor;
  const origRunServer = backupStreamServerDeps.run;
  const origHostdFetch = backupStreamServerDeps.hostdFetch;
  const origPollMs = backupStreamServerDeps.pollMs;

  // Fake QGA UNIX socket server (named pipe on Windows, UNIX socket on POSIX)
  const qgaPath = process.platform === "win32" ? `\\\\.\\pipe\\opensphere-w5-qga-${crypto.randomUUID().slice(0, 8)}` : path.join(dir, "vm-q.qga");
  const qgaCommands: string[] = [];
  const qgaSrv = net.createServer((sock) => {
    sock.setEncoding("utf8");
    let buf = "";
    sock.on("data", (chunk: string) => {
      buf += chunk;
      let idx: number;
      while ((idx = buf.indexOf("\n")) >= 0) {
        const line = buf.slice(0, idx).trim();
        buf = buf.slice(idx + 1);
        if (!line) continue;
        const msg = JSON.parse(line) as { execute: string; arguments?: Record<string, unknown> };
        if (msg.execute === "guest-sync") {
          sock.write(`${JSON.stringify({ return: msg.arguments?.id })}\n`);
        } else if (msg.execute === "guest-fsfreeze-freeze" || msg.execute === "guest-fsfreeze-thaw") {
          qgaCommands.push(msg.execute);
          sock.write(`${JSON.stringify({ return: 2 })}\n`);
        }
      }
    });
  });
  await new Promise<void>((r) => qgaSrv.listen(qgaPath, r));

  try {
    // 1. Default backupStreamDeps.quiesceGuest calls real QGA guest-fsfreeze-freeze / guest-fsfreeze-thaw over the socket!
    backupStreamDeps.isRunning = () => true;
    guestAgentDeps.socketFor = () => qgaPath;
    const fakeVm = {
      id: "vm-q",
      name: "db",
      power_state: "poweredOn",
      pid: 123,
      disk_path: path.join(dir, "disk0.qcow2"),
      qmp_socket: path.join(dir, "vm-q.qmp"),
      disks: [
        { id: "disk0", bus: "virtio-blk", path: path.join(dir, "disk0.qcow2"), size_gb: 20 },
        { id: "disk1", bus: "virtio-scsi", path: path.join(dir, "disk1.qcow2"), size_gb: 50 },
      ],
    } as unknown as HostVmRecord;

    await assert.rejects(
      () =>
        withGuestFreeze(fakeVm, true, async () => {
          throw new Error("boom");
        }),
      /boom/,
    );
    assert.deepEqual(
      qgaCommands,
      ["guest-fsfreeze-freeze", "guest-fsfreeze-thaw"],
      "Default quiesceGuest MUST issue real QGA guest-fsfreeze-freeze and guaranteed guest-fsfreeze-thaw in finally",
    );

    // 2. Offline addBitmap & listBitmaps forward diskKey to the specific disk (disk1, not hardcoded disk0!)
    backupStreamDeps.isRunning = () => false;
    const hostdQemuCalls: string[][] = [];
    backupStreamDeps.run = async (_cmd, args) => {
      hostdQemuCalls.push(args);
      if (args[0] === "info") {
        return {
          stdout: JSON.stringify({
            "format-specific": { data: { bitmaps: [{ name: "bm-disk1", granularity: 65536 }] } },
          }),
          stderr: "",
        };
      }
      return { stdout: "", stderr: "" };
    };
    let lastStatus = 0;
    let lastJson: Record<string, unknown> = {};
    await handleBackupStreamRoute({
      req: {} as never,
      res: {} as never,
      url: new URL("http://127.0.0.1/host/v1/vms/vm-q/backup/bitmaps"),
      pathname: "/host/v1/vms/vm-q/backup/bitmaps",
      method: "POST",
      hostId: "h1",
      stateDir: dir,
      datastores: {},
      vms: new Map([[fakeVm.id, fakeVm]]),
      vm: fakeVm,
      sub: "backup/bitmaps",
      readJsonBody: async () => ({ name: "bm-disk1", disk_key: "disk1" }),
      sendJson: (st, data) => {
        lastStatus = st;
        lastJson = data as Record<string, unknown>;
      },
    });
    assert.equal(lastStatus, 201);
    assert.equal(lastJson.node, "disk1");
    assert.deepEqual(hostdQemuCalls[0], ["bitmap", "--add", path.join(dir, "disk1.qcow2"), "bm-disk1"]);

    await handleBackupStreamRoute({
      req: {} as never,
      res: {} as never,
      url: new URL("http://127.0.0.1/host/v1/vms/vm-q/backup/bitmaps?disk_key=disk1"),
      pathname: "/host/v1/vms/vm-q/backup/bitmaps",
      method: "GET",
      hostId: "h1",
      stateDir: dir,
      datastores: {},
      vms: new Map([[fakeVm.id, fakeVm]]),
      vm: fakeVm,
      sub: "backup/bitmaps",
      readJsonBody: async () => ({}),
      sendJson: (st, data) => {
        lastStatus = st;
        lastJson = data as Record<string, unknown>;
      },
    });
    assert.equal(lastStatus, 200);
    const items = lastJson.items as Array<{ node: string; name: string }>;
    assert.equal(items[0]?.node, "disk1");
    assert.equal(items[0]?.name, "bm-disk1");
    assert.deepEqual(hostdQemuCalls[1], ["info", "-U", "--output=json", path.join(dir, "disk1.qcow2")]);

    // 3. Constant-memory streaming OVA verifier/unpacker records vmdkOffsets WITHOUT loading VMDK bytes into memory
    const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false });
    try {
      const ova = app.sdn.exportVmOva("vm-101", "admin");
      const ovaFile = path.join(dir, "vm-101.ova");
      fs.writeFileSync(ovaFile, ova.buffer);
      const unpacked = await unpackAndVerifyOvaFileStreaming(ovaFile);
      assert.ok(unpacked.ovf_xml.includes("ubuntu-app-01"));
      assert.ok(unpacked.vmdkOffsets.length >= 1);
      assert.equal("disks" in unpacked, false, "Streaming OVA unpack MUST NOT retain VMDK Buffer array in memory");
      const firstDisk = unpacked.vmdkOffsets[0]!;
      assert.ok(firstDisk.offset >= 512 && firstDisk.size > 0);
      // Stream VMDK directly from disk using recorded offset/size and verify SHA-256 matches
      const streamedSha = await new Promise<string>((resolve, reject) => {
        const h = crypto.createHash("sha256");
        const rs = fs.createReadStream(ovaFile, { start: firstDisk.offset, end: firstDisk.offset + firstDisk.size - 1 });
        rs.on("data", (c: Buffer | string) => h.update(c));
        rs.once("error", reject);
        rs.once("end", () => resolve(h.digest("hex")));
      });
      assert.equal(streamedSha, firstDisk.sha256);

      // 4. Server hostdBackup forwards bandwidth_mbps and quiesce end-to-end into hostd
      const ctx = buildParityServerContext({
        db: app.db.sqlite,
        dbPath: path.join(dir, "test.sqlite"),
        sso: app.sso,
        fleet: app.fleet,
        sdn: app.sdn,
        drivers: app.fleet.getDriverRegistry(),
      });
      const nowIso = new Date().toISOString();
      const clId = (app.db.sqlite.prepare("SELECT id FROM clusters LIMIT 1").get() as { id: string }).id;
      app.db.sqlite
        .prepare(
          "INSERT INTO hosts (id, cluster_id, name, address, driver, cpu_model, cpu_cores, memory_mb, status, hypervisor_version, created_at) VALUES ('h-hd-w5', ?, 'hd-w5', '127.0.0.1:8445', 'hostd', 'EPYC', 8, 16384, 'connected', 'hostd 3.0', ?)",
        )
        .run(clId, nowIso);
      const dsId = (app.db.sqlite.prepare("SELECT id FROM datastores LIMIT 1").get() as { id: string }).id;
      const netId = (app.db.sqlite.prepare("SELECT id FROM networks LIMIT 1").get() as { id: string }).id;
      app.db.sqlite
        .prepare(
          "INSERT INTO vms (id, name, host_id, datastore_id, network_id, guest_os, vcpus, memory_mb, disk_gb, power_state, mac_address, created_at, external_id) VALUES ('vm-hd-w5', 'hd-vm', 'h-hd-w5', ?, ?, 'Ubuntu', 2, 2048, 20, 'poweredOn', '52:54:00:aa:bb:55', ?, 'vm-hd-w5')",
        )
        .run(dsId, netId, nowIso);

      const hostdExportPayloads: Array<Record<string, unknown>> = [];
      backupStreamServerDeps.pollMs = 5;
      backupStreamServerDeps.hostdFetch = async (input, init) => {
        const u = String(input);
        if (init?.method === "POST" && u.endsWith("/backup/export")) {
          const parsed = JSON.parse(String(init.body)) as Record<string, unknown>;
          hostdExportPayloads.push(parsed);
          return new Response(JSON.stringify({ job_id: "bk-1", status: "running" }), { status: 202 });
        }
        return new Response(JSON.stringify({ job_id: "bk-1", status: "complete", bytes_written: 4096, bitmap: "os-cbt-1", target_path: "/tmp/p1.qcow2", live: true }), { status: 200 });
      };
      const bk = startBackupPoint(ctx, { vm_id: "vm-hd-w5", mode: "full", quiesce: false, bandwidth_mbps: 250 }, "admin");
      assert.ok(bk.task_id);
      await app.fleet.waitForTask(bk.task_id!);
      assert.equal(hostdExportPayloads[0]?.quiesce, false);
      assert.equal(hostdExportPayloads[0]?.bandwidth_mbps, 250);

      // 5. kvm-ssh full restore aligns planChainRestore with startChainRestore, uses safe -- dest, and rejects incremental & unsafe paths
      const sshCmds: Array<{ cmd: string; args: string[] }> = [];
      backupStreamServerDeps.run = async (cmd, args) => {
        sshCmds.push({ cmd, args });
        return { code: 0, stdout: "", stderr: "" };
      };
      const now = new Date().toISOString();
      app.db.sqlite
        .prepare(
          "INSERT INTO backup_chains (id, vm_id, disk_key, kind, base_id, parent_id, change_source, change_id, bytes, archive_path, status, created_at, completed_at) VALUES (?, ?, 'disk0', 'full', ?, NULL, 'qemu-dirty-bitmap', 'chk-1', 1024, '/var/backups/vm-104.qcow2', 'complete', ?, ?)",
        )
        .run("bkc-kvm-1", "vm-104", "bkc-kvm-1", now, now);
      app.db.sqlite
        .prepare(
          "INSERT INTO backup_chains (id, vm_id, disk_key, kind, base_id, parent_id, change_source, change_id, bytes, archive_path, status, created_at, completed_at) VALUES (?, ?, 'disk0', 'incremental', 'bkc-kvm-1', 'bkc-kvm-1', 'qemu-dirty-bitmap', 'chk-2', 256, '/var/backups/vm-104-inc.qcow2', 'complete', ?, ?)",
        )
        .run("bkc-kvm-inc", "vm-104", now, now);
      app.db.sqlite
        .prepare(
          "INSERT INTO backup_chains (id, vm_id, disk_key, kind, base_id, parent_id, change_source, change_id, bytes, archive_path, status, created_at, completed_at) VALUES (?, ?, 'disk0', 'full', ?, NULL, 'qemu-dirty-bitmap', 'chk-bad', 1024, '/var/backups/a;rm -rf /', 'complete', ?, ?)",
        )
        .run("bkc-kvm-bad", "vm-104", "bkc-kvm-bad", now, now);

      const fullPlan = planChainRestore(ctx, "bkc-kvm-1");
      assert.equal(fullPlan.valid, true, JSON.stringify(fullPlan.errors));
      const incPlan = planChainRestore(ctx, "bkc-kvm-inc");
      assert.equal(incPlan.valid, false, "Incremental kvm-ssh restore must be rejected in planChainRestore");
      assert.throws(() => startChainRestore(ctx, "bkc-kvm-inc", "admin"), /incremental/i);
      assert.throws(() => startChainRestore(ctx, "bkc-kvm-bad", "admin"), /unsafe/i);

      const restored = startChainRestore(ctx, "bkc-kvm-1", "admin");
      assert.ok(restored.task_id);
      await app.fleet.waitForTask(restored.task_id!);
      const sshCall = sshCmds.find((c) => c.cmd === "ssh" && c.args.includes("qemu-img") && c.args.includes("convert"));
      assert.ok(sshCall);
      assert.ok(sshCall.args.includes("--"), "SSH restore argv MUST separate options from destination with --");
    } finally {
      await app.close();
    }
  } finally {
    await new Promise<void>((r) => qgaSrv.close(() => r()));
    backupStreamDeps.quiesceGuest = origQuiesce;
    backupStreamDeps.isRunning = origRunning;
    backupStreamDeps.run = origRunHostd;
    guestAgentDeps.socketFor = origQgaSocketFor;
    backupStreamServerDeps.run = origRunServer;
    backupStreamServerDeps.hostdFetch = origHostdFetch;
    backupStreamServerDeps.pollMs = origPollMs;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
