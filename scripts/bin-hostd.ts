import fs from "node:fs";
import os from "node:os";
import { execFile } from "node:child_process";
import { createHostdApp } from "../apps/hostd/src/index.js";
import * as zfsStore from "../apps/hostd/src/zfs.js";

function parseDatastorePaths(spec: string | undefined): string[] {
  if (!spec) return [];
  return spec
    .split(",")
    .map((part) => part.split("=")[1]?.trim())
    .filter((v): v is string => Boolean(v));
}

const app = createHostdApp();
const boundPort = await app.listen();
if (process.platform === "linux" && process.env.NOTIFY_SOCKET) {
  execFile("systemd-notify", ["--ready", `--status=opensphere-hostd listening on ${app.host}:${boundPort}`], () => undefined);
}
const pools = await zfsStore.importPools(parseDatastorePaths(process.env.OPENSPHERE_HOSTD_DATASTORES)).catch(() => []);
if (pools.length) console.log(`[hostd] imported ZFS pool(s): ${pools.join(", ")}`);
const prof = await app.restoreProfile();
if (prof.restored) console.log(`[hostd] restored host profile from the shared datastore: ${prof.segments} segment(s), HA ${prof.ha ? "on" : "off"}`);
const net0 = await app.reconcileNetwork();
const kvmReady = fs.existsSync("/dev/kvm");
console.log(
  `OpenSphere Bare-Metal Host Daemon (opensphere-hostd v3.0.0) listening on http://${app.host}:${boundPort} | arch=${os.arch()} cores=${os.cpus().length} kvm=${kvmReady} overlays=${net0.length}`,
);
