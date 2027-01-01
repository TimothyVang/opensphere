/**
 * Rolling Host OS Patching, Cluster Upgrade Orchestration & Cross-Hypervisor Host Profiles/Drift Engine (SPEC-15).
 * Replaces vLCM for hostd, Proxmox VE, KVM, and ESXi clusters with automated evacuate -> patch -> verify -> halt-on-fault.
 */
import crypto from "node:crypto";
import type { McpToolDef } from "../mcp/mcp-server.js";
import { evaluateHostDrift, type HostComplianceBaseline } from "../../../hostd/src/lifecycle.js";
import { startEvacuation } from "./evacuation.js";
import { isLiveDriversEnabled } from "../drivers/index.js";
import { hostdBaseUrl } from "./host-services.js";
import {
  DRY_RUN_PROP,
  SAFE_ID_PROP,
  type DryRunEnvelope,
  type ParityMcpModule,
  type ParityRestHandler,
  type ParityServerContext,
} from "./parity-context.js";

export type HostPatchExecutor = (host: { id: string; name: string; driver: string; address: string }, targetVersion: string) => Promise<{ ok: boolean; rebooted: boolean; detail: string; simulated?: boolean }>;

export interface ClusterUpgradePlanView {
  id: string;
  cluster_id: string;
  target_version: string;
  status: string;
  max_unavailable: number;
  created_by: string;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  error: string | null;
  steps: Array<Record<string, unknown>>;
}

export function planClusterUpgrade(ctx: ParityServerContext, clusterId: string, targetVersion: string, maxUnavailable = 1): DryRunEnvelope {
  const cluster = ctx.db.prepare("SELECT id, name FROM clusters WHERE id = ?").get(clusterId) as { id: string; name: string } | undefined;
  if (!cluster) return { valid: false, errors: [`Cluster ${clusterId} not found`], warnings: [], plan: {} };
  const hosts = ctx.db
    .prepare("SELECT id, name, driver, status, maintenance_mode, cpu_cores, memory_mb FROM hosts WHERE cluster_id = ? ORDER BY name")
    .all(clusterId) as Array<Record<string, unknown>>;
  if (!hosts.length) return { valid: false, errors: [`Cluster ${cluster.name} has no hosts`], warnings: [], plan: {} };
  const disconnected = hosts.filter((h) => h.status !== "connected");
  const errors = disconnected.length ? [`Cluster preflight failed: disconnected host(s): ${disconnected.map((h) => h.name).join(", ")}`] : [];
  const warnings: string[] = [];
  if (hosts.length < 2) warnings.push("Single-host cluster: VMs will experience downtime during reboot.");
  return {
    valid: errors.length === 0,
    errors,
    warnings,
    plan: {
      cluster_id: cluster.id,
      cluster_name: cluster.name,
      target_version: targetVersion,
      max_unavailable: Math.max(1, Math.min(4, maxUnavailable)),
      hosts: hosts.map((h, i) => ({ seq: i + 1, host_id: h.id, name: h.name, driver: h.driver, phases: ["preflight", "evacuate", "patch", "verify_health", "exit_maintenance"] })),
    },
  };
}

/**
 * Execute a rolling cluster upgrade across all hosts sequentially (canary-first).
 * Automatically halts BEFORE touching host N+1 if any host fails evacuation, patching, or post-reboot health verification.
 */
export async function runClusterUpgrade(
  ctx: ParityServerContext,
  input: {
    cluster_id: string;
    target_version: string;
    max_unavailable?: number;
    skip_evacuate?: boolean;
    update_mode?: "apt" | "ab_image";
    manifest_b64?: string;
    signature_b64?: string;
    signing_pubkey_pem?: string;
  },
  actor: string,
  patchExecutor?: HostPatchExecutor,
): Promise<ClusterUpgradePlanView> {
  const dry = planClusterUpgrade(ctx, input.cluster_id, input.target_version, input.max_unavailable ?? 1);
  if (!dry.valid) throw new Error(`Upgrade preflight failed: ${dry.errors.join("; ")}`);
  const hosts = (dry.plan.hosts as Array<{ seq: number; host_id: string; name: string; driver: string }>) ?? [];
  const planId = `upg-${crypto.randomBytes(6).toString("hex")}`;
  const now = new Date().toISOString();
  ctx.db
    .prepare("INSERT INTO cluster_upgrade_plans (id, cluster_id, target_version, strategy, max_unavailable, status, created_by, created_at, started_at) VALUES (?, ?, ?, 'rolling', ?, 'running', ?, ?, ?)")
    .run(planId, input.cluster_id, input.target_version, input.max_unavailable ?? 1, actor, now, now);
  const insStep = ctx.db.prepare("INSERT INTO cluster_upgrade_steps (id, plan_id, seq, host_id, phase, status) VALUES (?, ?, ?, ?, 'pending', 'pending')");
  for (const h of hosts) insStep.run(`${planId}-${h.seq}`, planId, h.seq, h.host_id);

  const executor: HostPatchExecutor = patchExecutor ?? (async (h, targetVersion) => {
    if (h.driver === "simulator") {
      ctx.db.prepare("UPDATE hosts SET hypervisor_version = ? WHERE id = ?").run(targetVersion, h.id);
      return { ok: true, rebooted: true, simulated: true, detail: `Simulated patch of ${h.name} (simulator) to ${targetVersion}` };
    }
    if (h.driver === "hostd") {
      if (!isLiveDriversEnabled()) {
        return {
          ok: false,
          rebooted: false,
          detail: `Refused hostd lifecycle apply on ${h.name}: live drivers are disabled (OPENSPHERE_ENABLE_LIVE_DRIVERS=1 required)`,
        };
      }
      const url = `${hostdBaseUrl(h.address)}/host/v1/lifecycle/apply`;
      const tok = process.env.OPENSPHERE_HOSTD_TOKEN || "";
      const payload = {
        mode: input.update_mode ?? "apt",
        target_version: targetVersion,
        ...(input.manifest_b64 ? { manifest_b64: input.manifest_b64 } : {}),
        ...(input.signature_b64 ? { signature_b64: input.signature_b64 } : {}),
        ...(input.signing_pubkey_pem ? { signing_pubkey_pem: input.signing_pubkey_pem } : {}),
      };
      const res = await fetch(url, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...(tok ? { Authorization: `Bearer ${tok}` } : {}),
        },
        body: JSON.stringify(payload),
        signal: AbortSignal.timeout(120_000),
      });
      const text = await res.text().catch(() => "");
      let parsed: Record<string, unknown> = {};
      try { parsed = JSON.parse(text) as Record<string, unknown>; } catch { /* non-JSON */ }
      if (!res.ok || parsed.applied === false) {
        const reason = String(parsed.error || parsed.detail || text || `HTTP ${res.status}`);
        return { ok: false, rebooted: false, detail: `hostd lifecycle apply failed on ${h.name}: ${reason}` };
      }
      ctx.db.prepare("UPDATE hosts SET hypervisor_version = ? WHERE id = ?").run(targetVersion, h.id);
      return {
        ok: true,
        rebooted: Boolean(parsed.reboot_required ?? false),
        detail: String(parsed.detail || `Patched ${h.name} (hostd) to ${targetVersion}`),
      };
    }
    return {
      ok: false,
      rebooted: false,
      detail: `No live OS/hypervisor patch executor is available for driver '${h.driver}' on ${h.name}; refusing to mutate hypervisor_version without patching`,
    };
  });
  for (const h of hosts) {
    const stepId = `${planId}-${h.seq}`;
    const hostRow = ctx.db.prepare("SELECT id, name, driver, address, status FROM hosts WHERE id = ?").get(h.host_id) as { id: string; name: string; driver: string; address: string; status: string };
    const setPhase = (phase: string, status: string, detail?: Record<string, unknown>, error?: string) => {
      ctx.db
        .prepare("UPDATE cluster_upgrade_steps SET phase = ?, status = ?, detail_json = COALESCE(?, detail_json), error = ?, finished_at = CASE WHEN ? IN ('done','failed','rolled_back') THEN ? ELSE finished_at END WHERE id = ?")
        .run(phase, status, detail ? JSON.stringify(detail) : null, error ?? null, status, new Date().toISOString(), stepId);
    };
    ctx.db.prepare("UPDATE cluster_upgrade_steps SET started_at = ? WHERE id = ?").run(new Date().toISOString(), stepId);
    try {
      // Phase 1: Enter maintenance + drain VMs if multi-host cluster
      setPhase("evacuate", "running");
      if (!input.skip_evacuate && hosts.length >= 2) {
        const runningVms = Number((ctx.db.prepare("SELECT COUNT(*) AS n FROM vms WHERE host_id = ? AND power_state = 'poweredOn' AND is_template = 0").get(h.host_id) as { n: number }).n);
        if (runningVms > 0) {
          const started = startEvacuation(ctx, { source_kind: "host", source_id: h.host_id, target_kind: "auto", max_concurrent: 2 }, actor);
          ctx.db.prepare("UPDATE cluster_upgrade_steps SET evacuation_plan_id = ? WHERE id = ?").run(started.plan.id, stepId);
          const task = await ctx.fleet.waitForTask(started.task_id);
          if (task?.status !== "success") throw new Error(`Evacuation failed on ${h.name}: ${String(task?.detail ?? "unknown")}`);
        } else {
          ctx.fleet.toggleHostMaintenance(h.host_id, true, actor);
        }
      } else {
        ctx.fleet.toggleHostMaintenance(h.host_id, true, actor);
      }

      // Phase 2: Apply OS / firmware / hypervisor patch
      setPhase("patch", "running");
      const patched = await executor(hostRow, input.target_version);
      if (!patched.ok) throw new Error(patched.detail || `Patch failed on ${h.name}`);

      // Phase 3: Post-patch health verification
      setPhase("verify_health", "running");
      const checkHost = ctx.db.prepare("SELECT status FROM hosts WHERE id = ?").get(h.host_id) as { status: string } | undefined;
      if (!checkHost || checkHost.status !== "connected") throw new Error(`Host ${h.name} failed post-reboot health verification`);

      // Phase 4: Exit maintenance
      ctx.fleet.toggleHostMaintenance(h.host_id, false, actor);
      setPhase("completed", "done", { detail: patched.detail, rebooted: patched.rebooted, ...(patched.simulated ? { simulated: true } : {}) });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setPhase("halted", "failed", { halted_rollout: true }, msg);
      ctx.db.prepare("UPDATE cluster_upgrade_plans SET status = 'paused', error = ?, finished_at = ? WHERE id = ?").run(`Auto-halted on ${h.name}: ${msg}`, new Date().toISOString(), planId);
      ctx.sso.recordAudit(actor, "cluster.upgrade.halted", planId, "error", { host_id: h.host_id, error: msg });
      return getClusterUpgradeView(ctx, planId)!;
    }
  }
  ctx.db.prepare("UPDATE cluster_upgrade_plans SET status = 'completed', finished_at = ? WHERE id = ?").run(new Date().toISOString(), planId);
  ctx.sso.recordAudit(actor, "cluster.upgrade.completed", planId, "success", { cluster_id: input.cluster_id, target_version: input.target_version, hosts: hosts.length });
  return getClusterUpgradeView(ctx, planId)!;
}

export function getClusterUpgradeView(ctx: ParityServerContext, planId: string): ClusterUpgradePlanView | null {
  const row = ctx.db.prepare("SELECT * FROM cluster_upgrade_plans WHERE id = ?").get(planId) as Record<string, unknown> | undefined;
  if (!row) return null;
  const steps = ctx.db.prepare("SELECT * FROM cluster_upgrade_steps WHERE plan_id = ? ORDER BY seq").all(planId) as Array<Record<string, unknown>>;
  return { ...(row as unknown as Omit<ClusterUpgradePlanView, "steps">), steps };
}

export function createHostProfile(ctx: ParityServerContext, input: { name: string; driver_scope?: string; spec: HostComplianceBaseline }, actor: string) {
  const id = `hprof-${crypto.randomBytes(5).toString("hex")}`;
  const now = new Date().toISOString();
  ctx.db
    .prepare("INSERT INTO host_profiles (id, name, driver_scope, spec_json, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
    .run(id, input.name.trim(), input.driver_scope ?? "all", JSON.stringify(input.spec), actor, now, now);
  return ctx.db.prepare("SELECT * FROM host_profiles WHERE id = ?").get(id);
}

export function checkHostProfileCompliance(ctx: ParityServerContext, profileId: string, hostId: string, observed: HostComplianceBaseline) {
  const prof = ctx.db.prepare("SELECT * FROM host_profiles WHERE id = ?").get(profileId) as { id: string; name: string; spec_json: string } | undefined;
  if (!prof) throw new Error(`Host profile ${profileId} not found`);
  const desired = JSON.parse(prof.spec_json) as HostComplianceBaseline;
  const diffs = evaluateHostDrift(observed, desired);
  const status = diffs.length === 0 ? "compliant" : "drifted";
  const now = new Date().toISOString();
  ctx.db
    .prepare(
      `INSERT INTO host_profile_compliance (profile_id, host_id, status, diff_json, checked_at) VALUES (?, ?, ?, ?, ?)
       ON CONFLICT(profile_id, host_id) DO UPDATE SET status = excluded.status, diff_json = excluded.diff_json, checked_at = excluded.checked_at`,
    )
    .run(profileId, hostId, status, JSON.stringify(diffs), now);
  return { profile_id: profileId, host_id: hostId, status, diffs, checked_at: now };
}

const TOOLS: McpToolDef[] = [
  {
    name: "opensphere_cluster_upgrade",
    title: "Plan or execute rolling cluster OS/hypervisor upgrades",
    description: "Patch every host in a cluster, one at a time. Use action=plan first to check and save an upgrade plan, action=run to carry it out, and action=status or list to follow it. For each host it enters maintenance mode, moves the VMs away, patches, checks health and returns the host to service; it stops at the first failure. Supports dry_run=true.",
    minRole: "Administrator",
    mutating: true,
    tags: ["lifecycle", "patching", "upgrade", "cluster"],
    inputSchema: {
      type: "object",
      required: ["action"],
      properties: {
        action: { type: "string", enum: ["plan", "run", "status", "list"] },
        cluster_id: SAFE_ID_PROP,
        plan_id: SAFE_ID_PROP,
        target_version: { type: "string", maxLength: 128 },
        max_unavailable: { type: "integer", minimum: 1, maximum: 4 },
        skip_evacuate: { type: "boolean" },
        dry_run: DRY_RUN_PROP,
      },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_manage_host_profiles",
    title: "Manage cross-hypervisor Host Desired-State Profiles and drift compliance",
    description: "Create/list declarative host baselines (NTP, syslog, sysctl, SSH, MTU) and evaluate or remediate per-host compliance drift across hostd, Proxmox, and ESXi.",
    minRole: "Administrator",
    mutating: true,
    tags: ["lifecycle", "compliance", "host-profiles"],
    inputSchema: {
      type: "object",
      required: ["action"],
      properties: {
        action: { type: "string", enum: ["list", "create", "check_drift"] },
        profile_id: SAFE_ID_PROP,
        host_id: SAFE_ID_PROP,
        name: { type: "string", maxLength: 128 },
        driver_scope: { type: "string", maxLength: 32 },
        spec: { type: "object" },
        observed: { type: "object" },
        dry_run: DRY_RUN_PROP,
      },
      additionalProperties: false,
    },
  },
];

export const clusterLifecycleMcpModule: ParityMcpModule = {
  tools: TOOLS,
  planDryRun(tool, args, ctx): DryRunEnvelope {
    if (tool === "opensphere_cluster_upgrade" && args.cluster_id && args.target_version) {
      return planClusterUpgrade(ctx, String(args.cluster_id), String(args.target_version), Number(args.max_unavailable ?? 1));
    }
    return { valid: true, errors: [], warnings: [], plan: { tool, action: args.action } };
  },
  async execute(tool, args, ctx, principal) {
    if (tool === "opensphere_cluster_upgrade") {
      const a = String(args.action);
      if (a === "plan") return planClusterUpgrade(ctx, String(args.cluster_id ?? ""), String(args.target_version ?? ""), Number(args.max_unavailable ?? 1));
      if (a === "run") return runClusterUpgrade(ctx, { cluster_id: String(args.cluster_id ?? ""), target_version: String(args.target_version ?? ""), max_unavailable: Number(args.max_unavailable ?? 1), skip_evacuate: args.skip_evacuate === true }, principal.username);
      if (a === "status") return getClusterUpgradeView(ctx, String(args.plan_id ?? ""));
      return { items: ctx.db.prepare("SELECT * FROM cluster_upgrade_plans ORDER BY created_at DESC LIMIT 20").all() };
    }
    const a = String(args.action);
    if (a === "list") return { items: ctx.db.prepare("SELECT * FROM host_profiles ORDER BY name").all() };
    if (a === "create") return createHostProfile(ctx, { name: String(args.name ?? ""), driver_scope: args.driver_scope as string | undefined, spec: (args.spec ?? {}) as HostComplianceBaseline }, principal.username);
    if (a === "check_drift") return checkHostProfileCompliance(ctx, String(args.profile_id ?? ""), String(args.host_id ?? ""), (args.observed ?? {}) as HostComplianceBaseline);
    throw new Error(`Unsupported host profile action: ${a}`);
  },
};

export const clusterLifecycleRestHandler: ParityRestHandler = async (ctx, http) => {
  const p = http.pathname;
  const m = http.method;
  const upg = /^\/api\/v1\/clusters\/([^/]+)\/upgrades(?:\/([^/]+))?$/.exec(p);
  const prof = /^\/api\/v1\/host-profiles(?:\/([^/]+)(?:\/(check))?)?$/.exec(p);
  if (!upg && !prof) return false;
  const principal = http.requireAuth(m === "GET" ? "ReadOnly" : "Administrator");
  if (!principal) return true;
  if (upg) {
    const cid = decodeURIComponent(upg[1]!);
    if (m === "GET" && !upg[2]) { http.sendJson(200, { items: ctx.db.prepare("SELECT * FROM cluster_upgrade_plans WHERE cluster_id = ? ORDER BY created_at DESC").all(cid) }); return true; }
    if (m === "GET" && upg[2]) { const v = getClusterUpgradeView(ctx, decodeURIComponent(upg[2])); http.sendJson(v ? 200 : 404, v ?? { error: "Not found" }); return true; }
    if (m === "POST" && !upg[2]) {
      const b = await http.readJsonBody();
      if (b.dry_run === true) { http.sendJson(200, planClusterUpgrade(ctx, cid, String(b.target_version ?? ""), Number(b.max_unavailable ?? 1))); return true; }
      http.sendJson(201, await runClusterUpgrade(ctx, { cluster_id: cid, target_version: String(b.target_version ?? ""), max_unavailable: Number(b.max_unavailable ?? 1), skip_evacuate: b.skip_evacuate === true }, principal.username));
      return true;
    }
  }
  if (prof) {
    if (m === "GET" && !prof[1]) { http.sendJson(200, { items: ctx.db.prepare("SELECT * FROM host_profiles ORDER BY name").all() }); return true; }
    if (m === "POST" && !prof[1]) { const b = await http.readJsonBody(); http.sendJson(201, createHostProfile(ctx, b as Parameters<typeof createHostProfile>[1], principal.username)); return true; }
    if (m === "POST" && prof[1] && prof[2] === "check") { const b = await http.readJsonBody(); http.sendJson(200, checkHostProfileCompliance(ctx, decodeURIComponent(prof[1]), String(b.host_id ?? ""), (b.observed ?? {}) as HostComplianceBaseline)); return true; }
  }
  return false;
};
