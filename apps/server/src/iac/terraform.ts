/**
 * Terraform runner: plan (normal or destroy) and apply a saved plan in a Terraform working directory, usually on a
 * remote build box over ssh. Only a summary leaves that machine (resource address, type, name and actions; the
 * "Apply complete" line): plan files, state and attribute values stay where Terraform runs.
 *
 * Configuration (all required to enable the tools):
 *   OPENSPHERE_TERRAFORM_RUNNER      JSON argv that runs bash reading a script on stdin, e.g.
 *                                    ["ssh","-o","BatchMode=yes","lab-agent","bash","-s","--"]
 *   OPENSPHERE_TERRAFORM_DIR         working directory on that machine, relative to its home, e.g. infrastructure/lab/compute
 *   OPENSPHERE_TERRAFORM_WORKSPACES  comma-separated workspaces callers may use, e.g. default,Staging,lab
 *
 * The runner gets a fixed script on stdin whose first line sets its arguments (`set -- 'op' 'dir' ...`); nothing is
 * passed on the command line, because ssh would join it into a remote shell command and re-parse quotes and brackets
 * in -target addresses. Every argument is also checked against a strict pattern. Saved plans are single use: apply takes
 * the plan_id that plan returned, Terraform itself refuses a plan whose state has changed since ("stale plan").
 */
import crypto from "node:crypto";
import { spawn } from "node:child_process";

export interface TerraformChange {
  address: string;
  type: string;
  name: string;
  actions: string[];
}

export interface TerraformPlanRecord {
  plan_id: string;
  workspace: string;
  destroy: boolean;
  targets: string[];
  status: "planning" | "ready" | "failed" | "applying" | "applied" | "apply_failed";
  owner: string;
  created_at: string;
  expires: number;
  summary?: { add: number; change: number; destroy: number; replace: number };
  changes?: TerraformChange[];
  /** Changes whose type looks like storage or media (ISO files, datastores, content libraries). */
  storage_changes?: TerraformChange[];
  detail?: string;
}

const WS_RE = /^[A-Za-z0-9_-]{1,64}$/;
const DIR_RE = /^[A-Za-z0-9_./-]{1,200}$/;
/** Resource addresses for -target: module.x.type.name, optional ["key"] or [0] indexes; no spaces or shell syntax. */
const TARGET_RE = /^[A-Za-z0-9_.\-]+(\[(\d+|"[A-Za-z0-9_.\-]+")\])*(\.[A-Za-z0-9_\-]+(\[(\d+|"[A-Za-z0-9_.\-]+")\])*)*$/;
const STORAGE_TYPE_RE = /(file|iso|datastore|content_library|disk|nas|vmfs|storage)/i;
const PLAN_TTL_MS = 60 * 60_000;

/** The script the runner executes. $1=op $2=dir $3=workspace $4=plan file, then targets. Never interpolated. */
const RUNNER_SCRIPT = String.raw`
set -uo pipefail
op="$1"; dir="$2"; ws="$3"; pf="$4"; shift 4
# A relative dir is relative to the home folder, whether the runner is ssh (starts there) or a local bash (does not).
case "$dir" in /*) ;; *) dir="$HOME/$dir" ;; esac
cd "$dir" || { echo "ERR: cannot cd to $dir" >&2; exit 2; }
# Optional hook on the Terraform machine for secrets (e.g. export TF_VAR_x="$(bao kv get ...)"): read there, never sent back.
hook="$HOME/.config/opensphere/terraform-env.sh"
if [ -f "$hook" ]; then . "$hook" || { echo "ERR: $hook failed" >&2; exit 2; }; fi
export TF_WORKSPACE="$ws" TF_IN_AUTOMATION=1
mkdir -p .opensphere-plans
err="$(mktemp)"; trap 'rm -f "$err"' EXIT
case "$op" in
  plan|plan-destroy)
    flags=()
    [ "$op" = plan-destroy ] && flags+=(-destroy)
    for t in "$@"; do flags+=("-target=$t"); done
    if ! terraform plan -input=false -no-color -lock-timeout=120s "\${flags[@]}" -out=".opensphere-plans/$pf" >/dev/null 2>"$err"; then
      tail -c 3000 "$err" >&2; exit 1
    fi
    terraform show -json ".opensphere-plans/$pf" 2>"$err" | jq -c '{changes: [.resource_changes[]? | select(.change.actions != ["no-op"] and .change.actions != ["read"]) | {address, type, name, actions: .change.actions}]}' || { tail -c 3000 "$err" >&2; exit 1; }
    ;;
  apply)
    [ -f ".opensphere-plans/$pf" ] || { echo "ERR: saved plan not found" >&2; exit 2; }
    out="$(mktemp)"
    if terraform apply -input=false -no-color -lock-timeout=120s ".opensphere-plans/$pf" >"$out" 2>"$err"; then
      rm -f ".opensphere-plans/$pf"
      grep -E '^Apply complete!' "$out" | tail -1 | jq -Rc '{result: .}'
      rm -f "$out"
    else
      rm -f ".opensphere-plans/$pf"
      grep -E '^(Error|│ Error)' "$err" | head -20 >&2; tail -c 1500 "$err" >&2; rm -f "$out"; exit 1
    fi
    ;;
  discard)
    rm -f ".opensphere-plans/$pf"; echo '{"result":"discarded"}'
    ;;
  *) echo "ERR: unknown op" >&2; exit 2 ;;
esac
`.replace(/\\\$\{/g, "${");

export interface TerraformConfig {
  runner: string[];
  dir: string;
  workspaces: string[];
}

export function terraformConfigFromEnv(env: NodeJS.ProcessEnv = process.env): TerraformConfig | null {
  if (!env.OPENSPHERE_TERRAFORM_RUNNER || !env.OPENSPHERE_TERRAFORM_DIR || !env.OPENSPHERE_TERRAFORM_WORKSPACES) return null;
  let runner: unknown;
  try {
    runner = JSON.parse(env.OPENSPHERE_TERRAFORM_RUNNER);
  } catch {
    throw new Error("OPENSPHERE_TERRAFORM_RUNNER must be a JSON array of strings");
  }
  if (!Array.isArray(runner) || !runner.length || !runner.every((a) => typeof a === "string")) throw new Error("OPENSPHERE_TERRAFORM_RUNNER must be a JSON array of strings");
  if (!DIR_RE.test(env.OPENSPHERE_TERRAFORM_DIR) || env.OPENSPHERE_TERRAFORM_DIR.split("/").includes("..")) throw new Error("OPENSPHERE_TERRAFORM_DIR has unsupported characters");
  const workspaces = env.OPENSPHERE_TERRAFORM_WORKSPACES.split(",").map((w) => w.trim()).filter(Boolean);
  if (!workspaces.length || !workspaces.every((w) => WS_RE.test(w))) throw new Error("OPENSPHERE_TERRAFORM_WORKSPACES must be comma-separated workspace names");
  return { runner: runner as string[], dir: env.OPENSPHERE_TERRAFORM_DIR, workspaces };
}

/** The script with its arguments set inside it (`set -- 'a' 'b'`), so no remote shell ever re-parses them. */
export function buildRunnerScript(args: string[]): string {
  for (const a of args) if (a.includes("'") || /[\r\n\0]/.test(a)) throw new Error("Invalid Terraform runner argument");
  return `set -- ${args.map((a) => `'${a}'`).join(" ")}\n${RUNNER_SCRIPT}`;
}

export type TerraformExec = (cfg: TerraformConfig, script: string, timeoutMs: number) => Promise<{ code: number; stdout: string; stderr: string }>;

const defaultExec: TerraformExec = (cfg, script, timeoutMs) =>
  new Promise((resolve) => {
    const [cmd, ...pre] = cfg.runner;
    const child = spawn(cmd!, pre, { stdio: ["pipe", "pipe", "pipe"], windowsHide: true });
    let stdout = "";
    let stderr = "";
    const cap = (s: string, add: Buffer) => (s.length > 4_000_000 ? s : s + add.toString("utf8"));
    child.stdout.on("data", (b: Buffer) => (stdout = cap(stdout, b)));
    child.stderr.on("data", (b: Buffer) => (stderr = cap(stderr, b)));
    const timer = setTimeout(() => child.kill(), timeoutMs);
    child.on("error", (e) => {
      clearTimeout(timer);
      resolve({ code: -1, stdout, stderr: e.message });
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      resolve({ code: code ?? -1, stdout, stderr });
    });
    child.stdin.end(script.replace(/\r/g, ""));
  });

export class TerraformService {
  private readonly plans = new Map<string, TerraformPlanRecord>();

  constructor(
    private readonly config: () => TerraformConfig | null = () => terraformConfigFromEnv(),
    private readonly exec: TerraformExec = defaultExec,
  ) {}

  private cfg(): TerraformConfig {
    const c = this.config();
    if (!c) throw new Error("Terraform is not configured: set OPENSPHERE_TERRAFORM_RUNNER, OPENSPHERE_TERRAFORM_DIR and OPENSPHERE_TERRAFORM_WORKSPACES");
    return c;
  }

  workspaces(): string[] {
    return this.config()?.workspaces ?? [];
  }

  /** Throws when the arguments are not acceptable (bad workspace or target); used by both the call and its dry run. */
  validatePlanArgs(workspace: string, targets: string[]): void {
    const c = this.cfg();
    if (!c.workspaces.includes(workspace)) throw new Error(`Unknown Terraform workspace ${workspace}; allowed: ${c.workspaces.join(", ")}`);
    for (const t of targets) if (!TARGET_RE.test(t) || t.length > 300) throw new Error(`Invalid -target address: ${t}`);
  }

  get(planId: string): TerraformPlanRecord | undefined {
    this.sweep();
    return this.plans.get(planId);
  }

  private sweep(): void {
    for (const [k, v] of this.plans) if (v.expires < Date.now() && v.status !== "applying") this.plans.delete(k);
  }

  /** Start a saved plan; returns the record at once (status "planning") and a promise for the finished plan. */
  startPlan(owner: string, workspace: string, destroy: boolean, targets: string[]): { record: TerraformPlanRecord; done: Promise<{ ok: boolean; detail: string; data: Record<string, unknown> }> } {
    this.validatePlanArgs(workspace, targets);
    const c = this.cfg();
    const planId = crypto.randomUUID();
    const record: TerraformPlanRecord = { plan_id: planId, workspace, destroy, targets, status: "planning", owner, created_at: new Date().toISOString(), expires: Date.now() + PLAN_TTL_MS };
    this.sweep();
    this.plans.set(planId, record);
    const done = this.exec(c, buildRunnerScript([destroy ? "plan-destroy" : "plan", c.dir, workspace, `${planId}.tfplan`, ...targets]), 30 * 60_000).then((r) => {
      if (r.code !== 0) {
        record.status = "failed";
        record.detail = (r.stderr || r.stdout).trim().slice(-3000) || `terraform plan exited ${r.code}`;
        return { ok: false, detail: `Terraform plan failed (${workspace}): ${record.detail}`, data: { ...this.view(record) } };
      }
      let parsed: { changes?: TerraformChange[] } = {};
      try {
        parsed = JSON.parse(r.stdout.trim().split("\n").pop() || "{}");
      } catch {
        record.status = "failed";
        record.detail = "Could not read the plan summary";
        return { ok: false, detail: record.detail, data: { ...this.view(record) } };
      }
      const changes = (parsed.changes ?? []).map((ch) => ({ address: String(ch.address), type: String(ch.type), name: String(ch.name), actions: (ch.actions ?? []).map(String) }));
      const isReplace = (ch: TerraformChange) => ch.actions.includes("create") && ch.actions.includes("delete");
      record.summary = {
        add: changes.filter((ch) => ch.actions.includes("create") && !isReplace(ch)).length,
        change: changes.filter((ch) => ch.actions.includes("update")).length,
        destroy: changes.filter((ch) => ch.actions.includes("delete") && !isReplace(ch)).length,
        replace: changes.filter(isReplace).length,
      };
      record.changes = changes;
      record.storage_changes = changes.filter((ch) => ch.actions.includes("delete") && STORAGE_TYPE_RE.test(ch.type));
      record.status = "ready";
      const s = record.summary;
      return {
        ok: true,
        detail: `Terraform plan ${planId} (${workspace}${destroy ? ", destroy" : ""}): ${s.add} to add, ${s.change} to change, ${s.destroy} to destroy, ${s.replace} to replace${record.storage_changes.length ? `; ${record.storage_changes.length} storage/media resource(s) would be destroyed` : ""}`,
        data: { ...this.view(record) },
      };
    });
    return { record, done };
  }

  /** Apply a ready plan once. The caller must be the plan's owner. */
  startApply(planId: string, owner: string): { record: TerraformPlanRecord; done: Promise<{ ok: boolean; detail: string; data: Record<string, unknown> }> } {
    const record = this.requireReady(planId, owner);
    const c = this.cfg();
    record.status = "applying";
    const done = this.exec(c, buildRunnerScript(["apply", c.dir, record.workspace, `${planId}.tfplan`]), 120 * 60_000).then((r) => {
      if (r.code !== 0) {
        record.status = "apply_failed";
        record.detail = (r.stderr || r.stdout).trim().slice(-3000) || `terraform apply exited ${r.code}`;
        return { ok: false, detail: `Terraform apply failed (${record.workspace}): ${record.detail}`, data: { ...this.view(record) } };
      }
      let line = "";
      try {
        line = String((JSON.parse(r.stdout.trim().split("\n").pop() || "{}") as { result?: string }).result ?? "");
      } catch {
        line = "";
      }
      record.status = "applied";
      record.detail = line || "Apply finished";
      return { ok: true, detail: `Terraform apply of ${planId} (${record.workspace}): ${record.detail}`, data: { ...this.view(record) } };
    });
    return { record, done };
  }

  requireReady(planId: string, owner: string): TerraformPlanRecord {
    const record = this.get(planId);
    if (!record || record.owner !== owner) throw new Error("ERR_PLAN_REQUIRED: unknown or expired Terraform plan_id; run opensphere_terraform_plan first (plans last 60 minutes, single use)");
    if (record.status !== "ready") throw new Error(`ERR_PLAN_REQUIRED: Terraform plan ${planId} is ${record.status}, not ready`);
    return record;
  }

  /**
   * Plan as callers see it. Order matters: models get tool results cut to a size limit, so the verdict (summary,
   * storage_changes, counts by type) comes first and the long per-resource list last.
   */
  view(r: TerraformPlanRecord): Record<string, unknown> {
    const byType: Record<string, number> = {};
    for (const c of r.changes ?? []) byType[`${c.type} ${c.actions.join("+")}`] = (byType[`${c.type} ${c.actions.join("+")}`] ?? 0) + 1;
    return {
      plan_id: r.plan_id,
      workspace: r.workspace,
      destroy: r.destroy,
      status: r.status,
      ...(r.summary ? { summary: r.summary } : {}),
      ...(r.storage_changes ? { storage_changes: r.storage_changes, storage_safe: r.storage_changes.length === 0 } : {}),
      ...(r.changes ? { changes_by_type: byType, changes_total: r.changes.length } : {}),
      ...(r.detail ? { detail: r.detail } : {}),
      targets: r.targets,
      created_at: r.created_at,
      expires_at: new Date(r.expires).toISOString(),
      ...(r.changes ? { changes: r.changes.slice(0, 500).map((c) => `${c.address}: ${c.actions.join("+")}`) } : {}),
    };
  }
}

export { RUNNER_SCRIPT as TERRAFORM_RUNNER_SCRIPT };
