/** The ESXi -> KVM migration plan returned by POST /api/v1/hosts/{id}/migrate-from-esxi, as a readable summary. */
interface PlanStep {
  step: number;
  name: string;
  description: string;
}

interface MigrationPlan {
  plan_id?: string;
  target_driver?: string;
  target_disk_format?: string;
  estimated_transfer_mb?: number;
  preserved_macs?: string[];
  warnings?: string[];
  vm?: { name?: string; guest_os?: string; vcpus?: number; memory_mb?: number; disk_gb?: number };
  steps?: PlanStep[];
}

export function MigrationPlanView({ result }: { result: Record<string, unknown> }) {
  const plan = (result.plan ?? {}) as MigrationPlan;
  const vm = plan.vm ?? {};
  const steps = plan.steps ?? [];
  const warnings = plan.warnings ?? [];
  const execution = result.execution as { ok?: boolean; detail?: string } | undefined;
  const muted = { color: "var(--fg-muted)" };
  return (
    <div data-testid="migration-plan" className="mono" style={{ padding: 10, borderRadius: 6, background: "var(--bg-canvas)", maxHeight: 320, overflow: "auto", fontSize: 11.5, lineHeight: 1.6 }}>
      <div>
        <span style={muted}>plan </span>
        {plan.plan_id} <span style={muted}>to</span> {plan.target_driver} <span style={muted}>as</span> {plan.target_disk_format}
      </div>
      <div>
        <span style={muted}>vm </span>
        {vm.name} · {vm.guest_os} · {vm.vcpus} vCPU · {Math.round((vm.memory_mb ?? 0) / 1024)} GiB · {vm.disk_gb} GB
      </div>
      <div>
        <span style={muted}>MACs kept </span>
        {plan.preserved_macs?.length ? plan.preserved_macs.join(", ") : "none recorded"}
        <span style={muted}> · transfer about </span>
        {((plan.estimated_transfer_mb ?? 0) / 1024).toFixed(1)} GiB
      </div>
      {warnings.map((w) => (
        <div key={w} role="alert">
          <span className="badge warn">warning</span> {w}
        </div>
      ))}
      {execution && (
        <div role="status">
          <span className={execution.ok ? "badge ok" : "badge err"}>{execution.ok ? "migrated" : "failed"}</span> {execution.detail}
        </div>
      )}
      <ol style={{ margin: "6px 0 0", paddingLeft: 22 }}>
        {steps.map((s) => (
          <li key={s.step}>
            <strong>{s.name}</strong> <span style={muted}>{s.description}</span>
          </li>
        ))}
      </ol>
    </div>
  );
}
