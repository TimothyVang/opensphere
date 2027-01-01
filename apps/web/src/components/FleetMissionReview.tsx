import React from "react";
import { Check, ChevronRight, ListChecks, X } from "lucide-react";
import type { FleetAction, FleetMission, FleetWorker } from "../../../server/src/virtualization/fleet-contract";

export const FLEET_ACTIONS: Record<FleetAction, { name: string; effect: string }> = {
  inspect: { name: "Inspect inventory", effect: "Review each VM’s inventory and health. No guest or power changes." },
  start: { name: "Start VMs", effect: "Power on the selected VMs and verify their power state." },
  shutdown: { name: "Shut down guests", effect: "Ask each guest OS to shut down. Running services may go offline." },
  snapshot: { name: "Create snapshots", effect: "Create a snapshot with the specified name on every selected VM." },
  restore: { name: "Restore snapshots", effect: "Restore the exact named snapshot on each VM. Changes made after that snapshot may be lost." },
  guest: { name: "Run guest commands", effect: "Run the reviewed argument arrays inside the guests. The first failure stops undispatched targets in this mission; work already running continues." },
};

const STATES = {
  pending: ["Awaiting approval", "warn"],
  active: ["Active", "ok"],
  queued: ["Queued", "neutral"],
  running: ["Running", "ok"],
  completed: ["Completed", "ok"],
  verified: ["Verified", "ok"],
  failed: ["Failed", "err"],
  unknown: ["Unconfirmed", "warn"],
  cancelled: ["Cancelled", "neutral"],
  expired: ["Expired", "neutral"],
  interrupted: ["Interrupted", "warn"],
} as const;

function StateBadge({ state }: { state: FleetMission["state"] | FleetWorker["state"] }) {
  const [text, tone] = STATES[state];
  return <span className={`badge ${tone}`}>{text}</span>;
}

function MissionTime({ at }: { at: string }) {
  return <time dateTime={at}>{new Date(at).toLocaleString()}</time>;
}

/** Escapes everything that renders as nothing or as a look-alike space, so two different values never look the same. */
function exactJson(value: string | string[]) {
  return JSON.stringify(value, null, 2).replace(/(?![ \n])[\p{C}\p{Z}\p{Default_Ignorable_Code_Point}\u2800]/gu, (char) =>
    char.split("").map((unit) => `\\u${unit.charCodeAt(0).toString(16).padStart(4, "0")}`).join(""));
}

export function MissionList({ missions, selectedId, onSelect }: {
  missions: FleetMission[];
  selectedId: string | undefined;
  onSelect: (id: string) => void;
}) {
  return (
    <ul className="mission-list">
      {missions.map((mission) => (
        <li key={mission.id}>
          <button type="button" className="mission-list-item" aria-current={mission.id === selectedId ? "true" : undefined} onClick={() => onSelect(mission.id)}>
            <span className="mission-list-copy">
              <strong>{FLEET_ACTIONS[mission.request.action].name}</strong>
              <span className="mission-muted">{mission.request.vm_ids.length} {mission.request.vm_ids.length === 1 ? "VM" : "VMs"} · <MissionTime at={mission.created_at} /></span>
            </span>
            <span className="mission-list-end"><StateBadge state={mission.state} /><ChevronRight size={14} aria-hidden="true" /></span>
          </button>
        </li>
      ))}
    </ul>
  );
}

interface ReviewProps {
  mission: FleetMission;
  headingRef: React.Ref<HTMLHeadingElement>;
  isAdmin: boolean;
  locked: boolean;
  busyAction: string | null;
  onDecide: (action: "approve" | "cancel", id: string) => void;
  onResolve: (missionId: string, vmId: string) => void;
}

export function FleetMissionReview({ mission, headingRef, isAdmin, locked, busyAction, onDecide, onResolve }: ReviewProps) {
  const { request, workers } = mission;
  const action = FLEET_ACTIONS[request.action];
  const pending = mission.state === "pending";
  const active = mission.state === "active";
  const finished = workers.filter((worker) => worker.state !== "pending" && worker.state !== "queued" && worker.state !== "running" && worker.state !== "unknown").length;
  const running = workers.filter((worker) => worker.state === "running").length;
  const verified = workers.filter((worker) => worker.state === "verified").length;
  const workerNames = new Map(workers.map((worker) => [worker.vm_id, worker.name]));
  return (
    <section className="mission-review" aria-label={pending ? "Exact approval review" : "Mission details"}>
      <header className="mission-split">
        <div><div className="mission-eyebrow">{pending ? "Exact approval review" : "Mission details"}</div><h3 tabIndex={-1} ref={headingRef}>{action.name}</h3></div>
        <StateBadge state={mission.state} />
      </header>
      <p>{action.effect}</p>
      <dl className="mission-facts">
        <div><dt>Mission ID</dt><dd className="mono">{mission.id}</dd></div>
        <div><dt>Requested by</dt><dd>{mission.actor}</dd></div>
        <div><dt>Created</dt><dd><MissionTime at={mission.created_at} /></dd></div>
        {pending && <div><dt>Approval expires</dt><dd><MissionTime at={mission.expires_at} /></dd></div>}
        {mission.approved_by && <div><dt>Approved by</dt><dd>{mission.approved_by}</dd></div>}
        <div><dt>Concurrency</dt><dd>{request.concurrency ?? 2} at a time</dd></div>
        {(request.action === "guest" || request.checkpoint !== undefined) && <div><dt>Checkpoint before execution</dt><dd>{request.checkpoint ? "Yes" : "No"}</dd></div>}
        {request.snapshot_name !== undefined && <div><dt>Exact snapshot name</dt><dd><code className="mono">{exactJson(request.snapshot_name)}</code></dd></div>}
      </dl>
      {(pending || Boolean(request.command || request.assignments || request.verify_command) || request.action === "guest") && (
        <div className="mission-review-args">
          {pending && <div><h4>Exact targets ({request.vm_ids.length})</h4><ul className="mission-targets">
            {request.vm_ids.map((id) => <li key={id}><strong>{workerNames.get(id) ?? "VM"}</strong> <code className="mono">{id}</code></li>)}
          </ul></div>}
          {request.action === "guest" && !isAdmin ? <p className="mission-muted">Guest command details are visible to administrators only.</p> : (
            <>
              {request.command && <div><h4>Shared command · exact argv</h4><pre className="mono">{exactJson(request.command)}</pre></div>}
              {request.assignments && <div><h4>Per-VM assignments · exact argv</h4><ul className="mission-targets">
                {request.assignments.map(({ vm_id, command }) => <li key={vm_id}>
                  <strong>{workerNames.get(vm_id) ?? "VM"}</strong> <code className="mono">{vm_id}</code>
                  <pre className="mono">{exactJson(command)}</pre>
                </li>)}
              </ul></div>}
              {request.verify_command ? <div><h4>Verification command · exact argv</h4><pre className="mono">{exactJson(request.verify_command)}</pre></div> : request.action === "guest" && <p className="mission-muted">No separate verification command.</p>}
            </>
          )}
        </div>
      )}
      {pending && !isAdmin && <p className="mission-note">An administrator must approve or cancel this proposal.</p>}
      {(pending || active) && isAdmin && (
        <div className="mission-decision">
          {active && <p className="mission-muted">Cancelling stops new work. Steps already in flight can finish.</p>}
          <div className="mission-actions">
            <button type="button" className="btn" disabled={locked} onClick={() => onDecide("cancel", mission.id)}><X size={14} aria-hidden="true" />{busyAction === "cancel" ? "Cancelling…" : pending ? "Cancel proposal" : "Cancel remaining work"}</button>
            {pending && <button type="button" className="btn primary" disabled={locked} onClick={() => onDecide("approve", mission.id)}><Check size={14} aria-hidden="true" />{busyAction === "approve" ? "Approving…" : "Approve exact mission"}</button>}
          </div>
        </div>
      )}
      {!pending && (
        <div className="mission-review-progress">
          <div className="mission-split"><h4><ListChecks size={14} aria-hidden="true" /> VM progress</h4><span className="mission-muted num">{finished}/{workers.length} finished · {running} running · {verified} verified</span></div>
          <progress aria-label="VMs finished" max={workers.length || 1} value={finished} />
          {workers.length > 0 && <ul className="mission-workers">
            {workers.map((worker) => (
              <li key={worker.vm_id}>
                <details open={worker.state === "unknown" ? true : undefined}>
                  <summary><span><strong>{worker.name}</strong> <code className="mono">{worker.vm_id}</code></span><StateBadge state={worker.state} /></summary>
                  <div className="mission-worker-evidence">
                    <span className="mission-muted">Driver: {worker.driver}</span>
                    {worker.steps.length > 0 && <ol aria-label="Steps">{worker.steps.map((step, i) => <li key={i}>{step}</li>)}</ol>}
                    {worker.evidence.length > 0 && <ul aria-label="Evidence">{worker.evidence.map((item, i) => <li key={i}>{item}</li>)}</ul>}
                    {worker.error && <p className="mission-error">{worker.error}</p>}
                    {worker.state === "unknown" && <div className="mission-note">
                      <p>This VM is reserved because the last action may still take effect. Check the VM on its hypervisor before releasing it: queued work can start on it immediately.</p>
                      {isAdmin && <button type="button" className="btn" aria-label={`Release reservation on ${worker.name}`} disabled={locked} onClick={() => onResolve(mission.id, worker.vm_id)}>{busyAction === "resolve" ? "Releasing…" : "I checked the VM: release it"}</button>}
                    </div>}
                    {worker.steps.length === 0 && worker.evidence.length === 0 && !worker.error && <p className="mission-muted">No steps or evidence recorded yet.</p>}
                  </div>
                </details>
              </li>
            ))}
          </ul>}
        </div>
      )}
    </section>
  );
}
