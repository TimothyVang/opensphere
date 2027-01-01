import React, { useState } from "react";
import { ArrowRight } from "lucide-react";
import type { FleetAction, FleetRequest } from "../../../server/src/virtualization/fleet-contract";
import { FLEET_ACTIONS } from "./FleetMissionReview";

interface Props {
  targets: ReadonlyArray<{ id: string; name: string }>;
  isAdmin: boolean;
  disabled: boolean;
  posting: boolean;
  onPropose: (request: FleetRequest) => void;
}

function parseArgv(text: string, label: string): string[] {
  let argv: unknown;
  try {
    argv = JSON.parse(text);
  } catch {
    throw new Error(`${label} must be a JSON array, for example ["/usr/bin/uptime"].`);
  }
  if (!Array.isArray(argv) || typeof argv[0] !== "string" || !argv[0].trim() || argv.some((arg) => typeof arg !== "string")) {
    throw new Error(`${label} needs a nonblank executable followed by string arguments.`);
  }
  return argv;
}

export function FleetMissionForm({ targets, isAdmin, disabled, posting, onPropose }: Props) {
  const [action, setAction] = useState<FleetAction>("inspect");
  const [parallel, setParallel] = useState(2);
  const [snapshot, setSnapshot] = useState("");
  const [command, setCommand] = useState("");
  const [verify, setVerify] = useState("");
  const [checkpoint, setCheckpoint] = useState(false);
  const [perVm, setPerVm] = useState(false);
  const [assignments, setAssignments] = useState<Record<string, string>>({});
  const [error, setError] = useState<string | null>(null);
  const guest = isAdmin && action === "guest";
  const needsSnapshot = action === "snapshot" || action === "restore";

  function submit(event: React.FormEvent) {
    event.preventDefault();
    setError(null);
    const request: FleetRequest = { action, vm_ids: targets.map(({ id }) => id), concurrency: parallel };
    if (needsSnapshot) {
      if (!snapshot.trim() || snapshot !== snapshot.trim()) {
        setError("Enter a snapshot name with no spaces at the start or end.");
        return;
      }
      request.snapshot_name = snapshot;
    }
    if (guest) {
      try {
        if (perVm) request.assignments = targets.map(({ id, name }) => ({ vm_id: id, command: parseArgv(assignments[id] ?? "", `Command for ${name} (${id})`) }));
        else request.command = parseArgv(command, "Guest command");
        if (verify.trim()) request.verify_command = parseArgv(verify, "Verification command");
        request.checkpoint = checkpoint;
      } catch (reason) {
        setError(reason instanceof Error ? reason.message : "Check the command arrays.");
        return;
      }
    }
    onPropose(request);
  }

  return (
    <form className="card mission-form" aria-labelledby="mission-form-title" onSubmit={submit}>
      <header>
        <span className="mission-eyebrow">02 / Plan</span>
        <h2 id="mission-form-title" tabIndex={-1}>Request a mission</h2>
        <p className="mission-muted">Requests expire after 15 minutes if not approved. Nothing runs when you submit this form.</p>
      </header>
      <div className="mission-form-columns">
        <label className="mission-field">
          <span>Action</span>
          <select className="select" value={action} onChange={(event) => { setAction(event.currentTarget.value as FleetAction); setError(null); }}>
            {(Object.keys(FLEET_ACTIONS) as FleetAction[]).filter((key) => isAdmin || key !== "guest").map((key) => <option key={key} value={key}>{FLEET_ACTIONS[key].name}</option>)}
          </select>
        </label>
        <label className="mission-field">
          <span>Concurrency</span>
          <select className="select" value={parallel} onChange={(event) => setParallel(Number(event.currentTarget.value))}>
            <option value={1}>1 at a time</option><option value={2}>2 at a time</option><option value={3}>3 at a time</option><option value={4}>4 at a time</option>
          </select>
        </label>
      </div>
      <p className="mission-note">{FLEET_ACTIONS[action].effect}{guest && " Choose 1 at a time for a rolling rollout."}</p>
      {needsSnapshot && <label className="mission-field">
        <span>{action === "restore" ? "Exact existing snapshot name" : "Snapshot name"}</span>
        <input className="input" maxLength={80} required value={snapshot} onChange={(event) => { setSnapshot(event.currentTarget.value); setError(null); }} />
      </label>}
      {guest && <>
        <p className="mission-note">Enter executable and arguments as JSON strings, not shell text. Arguments are stored in the approval record. Do not enter passwords, tokens, or other secrets.</p>
        <label className="mission-check"><input type="checkbox" checked={perVm} onChange={(event) => { setPerVm(event.currentTarget.checked); setError(null); }} /> Assign a different command to each VM</label>
        {perVm ? (
          targets.length ? <div className="mission-assignment-fields">
            {targets.map(({ id, name }) => <label key={id} className="mission-field">
              <span>Command for <strong>{name}</strong> <code className="mono">{id}</code></span>
              <textarea className="input mono" rows={2} required spellCheck={false} autoComplete="off" placeholder='["/usr/bin/uptime"]' value={assignments[id] ?? ""} onChange={(event) => { const value = event.currentTarget.value; setAssignments((previous) => ({ ...previous, [id]: value })); setError(null); }} />
            </label>)}
          </div> : <p className="mission-muted">Select VMs to enter their commands.</p>
        ) : <label className="mission-field">
          <span>Guest command · JSON argv</span>
          <textarea className="input mono" rows={3} required spellCheck={false} autoComplete="off" placeholder='["/usr/bin/uptime"]' value={command} onChange={(event) => { setCommand(event.currentTarget.value); setError(null); }} />
        </label>}
        <label className="mission-field">
          <span>Verification command · optional JSON argv</span>
          <textarea className="input mono" rows={2} spellCheck={false} autoComplete="off" placeholder='["/usr/bin/systemctl", "is-active", "my-service"]' value={verify} onChange={(event) => { setVerify(event.currentTarget.value); setError(null); }} />
        </label>
        <label className="mission-check"><input type="checkbox" checked={checkpoint} onChange={(event) => setCheckpoint(event.currentTarget.checked)} /> Create a checkpoint before running</label>
      </>}
      {targets.length > 0 && !(guest && perVm) && <div>
        <h4>Selected targets</h4>
        <ul className="mission-targets">
          {targets.map(({ id, name }) => <li className="mission-split" key={id}><strong>{name}</strong><code className="mono">{id}</code></li>)}
        </ul>
      </div>}
      {error && <p className="mission-error" role="alert">{error}</p>}
      <footer className="mission-split">
        <span className="mission-muted num">{targets.length} {targets.length === 1 ? "VM" : "VMs"} selected</span>
        <button type="submit" className="btn primary" disabled={disabled || targets.length === 0}>{posting ? "Submitting…" : targets.length ? "Submit for approval" : "Select at least one VM"}<ArrowRight size={14} aria-hidden="true" /></button>
      </footer>
    </form>
  );
}
