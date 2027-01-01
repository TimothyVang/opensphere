import React, { useEffect, useState } from "react";
import { CalendarClock, RefreshCw } from "lucide-react";

interface Props {
  token: string;
  hosts: Array<Record<string, unknown>>;
  vms: Array<Record<string, unknown>>;
  onRefresh: () => void | Promise<void>;
  notify: (message: string) => void;
}

type Action = "vm.snapshot" | "vm.power" | "vm.backup" | "host.sync" | "backups.prune";
type Schedule = "once" | "interval" | "daily" | "weekly";
type Task = {
  id: string; name: string; action: Action; target_id: string; schedule_type: Schedule;
  schedule_config: Record<string, unknown>; action_config: Record<string, unknown>;
  enabled: boolean; next_run_at: string | null; last_run_at: string | null; last_error: string | null;
};
type VcenterTask = { id: string; name: string; enabled: boolean; nextRunTime: string | null; previousRunTime: string | null; state: string | null };

function isTask(v: unknown): v is Task {
  return Boolean(v && typeof v === "object" && typeof (v as Record<string, unknown>).id === "string" && typeof (v as Record<string, unknown>).name === "string");
}
function isVcenterTask(v: unknown): v is VcenterTask {
  return Boolean(v && typeof v === "object" && typeof (v as Record<string, unknown>).id === "string" && typeof (v as Record<string, unknown>).name === "string");
}
export function ScheduledTasksView({ token, hosts, vms, onRefresh, notify }: Props) {
  const [tasks, setTasks] = useState<Task[]>([]);
  const [vcenterTasks, setVcenterTasks] = useState<VcenterTask[]>([]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [name, setName] = useState("");
  const [action, setAction] = useState<Action>("vm.snapshot");
  const [target, setTarget] = useState("");
  const [schedule, setSchedule] = useState<Schedule>("daily");
  const [at, setAt] = useState("");
  const [interval, setIntervalMinutes] = useState("60");
  const [time, setTime] = useState("00:00");
  const [weekday, setWeekday] = useState("0");
  const [powerAction, setPowerAction] = useState("on");
  const [snapshotName, setSnapshotName] = useState("");
  const [description, setDescription] = useState("");
  const [backupPolicy, setBackupPolicy] = useState("");
  const [retention, setRetention] = useState("3");
  const [syncHost, setSyncHost] = useState("");
  const [createHost, setCreateHost] = useState("");

  async function request(method: string, path: string, body?: unknown): Promise<Record<string, unknown>> {
    const response = await fetch(path, { method, headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body) });
    const result = await response.json().catch(() => ({})) as Record<string, unknown>;
    if (!response.ok) throw new Error(String(result.detail || result.error || `HTTP ${response.status}`));
    return result;
  }

  async function load() {
    try {
      const result = await request("GET", "/api/v1/scheduled-tasks");
      setTasks(Array.isArray(result.items) ? result.items.filter(isTask) : []);
      setError("");
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => { void load(); }, [token]);

  async function mutate(label: string, path: string, method: string, body?: unknown) {
    setBusy(true);
    try {
      const result = await request(method, path, body);
      if (path === "/api/v1/scheduled-tasks/sync-vcenter") setVcenterTasks(Array.isArray(result.items) ? result.items.filter(isVcenterTask) : []);
      else if (path.startsWith("/api/v1/scheduled-tasks/vcenter/")) {
        const synced = await request("POST", "/api/v1/scheduled-tasks/sync-vcenter", { host_id: syncHost });
        setVcenterTasks(Array.isArray(synced.items) ? synced.items.filter(isVcenterTask) : []);
      }
      notify(label);
      await Promise.all([load(), onRefresh()]);
    } catch (err) {
      notify(`Error: ${label} failed: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setBusy(false);
    }
  }

  function create(e: React.FormEvent) {
    e.preventDefault();
    const [hour, minute] = time.split(":").map(Number);
    const scheduleConfig = schedule === "once" ? { at: new Date(at).toISOString() }
      : schedule === "interval" ? { interval_minutes: Number(interval) }
        : schedule === "weekly" ? { hour, minute, weekday: Number(weekday) } : { hour, minute };
    const actionConfig = action === "vm.power" ? { action: powerAction }
      : action === "vm.snapshot" ? { ...(snapshotName ? { name: snapshotName } : {}), ...(description ? { description } : {}) }
        : action === "vm.backup" ? (backupPolicy ? { policy: backupPolicy } : {})
          : action === "backups.prune" ? { retention_count: Number(retention) } : {};
    if (createHost && (action === "vm.snapshot" || action === "vm.power") && (schedule === "once" || schedule === "daily")) {
      void mutate("Scheduled task created", "/api/v1/scheduled-tasks/vcenter", "POST", { host_id: createHost, vm_id: target, name: name.trim(), action: action === "vm.power" ? "power" : "snapshot", schedule_type: schedule, schedule_config: scheduleConfig, action_config: actionConfig });
    } else {
      void mutate("Scheduled task created", "/api/v1/scheduled-tasks", "POST", { name: name.trim(), action, target_id: target, schedule_type: schedule, schedule_config: scheduleConfig, action_config: actionConfig, enabled: true });
    }
  }

  const targets = action === "host.sync" ? hosts : vms;
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div className="card" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
        <div className="between"><div className="row"><CalendarClock size={16} /><strong>Scheduled tasks</strong></div><button className="btn" onClick={() => void load()} disabled={busy}><RefreshCw size={13} /> Refresh</button></div>
        {error && <div role="alert" className="badge err">Could not load scheduled tasks: {error}</div>}
        {loading ? <div>Loading scheduled tasks...</div> : tasks.length === 0 ? <div style={{ color: "var(--fg-muted)" }}>No scheduled tasks.</div> : (
          <div style={{ overflowX: "auto" }}><table className="table"><thead><tr><th>Task</th><th>Action / target</th><th>Schedule</th><th>Next run</th><th>Last run</th><th>Status</th><th>Actions</th></tr></thead><tbody>
            {tasks.map((task) => <tr key={task.id}>
              <td>{task.name}</td><td>{task.action} · {task.target_id || "all"}</td><td>{task.schedule_type} <span className="mono">{JSON.stringify(task.schedule_config)}</span></td>
              <td>{task.next_run_at ? new Date(task.next_run_at).toLocaleString() : "Not scheduled"}</td><td>{task.last_run_at ? new Date(task.last_run_at).toLocaleString() : "Never"}</td>
              <td><span className={`badge ${task.last_error ? "err" : task.enabled ? "ok" : "neutral"}`} title={task.last_error || undefined}>{task.last_error || (task.enabled ? "Enabled" : "Disabled")}</span></td>
              <td><div className="row"><button className="btn" disabled={busy} onClick={() => void mutate(task.enabled ? "Task disabled" : "Task enabled", `/api/v1/scheduled-tasks/${encodeURIComponent(task.id)}`, "PATCH", { enabled: !task.enabled })}>{task.enabled ? "Disable" : "Enable"}</button><button className="btn" disabled={busy} onClick={() => void mutate("Task run requested", `/api/v1/scheduled-tasks/${encodeURIComponent(task.id)}/run`, "POST", {})}>Run now</button><button className="btn" disabled={busy} onClick={() => { if (window.confirm(`Delete scheduled task "${task.name}"?`)) void mutate("Task deleted", `/api/v1/scheduled-tasks/${encodeURIComponent(task.id)}`, "DELETE"); }}>Delete</button></div></td>
            </tr>)}
          </tbody></table></div>
        )}
      </div>
      <form className="card" onSubmit={create} style={{ display: "flex", flexDirection: "column", gap: 12 }}>
        <strong>Create scheduled task</strong>
        <div className="row" style={{ flexWrap: "wrap" }}>
          <label>Name <input className="input" required value={name} onChange={(e) => setName(e.target.value)} /></label>
          <label>Action <select className="select" value={action} onChange={(e) => { setAction(e.target.value as Action); setTarget(""); setCreateHost(""); }}><option value="vm.snapshot">VM snapshot</option><option value="vm.power">VM power</option><option value="vm.backup">VM backup</option><option value="host.sync">Host sync</option><option value="backups.prune">Prune backups</option></select></label>
          <label>{action === "host.sync" ? "Host" : "VM"} <select className="select" required={action !== "backups.prune"} value={target} onChange={(e) => setTarget(e.target.value)}><option value="">{action === "backups.prune" ? "All VMs" : "Select target"}</option>{targets.map((item) => <option key={String(item.id)} value={String(item.id)}>{String(item.name || item.id)}</option>)}</select></label>
          {(action === "vm.snapshot" || action === "vm.power") && (schedule === "once" || schedule === "daily") && <label>vCenter host (optional — create in ScheduledTaskManager) <select className="select" value={createHost} onChange={(e) => setCreateHost(e.target.value)}><option value="">OpenSphere scheduler</option>{hosts.filter((host) => host.driver === "vcenter" || host.driver === "esxi-bridge").map((host) => <option key={String(host.id)} value={String(host.id)}>{String(host.name || host.id)}</option>)}</select></label>}
          {action === "vm.power" && <label>Power action <select className="select" value={powerAction} onChange={(e) => setPowerAction(e.target.value)}>{["on", "off", "reset", "suspend", "shutdown", "reboot"].map((value) => <option key={value} value={value}>{value}</option>)}</select></label>}
          {action === "vm.snapshot" && <><label>Snapshot name <input className="input" value={snapshotName} onChange={(e) => setSnapshotName(e.target.value)} /></label><label>Description <input className="input" value={description} onChange={(e) => setDescription(e.target.value)} /></label></>}
          {action === "vm.backup" && <label>Backup policy <input className="input" value={backupPolicy} onChange={(e) => setBackupPolicy(e.target.value)} /></label>}
          {action === "backups.prune" && <label>Retain backups <input className="input" type="number" min="1" required value={retention} onChange={(e) => setRetention(e.target.value)} /></label>}
        </div>
        <div className="row" style={{ flexWrap: "wrap" }}>
          <label>Schedule <select className="select" value={schedule} onChange={(e) => { setSchedule(e.target.value as Schedule); setCreateHost(""); }}><option value="once">Once</option><option value="interval">Interval</option><option value="daily">Daily</option><option value="weekly">Weekly</option></select></label>
          {schedule === "once" && <label>Local date and time <input className="input" type="datetime-local" required value={at} onChange={(e) => setAt(e.target.value)} /></label>}
          {schedule === "interval" && <label>Interval (minutes) <input className="input" type="number" min="1" required value={interval} onChange={(e) => setIntervalMinutes(e.target.value)} /></label>}
          {(schedule === "daily" || schedule === "weekly") && <label>Time (UTC) <input className="input" type="time" required value={time} onChange={(e) => setTime(e.target.value)} /></label>}
          {schedule === "weekly" && <label>Day (UTC) <select className="select" value={weekday} onChange={(e) => setWeekday(e.target.value)}>{["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"].map((day, index) => <option key={day} value={index}>{day}</option>)}</select></label>}
        </div>
        <div><button className="btn primary" disabled={busy} type="submit">Create task</button></div>
      </form>
      <div className="card"><div className="row" style={{ flexWrap: "wrap" }}><strong>Sync vCenter tasks</strong><label>Host <select className="select" value={syncHost} disabled={busy} onChange={(e) => { setSyncHost(e.target.value); setVcenterTasks([]); }}><option value="">Select host</option>{hosts.filter((host) => host.driver === "vcenter" || host.driver === "esxi-bridge").map((host) => <option key={String(host.id)} value={String(host.id)}>{String(host.name || host.id)}</option>)}</select></label><button className="btn" disabled={busy || !syncHost} onClick={() => void mutate("vCenter tasks synced", "/api/v1/scheduled-tasks/sync-vcenter", "POST", { host_id: syncHost })}>Sync tasks</button></div></div>
      {vcenterTasks.length > 0 && <div className="card">
        <strong>vCenter ScheduledTaskManager</strong>
        <div style={{ overflowX: "auto" }}><table className="table">
          <thead><tr><th>Task</th><th>MoRef</th><th>Enabled</th><th>Next run</th><th>Last run</th><th>Status</th><th>Actions</th></tr></thead>
          <tbody>{vcenterTasks.map((task) => <tr key={task.id}>
            <td>{task.name}</td><td className="mono">{task.id}</td><td>{task.enabled ? "Yes" : "No"}</td>
            <td>{task.nextRunTime ? new Date(task.nextRunTime).toLocaleString() : "Not scheduled"}</td>
            <td>{task.previousRunTime ? new Date(task.previousRunTime).toLocaleString() : "Never"}</td><td>{task.state || "Unknown"}</td>
            <td><button className="btn" disabled={busy} onClick={() => void mutate("vCenter task run", `/api/v1/scheduled-tasks/vcenter/${encodeURIComponent(syncHost)}/${encodeURIComponent(task.id)}/run`, "POST")}>Run</button>{" "}<button className="btn" disabled={busy} onClick={() => { if (window.confirm(`Remove vCenter task "${task.name}"?`)) void mutate("vCenter task removed", `/api/v1/scheduled-tasks/vcenter/${encodeURIComponent(syncHost)}/${encodeURIComponent(task.id)}`, "DELETE"); }}>Remove</button></td>
          </tr>)}</tbody>
        </table></div>
      </div>}
    </div>
  );
}
