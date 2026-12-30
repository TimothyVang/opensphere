import { Check, Eye, Play, ShieldAlert, X } from "lucide-react";
import { memo, useMemo, useState } from "react";

type Row = Record<string, unknown>;
export type GenBlock = { tool: string; args: Record<string, any> };

const TONE: Record<string, string> = { good: "var(--status-ok)", warn: "var(--status-warn)", bad: "var(--status-err)", neutral: "var(--fg-primary)" };
const PALETTE = ["var(--brand-accent)", "var(--fg-primary)", "var(--fg-secondary)", "var(--fg-muted)", "var(--status-ok)", "var(--status-warn)", "oklch(72% .03 60)", "oklch(58% .03 60)"];

function Title({ text }: { text?: string }) {
  return text ? <div className="os-gen-title">{text}</div> : null;
}

/** VM table resolved from the live inventory (the model filters, the page fills in the rows). */
function VmTable({ args, vms, hosts, onOpen }: { args: Record<string, any>; vms: Row[]; hosts: Row[]; onOpen: (vm: Row) => void }) {
  const { rows, total } = useMemo(() => {
    const hostName = new Map(hosts.map((h) => [h.id, String(h.name)]));
    const ids = Array.isArray(args.vm_ids) ? new Set(args.vm_ids.map(String)) : null;
    const matched = vms.filter(
      (v) =>
        (!ids || ids.has(String(v.id))) &&
        (!args.power_state || v.power_state === args.power_state) &&
        (!args.group || String(v.group ?? "").toLowerCase() === String(args.group).toLowerCase()) &&
        (!args.owner || String(v.owner ?? "").toLowerCase() === String(args.owner).toLowerCase()) &&
        (!args.host || String(hostName.get(v.host_id) ?? "").toLowerCase() === String(args.host).toLowerCase()) &&
        (!args.name_contains || String(v.name).toLowerCase().includes(String(args.name_contains).toLowerCase())),
    );
    return { total: matched.length, rows: matched.slice(0, Math.min(Number(args.limit) || 50, 200)) };
  }, [args, vms, hosts]);
  return (
    <div className="os-gen">
      <Title text={args.title ?? `${total} VM${total === 1 ? "" : "s"}`} />
      <div className="os-gen-scroll">
        <table className="table os-gen-table">
          <thead>
            <tr><th>VM</th><th>State</th><th>Group</th><th>Owner</th><th>Size</th></tr>
          </thead>
          <tbody>
            {rows.map((v) => (
              <tr
                key={String(v.id)}
                tabIndex={0}
                onClick={() => onOpen(v)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" || e.key === " ") {
                    e.preventDefault();
                    onOpen(v);
                  }
                }}
                style={{ cursor: "pointer" }}
                title="Open this VM"
              >
                <td><strong>{String(v.name)}</strong></td>
                <td><span className={`dot ${v.power_state === "poweredOn" ? "ok" : v.power_state === "suspended" ? "warn" : "off"}`} /> {v.power_state === "poweredOn" ? "on" : v.power_state === "suspended" ? "suspended" : "off"}</td>
                <td>{String(v.group ?? "")}</td>
                <td>{String(v.owner ?? "—")}</td>
                <td className="mono">{String(v.vcpus)} vCPU · {Math.round(Number(v.memory_mb) / 1024)} GB</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {total > rows.length && <div className="os-gen-note">Showing {rows.length} of {total}.</div>}
    </div>
  );
}

function Chart({ args }: { args: Record<string, any> }) {
  const data = (Array.isArray(args.data) ? args.data : []).slice(0, 12).map((d: Row) => ({ label: String(d.label), value: Math.max(0, Number(d.value) || 0) }));
  const total = data.reduce((s: number, d: { value: number }) => s + d.value, 0) || 1;
  if (args.kind === "pie") {
    let angle = -Math.PI / 2;
    const arcs = data.map((d: { label: string; value: number }, i: number) => {
      const a = (d.value / total) * Math.PI * 2;
      const [x1, y1] = [50 + 40 * Math.cos(angle), 50 + 40 * Math.sin(angle)];
      angle += a;
      const [x2, y2] = [50 + 40 * Math.cos(angle), 50 + 40 * Math.sin(angle)];
      const path = data.length === 1 ? "M50 10 A40 40 0 1 1 49.99 10 Z" : `M50 50 L${x1} ${y1} A40 40 0 ${a > Math.PI ? 1 : 0} 1 ${x2} ${y2} Z`;
      return <path key={i} d={path} fill={PALETTE[i % PALETTE.length]} stroke="var(--bg-surface)" strokeWidth="1" />;
    });
    return (
      <div className="os-gen">
        <Title text={args.title} />
        <div className="row" style={{ gap: 16, alignItems: "center", flexWrap: "wrap" }}>
          <svg viewBox="0 0 100 100" width="140" height="140" role="img" aria-label={args.title ?? "pie chart"}>{arcs}</svg>
          <div className="os-gen-legend">
            {data.map((d: { label: string; value: number }, i: number) => (
              <div key={i} className="row" style={{ gap: 6 }}>
                <span className="os-swatch" style={{ background: PALETTE[i % PALETTE.length] }} /> {d.label} <span className="mono os-gen-muted">{d.value} ({Math.round((d.value / total) * 100)}%)</span>
              </div>
            ))}
          </div>
        </div>
      </div>
    );
  }
  const max = Math.max(...data.map((d: { value: number }) => d.value), 1);
  return (
    <div className="os-gen">
      <Title text={args.title} />
      {data.map((d: { label: string; value: number }, i: number) => (
        <div key={i} className="os-bar-row">
          <span className="os-bar-label" title={d.label}>{d.label}</span>
          <span className="os-bar-track"><span className="os-bar-fill" style={{ width: `${(d.value / max) * 100}%`, background: PALETTE[i % PALETTE.length] }} /></span>
          <span className="mono os-bar-value">{d.value}</span>
        </div>
      ))}
    </div>
  );
}

/**
 * Risk-tiered Proposal & Approval Card outside the trace (`04a-agent-ui.md` §23–27):
 * - Names Target, Effect, and Reversibility before execution.
 * - Supports 1-click Dry-run preview (`dry_run: true`) + Approve (primary) + Deny (neutral, never red error).
 */
function Actions({
  args,
  onRun,
  onDryRun,
}: {
  args: Record<string, any>;
  onRun: (tool: string, toolArgs: Record<string, unknown>, label: string) => Promise<string>;
  onDryRun?: (tool: string, toolArgs: Record<string, unknown>) => Promise<string>;
}) {
  const [status, setStatus] = useState<Record<number, { text: string; kind: "ok" | "denied" | "err" | "running" }>>({});
  const [preview, setPreview] = useState<Record<number, string>>({});
  const [confirmIdx, setConfirmIdx] = useState<number | null>(null);
  const actions = (Array.isArray(args.actions) ? args.actions : []).slice(0, 6);

  return (
    <div role="region" aria-label="Proposed infrastructure actions" style={{ display: "flex", flexDirection: "column", gap: 8 }}>
      <Title text={args.title ?? "Proposed changes"} />
      <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
        {actions.map((a: Row, i: number) => {
          const st = status[i];
          const isDanger = Boolean(a.danger) || /delete|remove|fence|prune/i.test(String(a.tool ?? ""));
          const toolArgs = (a.args as Record<string, unknown>) ?? {};
          const target = String(toolArgs.vm_id ?? toolArgs.name ?? toolArgs.host_id ?? toolArgs.cluster_id ?? "selected target");
          const isConfirming = confirmIdx === i;
          return (
            <div key={i} className="os-proposal-row">
              <div className="between" style={{ gap: 8 }}>
                <div style={{ minWidth: 0 }}>
                  <div className="row" style={{ gap: 6 }}>
                    {isDanger && <ShieldAlert size={13} style={{ color: "var(--status-warn)" }} aria-hidden="true" />}
                    <strong style={{ fontSize: 13 }}>{String(a.label)}</strong>
                    <span className={`badge ${isDanger ? "warn" : "neutral"}`}>
                      {isDanger ? "Destructive · Confirm required" : "Reversible"}
                    </span>
                  </div>
                  <div className="os-gen-muted" style={{ marginTop: 2 }}>
                    Target: <span className="mono">{target}</span> · Tool: <span className="mono">{String(a.tool)}</span>
                  </div>
                </div>
                {!st || st.kind === "err" ? (
                  <div className="row" style={{ gap: 6, flexShrink: 0 }}>
                    {onDryRun && (
                      <button
                        type="button"
                        className="btn"
                        style={{ padding: "4px 9px", fontSize: 12 }}
                        onClick={async () => {
                          setPreview((p) => ({ ...p, [i]: "Validating dry-run plan…" }));
                          const plan = await onDryRun(String(a.tool), toolArgs);
                          setPreview((p) => ({ ...p, [i]: plan }));
                        }}
                      >
                        <Eye size={12} aria-hidden="true" /> Preview plan
                      </button>
                    )}
                    {!isConfirming ? (
                      <>
                        {isDanger ? (
                          <button
                            type="button"
                            className="btn danger"
                            style={{ padding: "4px 10px", fontSize: 12 }}
                            onClick={() => setConfirmIdx(i)}
                          >
                            <ShieldAlert size={11} aria-hidden="true" /> Review &amp; confirm…
                          </button>
                        ) : (
                          <button
                            type="button"
                            className="btn primary"
                            style={{ padding: "4px 10px", fontSize: 12 }}
                            onClick={() => {
                              setStatus((s) => ({ ...s, [i]: { text: "Running…", kind: "running" } }));
                              void onRun(String(a.tool), toolArgs, String(a.label)).then((r) =>
                                setStatus((s) => ({ ...s, [i]: { text: r, kind: r.includes("failed") ? "err" : "ok" } })),
                              );
                            }}
                          >
                            <Play size={11} aria-hidden="true" /> Approve
                          </button>
                        )}
                        <button
                          type="button"
                          className="btn"
                          style={{ padding: "4px 9px", fontSize: 12 }}
                          onClick={() => setStatus((s) => ({ ...s, [i]: { text: "Denied — no changes made", kind: "denied" } }))}
                        >
                          <X size={12} aria-hidden="true" /> Deny
                        </button>
                      </>
                    ) : (
                      <>
                        <button
                          type="button"
                          className="btn danger"
                          style={{ padding: "4px 10px", fontSize: 12 }}
                          onClick={async () => {
                            setConfirmIdx(null);
                            setStatus((s) => ({ ...s, [i]: { text: "Running…", kind: "running" } }));
                            const r = await onRun(String(a.tool), toolArgs, String(a.label));
                            setStatus((s) => ({ ...s, [i]: { text: r, kind: r.includes("failed") ? "err" : "ok" } }));
                          }}
                        >
                          <Check size={12} aria-hidden="true" /> {String(a.label)}
                        </button>
                        <button type="button" className="btn" style={{ padding: "4px 9px", fontSize: 12 }} onClick={() => setConfirmIdx(null)}>
                          Keep unchanged
                        </button>
                      </>
                    )}
                  </div>
                ) : (
                  <span className={`badge ${st.kind === "ok" ? "ok" : "neutral"}`}>
                    {st.text}
                  </span>
                )}
              </div>
              {preview[i] && (
                <pre className="mono os-md-pre" style={{ marginTop: 6, background: "var(--bg-surface)", borderRadius: 6, fontSize: 11.5 }}>
                  {preview[i]}
                </pre>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}

function resolveA2uiValue(val: unknown, model: Record<string, unknown>): string {
  if (val && typeof val === "object" && "@path" in (val as Record<string, unknown>)) {
    const ptr = String((val as Record<string, unknown>)["@path"] ?? "");
    const parts = ptr.replace(/^\//, "").split("/").filter(Boolean);
    let cur: unknown = model;
    for (const p of parts) {
      const key = p.replace(/~1/g, "/").replace(/~0/g, "~");
      if (cur && typeof cur === "object" && key in (cur as Record<string, unknown>)) {
        cur = (cur as Record<string, unknown>)[key];
      } else {
        return "—";
      }
    }
    return cur == null ? "—" : String(cur);
  }
  return val == null ? "" : String(val);
}

/**
 * Validated Google A2UI v1.0 declarative surface renderer (`gen-ui.md`):
 * flat adjacency-list `components` + separated `dataModel` with cycle & injection protection.
 */
function A2uiSurface({
  args,
  onRun,
}: {
  args: Record<string, any>;
  onRun: (tool: string, toolArgs: Record<string, unknown>, label: string) => Promise<string>;
}) {
  const comps = Array.isArray(args.components) ? (args.components as Row[]) : [];
  const model = (args.dataModel && typeof args.dataModel === "object" ? args.dataModel : {}) as Record<string, unknown>;
  const byId = useMemo(() => {
    const m = new Map<string, Row>();
    for (const c of comps) {
      if (c && typeof c.id === "string" && !m.has(c.id)) m.set(c.id, c);
    }
    return m;
  }, [comps]);

  if (!byId.has("root")) return null;

  const renderNode = (id: string, visited: Set<string>): React.ReactNode => {
    if (visited.has(id) || visited.size > 64) return null;
    const node = byId.get(id);
    if (!node) return null;
    const nextVis = new Set(visited);
    nextVis.add(id);
    const kind = String(node.component ?? "");
    const childIds = Array.isArray(node.children)
      ? node.children.map(String)
      : typeof node.child === "string"
        ? [node.child]
        : [];

    if (kind === "Column") {
      return <div key={id} style={{ display: "flex", flexDirection: "column", gap: 8 }}>{childIds.map((cid) => renderNode(cid, nextVis))}</div>;
    }
    if (kind === "Row") {
      return <div key={id} className="row" style={{ gap: 10, flexWrap: "wrap" }}>{childIds.map((cid) => renderNode(cid, nextVis))}</div>;
    }
    if (kind === "Card") {
      return <div key={id} className="os-proposal-row" style={{ display: "flex", flexDirection: "column", gap: 6 }}>{childIds.map((cid) => renderNode(cid, nextVis))}</div>;
    }
    if (kind === "Divider") {
      return <div key={id} className="action-sep" />;
    }
    if (kind === "Metric") {
      const tone = TONE[String(node.tone ?? "neutral")] ?? TONE.neutral;
      return (
        <div key={id} className="os-card" style={{ minWidth: 96 }}>
          <div className="os-card-value" style={{ color: tone }}>{resolveA2uiValue(node.value, model)}</div>
          <div className="os-card-label">{resolveA2uiValue(node.label, model)}</div>
        </div>
      );
    }
    if (kind === "Badge") {
      const t = String(node.tone ?? "neutral");
      const cls = t === "good" ? "ok" : t === "warn" ? "warn" : t === "bad" ? "err" : "neutral";
      return <span key={id} className={`badge ${cls}`}>{resolveA2uiValue(node.text ?? node.label, model)}</span>;
    }
    if (kind === "Button") {
      const label = resolveA2uiValue(node.label ?? node.text, model) || "Run";
      const actionTool = typeof node.actionTool === "string" ? node.actionTool : "";
      return (
        <button
          key={id}
          type="button"
          className="btn"
          disabled={!actionTool}
          onClick={() => actionTool && void onRun(actionTool, (node.actionArgs as Record<string, unknown>) ?? {}, label)}
        >
          {label}
        </button>
      );
    }
    return <div key={id} style={{ fontSize: 13 }}>{resolveA2uiValue(node.text ?? node.value, model)}</div>;
  };

  return (
    <div className="os-gen" data-a2ui-version="1.0">
      <Title text={args.title} />
      {renderNode("root", new Set())}
    </div>
  );
}

/** Renders one generative-UI block the assistant asked for. */
export const GenBlockView = memo(function GenBlockView(props: {
  block: GenBlock;
  vms: Row[];
  hosts: Row[];
  onOpenVm: (vm: Row) => void;
  onRunAction: (tool: string, args: Record<string, unknown>, label: string) => Promise<string>;
  onDryRunAction?: (tool: string, args: Record<string, unknown>) => Promise<string>;
}) {
  const { tool, args } = props.block;
  if (tool === "show_vms") return <VmTable args={args} vms={props.vms} hosts={props.hosts} onOpen={props.onOpenVm} />;
  if (tool === "show_chart") return <Chart args={args} />;
  if (tool === "show_actions") return <Actions args={args} onRun={props.onRunAction} onDryRun={props.onDryRunAction} />;
  if (tool === "show_a2ui") return <A2uiSurface args={args} onRun={props.onRunAction} />;
  if (tool === "show_cards")
    return (
      <div className="os-gen">
        <Title text={args.title} />
        <div className="os-cards">
          {(Array.isArray(args.cards) ? args.cards : []).slice(0, 8).map((c: Row, i: number) => (
            <div key={i} className="os-card">
              <div className="os-card-value" style={{ color: TONE[String(c.tone ?? "neutral")] ?? TONE.neutral }}>{String(c.value)}</div>
              <div className="os-card-label">{String(c.label)}</div>
              {c.hint ? <div className="os-gen-muted" style={{ fontSize: 11 }}>{String(c.hint)}</div> : null}
            </div>
          ))}
        </div>
      </div>
    );
  if (tool === "show_steps")
    return (
      <div className="os-gen">
        <Title text={args.title} />
        <ol className="os-steps">{(Array.isArray(args.steps) ? args.steps : []).slice(0, 12).map((s: unknown, i: number) => <li key={i}>{String(s)}</li>)}</ol>
      </div>
    );
  if (tool === "show_table")
    return (
      <div className="os-gen">
        <Title text={args.title} />
        <div className="os-gen-scroll">
          <table className="table os-gen-table">
            <thead><tr>{(Array.isArray(args.columns) ? args.columns : []).slice(0, 8).map((c: unknown, i: number) => <th key={i}>{String(c)}</th>)}</tr></thead>
            <tbody>
              {(Array.isArray(args.rows) ? args.rows : []).slice(0, 100).map((r: unknown[], i: number) => (
                <tr key={i}>{(Array.isArray(r) ? r : []).slice(0, 8).map((c, j) => <td key={j}>{String(c)}</td>)}</tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    );
  return null;
});
