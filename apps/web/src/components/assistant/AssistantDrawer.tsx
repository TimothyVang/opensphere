import { ArrowDown, Bot, Check, ChevronDown, ChevronRight, History, Loader2, Pencil, Plus, RotateCcw, Send, Square, Trash2, X } from "lucide-react";
import { memo, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { streamAguiRun } from "./aguiStream";
import { GenBlockView, type GenBlock } from "./GenUi";
import { Markdown } from "./Markdown";
import { modShortcut } from "../../format";
import { friendlyToolState, UI_TOOL_NAMES, UI_TOOLS } from "./uiTools";

type Row = Record<string, unknown>;
type Activity = { id: string; name: string; ui: boolean; done: boolean; ok: boolean; output?: string };
type ChatMsg = {
  id: string;
  role: "user" | "assistant";
  content: string;
  blocks?: GenBlock[];
  activity?: Activity[];
  error?: string;
  streaming?: boolean;
  stoppedByUser?: boolean;
  elapsedMs?: number;
};
type Thread = { id: string; title: string; messages: ChatMsg[]; updated: number };
type Provider = { id: string; name: string; connected: boolean; model: string | null };

const STORE = "opensphere.assistant.threads";
const SUGGESTIONS = [
  "Which VMs are running right now?",
  "Show my VMs as a chart by group",
  "Which VMs are powered off?",
  "Explain what the Range (Terraform) group is",
];
const uid = () => Math.random().toString(36).slice(2, 10);
const CHANGES_KEY = "opensphere.assistant.allowChanges";
const loadThreads = (): Thread[] => {
  try {
    const t = JSON.parse(localStorage.getItem(STORE) ?? "[]") as Thread[];
    return Array.isArray(t) ? t : [];
  } catch {
    return [];
  }
};
const saveThreads = (t: Thread[]) => {
  try {
    localStorage.setItem(STORE, JSON.stringify(t.slice(0, 30)));
  } catch {
    /* storage unavailable: keep in memory */
  }
};

const AssistantTurnView = memo(function AssistantTurnView(props: {
  msg: ChatMsg;
  vms: Row[];
  hosts: Row[];
  onOpenVm: (vm: Row) => void;
  onRunAction: (tool: string, args: Record<string, unknown>, label: string) => Promise<string>;
  onDryRunAction: (tool: string, args: Record<string, unknown>) => Promise<string>;
  onContinueStopped?: (msg: ChatMsg) => void;
  onDiscardStopped?: (msgId: string) => void;
}) {
  const { msg: m } = props;
  const acts = m.activity ?? [];
  const hasFailed = acts.some((a) => !a.ok);
  const allDone = !m.streaming && acts.length > 0 && acts.every((a) => a.done);
  const [traceOpen, setTraceOpen] = useState(false);
  const [expandedToolId, setExpandedToolId] = useState<string | null>(null);
  const showExpanded = m.streaming || hasFailed || acts.length <= 1 || traceOpen;

  return (
    <div className="os-msg os-msg-ai">
      {acts.length > 0 && (
        <div className="os-trace-box">
          {allDone && acts.length > 1 && !hasFailed && (
            <button
              type="button"
              className="os-trace-summary"
              aria-expanded={traceOpen}
              onClick={() => setTraceOpen((v) => !v)}
            >
              {traceOpen ? <ChevronDown size={12} aria-hidden="true" /> : <ChevronRight size={12} aria-hidden="true" />}
              <Check size={11} style={{ color: "var(--status-ok)" }} aria-hidden="true" />
              <span>
                Ran {acts.length} {acts.length === 1 ? "tool" : "tools"}
                {m.elapsedMs ? ` · ${(m.elapsedMs / 1000).toFixed(1)} s` : ""}
              </span>
            </button>
          )}
          {showExpanded && (
            <div className="os-activity">
              {acts.map((a) => {
                const st = !a.done ? "running" : a.ok ? "done" : "error";
                const canInspect = Boolean(a.output);
                const isInspect = expandedToolId === a.id;
                return (
                  <div key={a.id} style={{ display: "inline-flex", flexDirection: "column", gap: 4 }}>
                    <button
                      type="button"
                      className={`os-trace-item ${a.ok ? "" : "bad"}`}
                      disabled={!canInspect}
                      aria-expanded={canInspect ? isInspect : undefined}
                      onClick={() => canInspect && setExpandedToolId(isInspect ? null : a.id)}
                      style={{ background: "none", border: "none", padding: 0, font: "inherit", color: "inherit", cursor: canInspect ? "pointer" : "default" }}
                    >
                      {a.done ? (
                        <Check size={11} style={{ color: a.ok ? "var(--status-ok)" : "var(--status-err)" }} aria-hidden="true" />
                      ) : (
                        <Loader2 size={11} className="os-spin" aria-hidden="true" />
                      )}
                      <span>{friendlyToolState(a.name, st)}</span>
                    </button>
                    {isInspect && a.output && (
                      <pre className="mono os-md-pre" style={{ background: "var(--bg-canvas)", borderRadius: 6, fontSize: 11, maxHeight: 140 }}>
                        {a.output.slice(0, 1200)}
                      </pre>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}
      {(m.blocks ?? []).map((b, i) => (
        <GenBlockView
          key={i}
          block={b}
          vms={props.vms}
          hosts={props.hosts}
          onOpenVm={props.onOpenVm}
          onRunAction={props.onRunAction}
          onDryRunAction={props.onDryRunAction}
        />
      ))}
      {m.content ? (
        <div className="os-bubble">
          <Markdown text={m.content} streaming={m.streaming} />
        </div>
      ) : m.streaming ? (
        <div className="os-gen-muted" role="status" aria-live="polite">
          <Loader2 size={13} className="os-spin" aria-hidden="true" /> Working…
        </div>
      ) : null}
      {m.stoppedByUser && !m.streaming && (
        <div className="os-stopped-bar" role="status">
          <span>Stopped by you</span>
          <div className="row" style={{ gap: 6 }}>
            {props.onContinueStopped && (
              <button type="button" className="btn" style={{ padding: "2px 8px", fontSize: 11.5 }} onClick={() => props.onContinueStopped?.(m)}>
                <RotateCcw size={11} aria-hidden="true" /> Continue
              </button>
            )}
            {props.onDiscardStopped && (
              <button type="button" className="btn" style={{ padding: "2px 8px", fontSize: 11.5 }} onClick={() => props.onDiscardStopped?.(m.id)}>
                <Trash2 size={11} aria-hidden="true" /> Discard
              </button>
            )}
          </div>
        </div>
      )}
      {m.error && (
        <div className="badge err" role="alert" style={{ borderRadius: 6, padding: "6px 10px" }}>
          {m.error}
        </div>
      )}
    </div>
  );
});

/**
 * The OpenSphere assistant, as an AG-UI client: runs stream from POST /api/v1/ai/agui, frontend tools (UI_TOOLS) draw
 * tables/cards/charts/steps/actions inside the reply or change the console view.
 */
export function AssistantDrawer(props: {
  token: string;
  vms: Row[];
  hosts: Row[];
  context: Array<{ description: string; value: string }>;
  onSelectVm: (id: string) => void;
  onOpenTab: (tab: string) => void;
  onFilter: (query: string) => void;
  onTheme: (theme: "dark" | "light") => void;
  /** A question asked from elsewhere (the Console's Ask AI): opens the drawer and sends it. A new `id` asks again. */
  ask?: { id: number; text: string } | null;
  open?: boolean;
  onOpenChange?: (open: boolean) => void;
}) {
  const [internalOpen, setInternalOpen] = useState(false);
  const open = props.open ?? internalOpen;
  const setOpen = useCallback(
    (next: boolean) => {
      setInternalOpen(next);
      props.onOpenChange?.(next);
    },
    [props.onOpenChange],
  );
  const [providers, setProviders] = useState<Provider[]>([]);
  const [providersLoaded, setProvidersLoaded] = useState(false);
  const [pendingAsk, setPendingAsk] = useState<string | null>(null);
  const [provider, setProvider] = useState("");
  // On by default; the choice is remembered per browser.
  const [allowChanges, setAllowChangesState] = useState<boolean>(() => {
    try {
      return localStorage.getItem(CHANGES_KEY) !== "0";
    } catch {
      return true;
    }
  });
  const setAllowChanges = (on: boolean) => {
    setAllowChangesState(on);
    try {
      localStorage.setItem(CHANGES_KEY, on ? "1" : "0");
    } catch {
      /* storage unavailable: keep in memory */
    }
  };
  const [threads, setThreads] = useState<Thread[]>(loadThreads);
  const [threadId, setThreadId] = useState<string>(() => uid());
  const [messages, setMessages] = useState<ChatMsg[]>([]);
  const [draft, setDraft] = useState("");
  const [editing, setEditing] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [showHistory, setShowHistory] = useState(false);
  const [pinned, setPinned] = useState(true);
  const [unseen, setUnseen] = useState(false);
  const pinnedRef = useRef(true);
  const bodyRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLTextAreaElement>(null);
  const abortRef = useRef<AbortController | null>(null);

  const connected = useMemo(() => providers.filter((p) => p.connected), [providers]);

  useEffect(() => {
    if (!open) return;
    fetch("/api/v1/ai/providers", { headers: { Authorization: `Bearer ${props.token}` } })
      .then((r) => (r.ok ? r.json() : { items: [] }))
      .then((d) => {
        const items = (d.items ?? []) as Provider[];
        setProviders(items);
        setProvider((cur) => cur || items.find((p) => p.connected)?.id || "");
      })
      .catch(() => setProviders([]))
      .finally(() => setProvidersLoaded(true));
  }, [open, props.token]);

  // A question from the Console: open the drawer and queue it until a model is known.
  useEffect(() => {
    if (!props.ask?.text.trim()) return;
    setOpen(true);
    setPendingAsk(props.ask.text);
  }, [props.ask?.id]);

  const handleBodyScroll = useCallback(() => {
    const el = bodyRef.current;
    if (!el) return;
    const atBottom = el.scrollHeight - el.scrollTop - el.clientHeight <= 36;
    pinnedRef.current = atBottom;
    setPinned(atBottom);
    if (atBottom) setUnseen(false);
  }, []);

  const jumpToLatest = useCallback(() => {
    const el = bodyRef.current;
    if (!el) return;
    el.scrollTop = el.scrollHeight;
    pinnedRef.current = true;
    setPinned(true);
    setUnseen(false);
  }, []);

  useEffect(() => {
    const el = bodyRef.current;
    if (!el) return;
    if (pinnedRef.current) {
      const userMsgs = el.querySelectorAll(".os-msg-user");
      const lastUser = userMsgs[userMsgs.length - 1] as HTMLElement | null;
      if (lastUser && el.scrollHeight > el.clientHeight) {
        el.scrollTop = Math.max(0, lastUser.offsetTop - 10);
      } else {
        el.scrollTop = 0;
      }
    } else if (messages.length > 0) {
      setUnseen(true);
    }
  }, [messages]);
  const handleOpenVm = useCallback((v: Row) => props.onSelectVm(String(v.id)), [props.onSelectVm]);

  const persist = useCallback(
    (msgs: ChatMsg[]) => {
      if (!msgs.length) return;
      const title = msgs.find((m) => m.role === "user")?.content.slice(0, 60) || "Chat";
      setThreads((prev) => {
        const next = [{ id: threadId, title, messages: msgs.map((m) => ({ ...m, streaming: false })), updated: Date.now() }, ...prev.filter((t) => t.id !== threadId)];
        saveThreads(next);
        return next;
      });
    },
    [threadId],
  );

  const runUiTool = useCallback(
    (name: string, args: Record<string, any>) => {
      if (name === "ui_select_vm") {
        const vm = props.vms.find((v) => v.id === args.vm_id) ?? props.vms.find((v) => String(v.name).toLowerCase() === String(args.name ?? "").toLowerCase());
        if (vm) props.onSelectVm(String(vm.id));
      } else if (name === "ui_open_tab") props.onOpenTab(String(args.tab));
      else if (name === "ui_filter_vms") props.onFilter(String(args.query ?? ""));
      else if (name === "ui_set_theme") props.onTheme(args.theme === "light" ? "light" : "dark");
    },
    [props],
  );

  const runAction = useCallback(
    async (tool: string, args: Record<string, unknown>, label: string) => {
      if (!/^opensphere_[a-z_]+$/.test(tool)) return "not an OpenSphere action";
      const r = await fetch("/mcp", {
        method: "POST",
        headers: { Authorization: `Bearer ${props.token}`, "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: tool, arguments: args } }),
      });
      const d = await r.json().catch(() => ({}));
      const res = d.result;
      if (!r.ok || d.error || res?.isError) return `${label}: failed (${d.error?.message ?? res?.content?.[0]?.text ?? r.status})`;
      return `${label}: done`;
    },
    [props.token],
  );
  const dryRunAction = useCallback(
    async (tool: string, args: Record<string, unknown>) => {
      if (!/^opensphere_[a-z_]+$/.test(tool)) return "Unsupported OpenSphere tool.";
      const r = await fetch("/mcp", {
        method: "POST",
        headers: { Authorization: `Bearer ${props.token}`, "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: tool, arguments: { ...args, dry_run: true } } }),
      });
      const d = await r.json().catch(() => ({}));
      const text = d.result?.content?.[0]?.text ?? JSON.stringify(d.result ?? d.error ?? {}, null, 2);
      return String(text);
    },
    [props.token],
  );

  const stopRun = useCallback(() => {
    abortRef.current?.abort();
  }, []);

  async function send(text: string, base: ChatMsg[]) {
    const question = text.trim();
    if (!question || !provider) return;
    if (abortRef.current) {
      abortRef.current.abort();
      abortRef.current = null;
    }
    const tRunStart = performance.now();
    const user: ChatMsg = { id: uid(), role: "user", content: question };
    const reply: ChatMsg = { id: uid(), role: "assistant", content: "", blocks: [], activity: [], streaming: true };
    let msgs = [...base, user, reply];
    pinnedRef.current = true;
    setPinned(true);
    setUnseen(false);
    setMessages(msgs);
    setDraft("");
    setEditing(null);
    setBusy(true);
    const ac = new AbortController();
    abortRef.current = ac;
    const patch = (fn: (m: ChatMsg) => ChatMsg) => {
      msgs = msgs.map((m) => (m.id === reply.id ? fn(m) : m));
      setMessages(msgs);
    };
    try {
      await streamAguiRun(
        {
          url: "/api/v1/ai/agui",
          token: props.token,
          threadId,
          messages: [...base, user].map((m) => ({ id: m.id, role: m.role, content: m.content })),
          tools: UI_TOOLS,
          context: props.context,
          forwardedProps: { provider, allow_changes: allowChanges },
          signal: ac.signal,
        },
        {
          onTextDelta: (fullText) => patch((m) => ({ ...m, content: fullText })),
          onToolCallStart: (id, name) =>
            patch((m) => ({
              ...m,
              activity: [...(m.activity ?? []), { id, name, ui: UI_TOOL_NAMES.has(name), done: false, ok: true }],
            })),
          onToolCallEnd: (id, toolCallName, toolCallArgs) => {
            if (UI_TOOL_NAMES.has(toolCallName)) {
              if (toolCallName.startsWith("show_")) {
                patch((m) => ({ ...m, blocks: [...(m.blocks ?? []), { tool: toolCallName, args: toolCallArgs }] }));
              } else {
                runUiTool(toolCallName, toolCallArgs);
              }
              patch((m) => ({ ...m, activity: (m.activity ?? []).map((a) => (a.id === id ? { ...a, done: true } : a)) }));
            }
          },
          onToolCallResult: (id, content) =>
            patch((m) => ({
              ...m,
              activity: (m.activity ?? []).map((a) =>
                a.id === id ? { ...a, done: true, ok: !content.startsWith("ERROR"), output: content } : a,
              ),
            })),
          onRunError: (message) => patch((m) => ({ ...m, error: message })),
        },
      );
    } catch (err) {
      if (ac.signal.aborted) {
        patch((m) => ({ ...m, stoppedByUser: true }));
      } else {
        patch((m) => ({ ...m, error: m.error ?? (err instanceof Error ? err.message : String(err)) }));
      }
    } finally {
      const elapsedMs = Math.round(performance.now() - tRunStart);
      if (abortRef.current === ac) abortRef.current = null;
      patch((m) => ({ ...m, streaming: false, elapsedMs }));
      setBusy(false);
      persist(msgs);
    }
  }

  const newChat = () => {
    setThreadId(uid());
    setMessages([]);
    setEditing(null);
    setDraft("");
    setShowHistory(false);
    setTimeout(() => inputRef.current?.focus(), 0);
  };

  const startEdit = (m: ChatMsg) => {
    setEditing(m.id);
    setDraft(m.content);
    setTimeout(() => inputRef.current?.focus(), 0);
  };

  const submit = () => {
    if (editing) {
      const idx = messages.findIndex((m) => m.id === editing);
      void send(draft, idx >= 0 ? messages.slice(0, idx) : messages);
    } else void send(draft, messages);
  };

  // Send a queued Console question once the model list is in; with no AI connected, leave it in the box.
  useEffect(() => {
    if (pendingAsk === null || !providersLoaded || busy) return;
    if (provider) void send(pendingAsk, messages);
    else setDraft(pendingAsk);
    setPendingAsk(null);
  }, [pendingAsk, providersLoaded, provider, busy]);

  if (!open) {
    return (
      <button className="os-assist-fab" onClick={() => setOpen(true)} title="Open Assistant (Ctrl+J)">
        <Bot size={15} />
        <span>Assistant</span>
        <span className="kbd-hint">{modShortcut("J")}</span>
      </button>
    );
  }

  const active = providers.find((p) => p.id === provider);
  return (
    <aside className="os-assist" role="dialog" aria-label="OpenSphere assistant">
      <header className="os-assist-head">
        <div className="row" style={{ gap: 8 }}>
          <span className="os-agent-avatar" aria-hidden="true"><Bot size={13} /></span>
          <strong>Assistant</strong>
        </div>
        <div className="row" style={{ gap: 6 }}>
          <button type="button" className="btn" onClick={() => setShowHistory((v) => !v)} data-tooltip="Past threads" data-tooltip-tier="fast" aria-label="Past chats"><History size={14} /></button>
          <button type="button" className="btn" onClick={newChat} data-tooltip="New thread" data-tooltip-tier="fast" aria-label="New chat"><Plus size={14} /></button>
          <button type="button" className="btn" onClick={() => setOpen(false)} data-tooltip="Close assistant" data-shortcut={modShortcut("J")} data-tooltip-tier="fast" aria-label="Close assistant"><X size={14} /></button>
        </div>
      </header>

      <div className="os-assist-settings">
        {connected.length ? (
          <label className="row" style={{ gap: 6 }}>
            <span className="os-gen-muted">Model</span>
            <select className="input" value={provider} onChange={(e) => setProvider(e.target.value)}>
              {connected.map((p) => (
                <option key={p.id} value={p.id}>{p.name.split(" (")[0]} · {p.model}</option>
              ))}
            </select>
          </label>
        ) : (
          <span className="os-gen-muted">No AI connected yet. Connect one in the AI &amp; MCP tab.</span>
        )}
        <label className={`os-toggle ${allowChanges ? "on" : ""}`} title="Off: the assistant only looks and suggests plans">
          <input type="checkbox" checked={allowChanges} onChange={(e) => setAllowChanges(e.target.checked)} />
          {allowChanges ? "Can make changes" : "Look only (safe)"}
        </label>
      </div>

      {showHistory && (
        <div className="os-assist-history">
          {threads.length ? (
            threads.map((t) => (
              <button
                key={t.id}
                className="tree-item"
                onClick={() => {
                  setThreadId(t.id);
                  setMessages(t.messages);
                  setShowHistory(false);
                }}
              >
                <span style={{ flex: 1, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{t.title}</span>
                <span className="os-gen-muted" style={{ fontSize: 11 }}>{new Date(t.updated).toLocaleDateString()}</span>
              </button>
            ))
          ) : (
            <div className="os-gen-muted" style={{ padding: 8 }}>No saved chats yet.</div>
          )}
        </div>
      )}

      <div ref={bodyRef} onScroll={handleBodyScroll} className="os-assist-body">
        {messages.length === 0 && (
          <div className="os-assist-empty">
            <Bot size={20} style={{ color: "var(--fg-muted)" }} />
            <div style={{ fontSize: 14.5, fontWeight: 600, color: "var(--fg-primary)", letterSpacing: "-0.015em" }}>Ask about your infrastructure</div>
            <div className="os-gen-muted">Inspect VMs, render fleet breakdowns, verify snapshots, or execute guarded changes.</div>
            <div className="os-suggest">
              {SUGGESTIONS.map((s) => (
                <button key={s} className="os-chip" disabled={!provider} onClick={() => void send(s, [])}>{s}</button>
              ))}
            </div>
          </div>
        )}
        {messages.map((m) =>
          m.role === "user" ? (
            <div key={m.id} className={`os-msg os-msg-user ${editing === m.id ? "editing" : ""}`}>
              <div className="os-bubble">{m.content}</div>
              {!busy && (
                <button className="os-msg-edit" onClick={() => startEdit(m)} title="Edit and send again"><Pencil size={12} /> Edit</button>
              )}
            </div>
          ) : (
            <AssistantTurnView
              key={m.id}
              msg={m}
              vms={props.vms}
              hosts={props.hosts}
              onOpenVm={handleOpenVm}
              onRunAction={runAction}
              onDryRunAction={dryRunAction}
              onContinueStopped={(stoppedMsg) => void send("Continue from where you stopped.", messages.map((x) => (x.id === stoppedMsg.id ? { ...x, stoppedByUser: false } : x)))}
              onDiscardStopped={(msgId) => {
                const next = messages.filter((x) => x.id !== msgId);
                setMessages(next);
                persist(next);
              }}
            />
          ),
        )}
      </div>

      {unseen && !pinned && (
        <button type="button" className="os-jump-latest" onClick={jumpToLatest}>
          <ArrowDown size={12} aria-hidden="true" /> Jump to latest
        </button>
      )}
      <footer className="os-assist-input">
        {editing && (
          <div className="os-gen-muted" style={{ fontSize: 12 }}>
            Editing earlier message — sending replaces subsequent turns. <button type="button" className="btn" style={{ padding: "1px 6px", fontSize: 11 }} onClick={() => { setEditing(null); setDraft(""); }}>Cancel</button>
          </div>
        )}
        <div className="row" style={{ gap: 6, alignItems: "flex-end", flexWrap: "nowrap" }}>
          <textarea aria-label="Message to the assistant"
            ref={inputRef}
            className="input"
            rows={2}
            value={draft}
            placeholder={active ? (busy ? "Type to steer mid-run… (Enter sends)" : `Ask ${active.name.split(" (")[0]}…`) : "Connect an AI provider in AI & MCP"}
            onChange={(e) => setDraft(e.target.value)}
            onKeyDown={(e) => {
              if (e.nativeEvent.isComposing) return;
              if (e.key === "Enter" && !e.shiftKey) {
                const before = draft.slice(0, e.currentTarget.selectionStart ?? draft.length);
                const fences = (before.match(/```/g) ?? []).length;
                if (fences % 2 === 1) return;
                e.preventDefault();
                submit();
              }
            }}
            disabled={!provider}
          />
          {busy && (
            <button type="button" className="btn danger" onClick={stopRun} data-tooltip="Stop run" data-tooltip-tier="fast" title="Stop generating" aria-label="Stop generating">
              <Square size={13} aria-hidden="true" /> Stop
            </button>
          )}
          <button
            type="button"
            className="btn primary"
            onClick={submit}
            disabled={!draft.trim() || !provider}
            data-tooltip={busy ? "Steer running agent" : "Send message"}
            data-shortcut="↵"
            data-tooltip-tier="fast"
            title="Send message"
            aria-label="Send message"
          >
            <Send size={14} aria-hidden="true" />
          </button>
        </div>
      </footer>
    </aside>
  );
}
