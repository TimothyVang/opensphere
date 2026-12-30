import {
  ChevronDown,
  ChevronRight,
  ChevronsDownUp,
  ChevronsUpDown,
  Folder,
  FolderOpen,
  Globe,
  Layers,
  Search,
  Server,
  Shield,
  User,
  X,
} from "lucide-react";
import { memo, useDeferredValue, useEffect, useMemo, useRef, useState } from "react";

type Row = Record<string, unknown>;
type ViewMode = "cluster" | "owner";

const STORAGE_KEY = "opensphere.vmtree.v3";
const MODE_KEY = "opensphere.vmtree.mode";
const RUNNING_KEY = "opensphere.vmtree.runningOnly";
const UNASSIGNED = "Unassigned";

/** Critical infrastructure groups pinned to the top, in this exact order. */
const PINNED_GROUPS = ["Protected infrastructure", "Management portal", "Range (Terraform)"];
const PINNED_OWNERS = ["Platform & Infra", "QA team", "Development", "Compute team"];

function loadJson<T>(key: string, fallback: T): T {
  try {
    const raw = localStorage.getItem(key);
    return raw ? (JSON.parse(raw) as T) : fallback;
  } catch {
    return fallback;
  }
}

function compareVms(a: Row, b: Row): number {
  const pa = a.power_state === "poweredOn" ? 0 : a.power_state === "suspended" ? 1 : 2;
  const pb = b.power_state === "poweredOn" ? 0 : b.power_state === "suspended" ? 1 : 2;
  if (pa !== pb) return pa - pb;
  return String(a.name ?? "").localeCompare(String(b.name ?? ""));
}

function compareGroups(a: { group: string; on: number }, b: { group: string; on: number }): number {
  const pa = PINNED_GROUPS.indexOf(a.group);
  const pb = PINNED_GROUPS.indexOf(b.group);
  if (pa !== -1 || pb !== -1) return (pa === -1 ? 99 : pa) - (pb === -1 ? 99 : pb);
  if (a.group === "Other") return 1;
  if (b.group === "Other") return -1;
  const aActive = a.on > 0 ? 0 : 1;
  const bActive = b.on > 0 ? 0 : 1;
  if (aActive !== bActive) return aActive - bActive;
  return a.group.localeCompare(b.group);
}

function compareTopSections(mode: ViewMode, a: string, b: string): number {
  if (mode === "owner") {
    if (a === UNASSIGNED) return 1;
    if (b === UNASSIGNED) return -1;
    const pa = PINNED_OWNERS.indexOf(a);
    const pb = PINNED_OWNERS.indexOf(b);
    if (pa !== -1 || pb !== -1) return (pa === -1 ? 99 : pa) - (pb === -1 ? 99 : pb);
  }
  return a.localeCompare(b);
}

function defaultGroupCollapsed(group: string, items: Row[], on: number): boolean {
  if (on === 0) return true;
  if (PINNED_GROUPS.includes(group)) return false;
  if (items.length <= 2) return false;
  return true;
}

function GroupIcon(props: { group: string; open: boolean; active: boolean }) {
  const color = props.active ? "var(--fg-secondary)" : "var(--fg-muted)";
  if (props.group === "Protected infrastructure") return <Shield size={13} style={{ color: "var(--status-warn)", flexShrink: 0 }} />;
  if (props.group === "Management portal") return <Globe size={13} style={{ color: "var(--accent-solid)", flexShrink: 0 }} />;
  if (props.group === "Range (Terraform)") return <Layers size={13} style={{ color, flexShrink: 0 }} />;
  return props.open ? <FolderOpen size={13} style={{ color, flexShrink: 0 }} /> : <Folder size={13} style={{ color, flexShrink: 0 }} />;
}

/**
 * Precision-workbench VM inventory tree:
 * - Default "Cluster" view: Cluster (Lab, Local-WSL) -> Group (pinned infra, active workloads, then collapsed dormant archives) -> VMs.
 * - Optional "Owner" view: Owner (workstream/person) -> Group -> VMs (without repeating redundant Cluster headers).
 */
export const VmTree = memo(function VmTree(props: {
  clusters: Row[];
  hosts: Row[];
  vms: Row[];
  selectedId?: string;
  onSelect: (vm: Row) => void;
  query?: string;
  onQuery?: (q: string) => void;
}) {
  const [ownQuery, setOwnQuery] = useState("");
  const query = props.query ?? ownQuery;
  const setQuery = props.onQuery ?? setOwnQuery;
  const [mode, setMode] = useState<ViewMode>(() => (loadJson<string>(MODE_KEY, "cluster") === "owner" ? "owner" : "cluster"));
  const [runningOnly, setRunningOnly] = useState<boolean>(() => Boolean(loadJson<boolean>(RUNNING_KEY, false)));
  const prevSelectedRef = useRef<string | undefined>(props.selectedId);
  const [collapsed, setCollapsed] = useState<Record<string, boolean>>(() => loadJson<Record<string, boolean>>(STORAGE_KEY, {}));

  const rawQ = query.trim().toLowerCase();
  const q = useDeferredValue(rawQ);
  const totalOn = useMemo(() => {
    let n = 0;
    for (const v of props.vms) if (v.power_state === "poweredOn") n++;
    return n;
  }, [props.vms]);

  const clusterByHost = useMemo(() => {
    const clusterName = new Map(props.clusters.map((c) => [c.id, String(c.name)]));
    return new Map(props.hosts.map((h) => [h.id, clusterName.get(h.cluster_id) ?? String(h.name ?? "Cluster")]));
  }, [props.clusters, props.hosts]);

  const sections = useMemo(() => {
    const filtered = props.vms.filter((v) => {
      if (runningOnly && v.power_state !== "poweredOn") return false;
      if (!q) return true;
      return [v.name, v.owner, v.group, v.ip_address].some((x) => String(x ?? "").toLowerCase().includes(q));
    });

    const map = new Map<string, Map<string, Row[]>>();
    for (const v of filtered) {
      const top =
        mode === "cluster"
          ? clusterByHost.get(v.host_id) ?? "Unassigned cluster"
          : String(v.owner || UNASSIGNED);
      const group = String(v.group || "Other");
      if (!map.has(top)) map.set(top, new Map());
      const groups = map.get(top)!;
      if (!groups.has(group)) groups.set(group, []);
      groups.get(group)!.push(v);
    }

    return [...map.entries()]
      .sort(([a], [b]) => compareTopSections(mode, a, b))
      .map(([title, groups]) => {
        let total = 0;
        let sectionOn = 0;
        const sortedGroups = [...groups.entries()]
          .map(([group, items]) => {
            const sortedItems = [...items].sort(compareVms);
            let on = 0;
            for (const v of sortedItems) if (v.power_state === "poweredOn") on++;
            total += sortedItems.length;
            sectionOn += on;
            return { group, items: sortedItems, on };
          })
          .sort(compareGroups);
        return { title, groups: sortedGroups, total, on: sectionOn };
      });
  }, [props.vms, clusterByHost, mode, runningOnly, q]);

  useEffect(() => {
    const prev = prevSelectedRef.current;
    prevSelectedRef.current = props.selectedId;
    if (!props.selectedId || prev === props.selectedId) return;
    for (const sec of sections) {
      for (const g of sec.groups) {
        if (g.items.some((v) => String(v.id) === props.selectedId)) {
          const gid = `${mode}:${sec.title}|g:${g.group}`;
          setCollapsed((curr) => {
            if (curr[gid] === false) return curr;
            const next = { ...curr, [gid]: false };
            try {
              localStorage.setItem(STORAGE_KEY, JSON.stringify(next));
            } catch {
              /* ignore */
            }
            return next;
          });
          return;
        }
      }
    }
  }, [props.selectedId, mode, sections]);

  const saveCollapsed = (next: Record<string, boolean>) => {
    setCollapsed(next);
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(next));
    } catch {
      /* ignore */
    }
  };

  const allGroupKeys = useMemo(
    () =>
      sections.flatMap((sec) =>
        sec.groups.map((g) => ({
          key: `${mode}:${sec.title}|g:${g.group}`,
          def: defaultGroupCollapsed(g.group, g.items, g.on),
        })),
      ),
    [sections, mode],
  );

  const anyGroupOpen = allGroupKeys.some(({ key, def }) => !(q ? false : (collapsed[key] ?? def)));

  const toggleAllGroups = () => {
    const next = { ...collapsed };
    for (const { key } of allGroupKeys) {
      next[key] = anyGroupOpen;
    }
    saveCollapsed(next);
  };

  const changeMode = (nextMode: ViewMode) => {
    setMode(nextMode);
    try {
      localStorage.setItem(MODE_KEY, JSON.stringify(nextMode));
    } catch {
      /* ignore */
    }
  };

  const toggleRunningOnly = () => {
    const next = !runningOnly;
    setRunningOnly(next);
    try {
      localStorage.setItem(RUNNING_KEY, JSON.stringify(next));
    } catch {
      /* ignore */
    }
  };

  return (
    <div className="vmtree">
      <div className="between" style={{ padding: "0 6px 6px" }}>
        <div className="section-label" style={{ padding: 0 }}>
          Virtual Machines
        </div>
        <span className="badge ok mono" style={{ fontSize: 11, padding: "1px 7px" }} title="Powered-on / total virtual machines">
          {totalOn} / {props.vms.length} on
        </span>
      </div>

      <div className="vmtree-search">
        <Search size={13} style={{ color: "var(--fg-muted)", flexShrink: 0 }} />
        <input
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="Filter VM, group or IP…"
          aria-label="Filter VMs by name, owner, group or IP"
        />
        {query && (
          <button
            type="button"
            className="vmtree-icon-btn"
            onClick={() => setQuery("")}
            aria-label="Clear VM filter"
            title="Clear filter"
          >
            <X size={12} />
          </button>
        )}
      </div>

      <div className="vmtree-toolbar">
        <div className="vmtree-seg" role="group" aria-label="Group VMs by">
          <button
            type="button"
            className={`vmtree-seg-btn ${mode === "cluster" ? "active" : ""}`}
            onClick={() => changeMode("cluster")}
            aria-pressed={mode === "cluster"}
          >
            <Server size={11} /> Cluster
          </button>
          <button
            type="button"
            className={`vmtree-seg-btn ${mode === "owner" ? "active" : ""}`}
            onClick={() => changeMode("owner")}
            aria-pressed={mode === "owner"}
          >
            <User size={11} /> Owner
          </button>
        </div>

        <div className="row" style={{ gap: 4 }}>
          <button
            type="button"
            className={`vmtree-chip ${runningOnly ? "active" : ""}`}
            onClick={toggleRunningOnly}
            aria-pressed={runningOnly}
            title="Show only powered-on VMs"
          >
            <span className="dot ok" style={{ width: 6, height: 6 }} />
            On
          </button>
          <button
            type="button"
            className="vmtree-icon-btn"
            onClick={toggleAllGroups}
            aria-label={anyGroupOpen ? "Collapse all VM folders" : "Expand all VM folders"}
            title={anyGroupOpen ? "Collapse all folders" : "Expand all folders"}
          >
            {anyGroupOpen ? <ChevronsDownUp size={13} /> : <ChevronsUpDown size={13} />}
          </button>
        </div>
      </div>

      <div className="vmtree-list">
        {sections.map((sec) => {
          const sid = `${mode}:${sec.title}`;
          const secShut = q ? false : (collapsed[sid] ?? false);
          let shownDormantDivider = false;

          return (
            <div key={sid} className="vmtree-section">
              <button
                type="button"
                className="tree-item vmtree-top-hdr"
                onClick={() => saveCollapsed({ ...collapsed, [sid]: !(collapsed[sid] ?? false) })}
                aria-expanded={!secShut}
              >
                {secShut ? <ChevronRight size={13} /> : <ChevronDown size={13} />}
                {mode === "cluster" ? (
                  <Server size={13} style={{ color: "var(--accent-solid)", flexShrink: 0 }} />
                ) : (
                  <User size={13} style={{ color: "var(--accent-solid)", flexShrink: 0 }} />
                )}
                <span className="vmtree-label">{sec.title}</span>
                <span className="mono vmtree-count">
                  {sec.on}/{sec.total}
                </span>
              </button>

              {!secShut && (
                <div className="vmtree-groups">
                  {sec.groups.map((g, idx) => {
                    const gid = `${sid}|g:${g.group}`;
                    const def = defaultGroupCollapsed(g.group, g.items, g.on);
                    const gShut = q ? false : (collapsed[gid] ?? def);
                    const isDormant = g.on === 0 && !PINNED_GROUPS.includes(g.group);
                    const showDivider = isDormant && !shownDormantDivider && idx > 0;
                    if (isDormant) shownDormantDivider = true;

                    return (
                      <div key={gid}>
                        {showDivider && <div className="vmtree-divider">Dormant · 0 running</div>}
                        <button
                          type="button"
                          className={`tree-item vmtree-grp-hdr ${isDormant ? "dormant" : ""}`}
                          onClick={() => saveCollapsed({ ...collapsed, [gid]: !(collapsed[gid] ?? def) })}
                          aria-expanded={!gShut}
                        >
                          {gShut ? <ChevronRight size={12} /> : <ChevronDown size={12} />}
                          <GroupIcon group={g.group} open={!gShut} active={g.on > 0} />
                          <span className="vmtree-label">{g.group}</span>
                          <span className={`mono vmtree-count ${g.on > 0 ? "live" : ""}`}>
                            {g.on}/{g.items.length}
                          </span>
                        </button>

                        {!gShut && (
                          <div className="vmtree-items">
                            {g.items.map((v) => {
                              const isOn = v.power_state === "poweredOn";
                              const clusterLabel = mode === "owner" ? clusterByHost.get(v.host_id) : undefined;
                              return (
                                <button
                                  type="button"
                                  key={String(v.id)}
                                  className={`tree-item vmtree-vm ${props.selectedId === v.id ? "selected" : ""} ${!isOn ? "off" : ""}`}
                                  onClick={() => props.onSelect(v)}
                                  title={
                                    [
                                      String(v.name),
                                      v.ip_address ? `IP ${String(v.ip_address)}` : "",
                                      v.owner ? `Owner: ${String(v.owner)}` : "",
                                      v.managed_by ? `Managed by ${String(v.managed_by)}` : "",
                                      v.protected ? "Protected VM" : "",
                                    ]
                                      .filter(Boolean)
                                      .join(" · ") || undefined
                                  }
                                >
                                  <span
                                    className={`dot ${
                                      isOn ? "ok" : v.power_state === "suspended" ? "warn" : "off"
                                    }`}
                                  />
                                  <span className="vmtree-label">{String(v.name)}</span>
                                  {clusterLabel && (
                                    <span className="mono vmtree-subtag">{clusterLabel}</span>
                                  )}
                                  <span className="mono vmtree-vcpu">{String(v.vcpus)}c</span>
                                </button>
                              );
                            })}
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          );
        })}

        {sections.length === 0 && (
          <div className="tree-item" style={{ cursor: "default", color: "var(--fg-muted)", fontSize: 12 }}>
            {q ? `No VMs match “${query}”` : "No powered-on VMs"}
          </div>
        )}
      </div>
    </div>
  );
});
