import React, { Suspense, lazy, startTransition, useCallback, useDeferredValue, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  Archive,
  ArrowRightLeft,
  Bell,
  Bot,
  Crosshair,
  ChevronDown,
  ChevronRight,
  Copy,
  Cpu,
  Database,
  Download,
  HardDrive,
  Layers,
  LogOut,
  Monitor,
  Moon,
  Menu,
  Network,
  Package,
  Palette,
  PanelLeft,
  Play,
  Plus,
  Power,
  RefreshCw,
  RotateCcw,
  Search,
  Server,
  Settings2,
  Shield,
  Square,
  Sun,
  Terminal,
  Trash2,
  Upload,
  X,
} from "lucide-react";
import { LoginView } from "./components/LoginView";
import { DesktopClusterPill, DesktopWindowCaption, useDesktopState } from "./desktop/DesktopShellControls";
import { clearNativeSession, isNativeDesktop, launchNativeSsh, saveNativeSession, sendWindowAction } from "./desktop/desktopBridge";
import { prewarmConsole } from "./consoleTickets";
import { VmTree } from "./components/VmTree";
import { MigrationPlanView } from "./components/MigrationPlanView";
import { OrganizeBar } from "./components/OrganizeBar";
import { SnapshotTreePanel } from "./components/SnapshotTreePanel";
import { AssistantDrawer } from "./components/assistant/AssistantDrawer";
import {
  AppearancePopover,
  applyThreeSeedTheme,
  loadThreeSeedTheme,
  middleTruncate,
  PaneSplitter,
  RovingTooltipLayer,
  saveThreeSeedTheme,
  type ThreeSeedTheme,
} from "./components/WorkbenchPrimitives";
import { freeSpaceText, modShortcut, vmDatastoreText, vmDiskText, vmUsageText } from "./format";
import "./styles/assistant.css";

const loadConsolePanel = () => import("./components/ConsolePanel");
const loadMissionControl = () => import("./components/MissionControl");
const loadEditSettings = () => import("./components/EditSettingsPanel");
const loadAiAssistantPanel = () => import("./components/AiAssistantPanel");
const loadBrowserSetupCard = () => import("./components/BrowserSetupCard");
const loadSsoSecurityView = () => import("./components/SsoSecurityView");
const loadDrsHaSdnView = () => import("./components/DrsHaSdnView");
const loadResourcePoolsDrs = () => import("./components/ResourcePoolsDrsPanel");
const loadHostServicesView = () => import("./components/HostServicesView");
const loadEsxiHostManageView = () => import("./components/EsxiHostManageView");
const loadAiAutomationView = () => import("./components/AiAutomationView");
const loadDatastoreBrowserView = () => import("./components/DatastoreBrowserView");
const loadMonitoringPerfView = () => import("./components/MonitoringPerfView");
const loadScheduledTasksView = () => import("./components/ScheduledTasksView");
const loadTemplatesLibraryView = () => import("./components/TemplatesLibraryView");
const loadOvfBackupModal = () => import("./components/OvfBackupModal");
const loadMigrateVmModal = () => import("./components/MigrateVmModal");
const loadNewVmWizard = () => import("./components/TagsFoldersWizardPanel");
const loadHostHealthLogs = () => import("./components/HostHealthLogsPanel");
const loadWorkflowsView = () => import("./components/workflows");

const ConsolePanel = lazy(() => loadConsolePanel().then((m) => ({ default: m.ConsolePanel })));
const MissionControl = lazy(() => loadMissionControl().then((m) => ({ default: m.MissionControl })));
const EditSettingsPanel = lazy(() => loadEditSettings().then((m) => ({ default: m.EditSettingsPanel })));
const RegisterVmxModal = lazy(() => loadEditSettings().then((m) => ({ default: m.RegisterVmxModal })));
const AiAssistantPanel = lazy(() => loadAiAssistantPanel().then((m) => ({ default: m.AiAssistantPanel })));
const BrowserSetupCard = lazy(() => loadBrowserSetupCard().then((m) => ({ default: m.BrowserSetupCard })));
const SsoSecurityView = lazy(() => loadSsoSecurityView().then((m) => ({ default: m.SsoSecurityView })));
const DrsHaSdnView = lazy(() => loadDrsHaSdnView().then((m) => ({ default: m.DrsHaSdnView })));
const ResourcePoolsDrsPanel = lazy(() => loadResourcePoolsDrs().then((m) => ({ default: m.ResourcePoolsDrsPanel })));
const HostServicesView = lazy(() => loadHostServicesView().then((m) => ({ default: m.HostServicesView })));
const EsxiHostManageView = lazy(() => loadEsxiHostManageView().then((m) => ({ default: m.EsxiHostManageView })));
const AiAutomationView = lazy(() => loadAiAutomationView().then((m) => ({ default: m.AiAutomationView })));
const DatastoreBrowserView = lazy(() => loadDatastoreBrowserView().then((m) => ({ default: m.DatastoreBrowserView })));
const MonitoringPerfView = lazy(() => loadMonitoringPerfView().then((m) => ({ default: m.MonitoringPerfView })));
const ScheduledTasksView = lazy(() => loadScheduledTasksView().then((m) => ({ default: m.ScheduledTasksView })));
const TemplatesLibraryView = lazy(() => loadTemplatesLibraryView().then((m) => ({ default: m.TemplatesLibraryView })));
const OvfBackupModal = lazy(() => loadOvfBackupModal().then((m) => ({ default: m.OvfBackupModal })));
const MigrateVmModal = lazy(() => loadMigrateVmModal().then((m) => ({ default: m.MigrateVmModal })));
const FaultTolerancePanel = lazy(() => loadMigrateVmModal().then((m) => ({ default: m.FaultTolerancePanel })));
const NewVmWizardModal = lazy(() => loadNewVmWizard().then((m) => ({ default: m.NewVmWizardModal })));
const VmLogExportModal = lazy(() => loadHostHealthLogs().then((m) => ({ default: m.VmLogExportModal })));
const VmMetadataPanel = lazy(() => loadNewVmWizard().then((m) => ({ default: m.VmMetadataPanel })));
const WorkflowsView = lazy(() => loadWorkflowsView().then((m) => ({ default: m.WorkflowsView })));
const GuestExecQuickRun = lazy(() => import("./components/workflows/guest-exec").then((m) => ({ default: m.GuestExecQuickRun })));

const VALID_TABS: Record<string, Tab> = {
  fleet: "fleet",
  "mission-control": "mission-control",
  console: "console",
  storage: "storage",
  monitoring: "monitoring",
  "drs-sdn": "drs-sdn",
  "host-services": "host-services",
  "ai-mcp": "ai-mcp",
  content: "content",
  sso: "sso",
  services: "services",
  workflows: "workflows",
};

function preloadTabChunk(t: Tab): void {
  switch (t) {
    case "mission-control":
      void loadMissionControl();
      break;
    case "console":
      void loadConsolePanel();
      break;
    case "storage":
      void loadDatastoreBrowserView();
      break;
    case "monitoring":
      void loadMonitoringPerfView();
      void loadScheduledTasksView();
      break;
    case "drs-sdn":
      void loadDrsHaSdnView();
      void loadResourcePoolsDrs();
      break;
    case "host-services":
      void loadEsxiHostManageView();
      void loadHostServicesView();
      break;
    case "ai-mcp":
      void loadAiAssistantPanel();
      void loadBrowserSetupCard();
      void loadAiAutomationView();
      break;
    case "content":
      void loadTemplatesLibraryView();
      break;
    case "sso":
      void loadSsoSecurityView();
      break;
    case "workflows":
      void loadWorkflowsView();
      break;
    default:
      break;
  }
}
type Tab = "fleet" | "mission-control" | "console" | "storage" | "monitoring" | "drs-sdn" | "host-services" | "ai-mcp" | "content" | "sso" | "services" | "workflows";

/** Views with their own button in the phone tab bar; every other view lives under More. */
/** Workspace sections behind More on phones. */
const MORE_SECTIONS: ReadonlyArray<readonly [Tab, string]> = [
  ["storage", "Storage & Net"],
  ["drs-sdn", "DRS / HA / SDN"],
  ["host-services", "Host Services"],
  ["ai-mcp", "AI & MCP"],
  ["content", "Library"],
  ["sso", "SSO & PKI"],
  ["services", "vMon Health"],
  ["workflows", "Workflows"],
];
const MOBILE_TABS: ReadonlySet<Tab> = new Set<Tab>(["fleet", "mission-control", "console", "monitoring"]);
/** Views that act on the VM picked in the sidebar. */
const PICKS_VM: ReadonlySet<Tab> = new Set<Tab>(["fleet", "console"]);

interface Inventory {
  summary: Record<string, number>;
  datacenters: Array<Record<string, unknown>>;
  clusters: Array<Record<string, unknown>>;
  hosts: Array<Record<string, unknown>>;
  datastores: Array<Record<string, unknown>>;
  networks: Array<Record<string, unknown>>;
  vms: Array<Record<string, unknown>>;
  content_items: Array<Record<string, unknown>>;
  sample_exercise?: { vm_id: string; baseline: string };
}

async function submitEsxiMigration(
  url: string,
  body: Record<string, unknown>,
  headers: Record<string, string> | undefined,
  dryRun: boolean,
  vmLabel: string,
  refreshAll: () => Promise<void>,
  notify: (msg: string) => void,
): Promise<Record<string, unknown> | null> {
  if (!headers) return null;
  const res = await fetch(url, { method: "POST", headers, body: JSON.stringify(body) });
  const data = (await res.json()) as Record<string, unknown>;
  if (!res.ok) {
    notify(`Error: ${String(data.detail || res.statusText)}`);
    return null;
  }
  if (!dryRun) await refreshAll();
  notify(dryRun ? `Generated ESXi -> KVM migration plan for ${vmLabel}` : `Executed ESXi -> KVM migration for ${vmLabel}`);
  return data;
}

export function App() {
  const [token, setToken] = useState<string | null>(() => sessionStorage.getItem("opensphere_token"));
  const [user, setUser] = useState<Record<string, unknown> | null>(() => {
    const raw = sessionStorage.getItem("opensphere_user");
    return raw ? JSON.parse(raw) : null;
  });
  const canUseMissionControl = user?.role === "Administrator" || user?.role === "Operator";
  const [themeSeed, setThemeSeed] = useState<ThreeSeedTheme>(loadThreeSeedTheme);
  const theme: "dark" | "light" = themeSeed.surface === "daylight" ? "light" : "dark";
  const setTheme = useCallback((next: "dark" | "light") => {
    setThemeSeed((prev) => {
      const updated: ThreeSeedTheme = { ...prev, surface: next === "light" ? "daylight" : "obsidian" };
      saveThreeSeedTheme(updated);
      return updated;
    });
  }, []);
  const [appearanceOpen, setAppearanceOpen] = useState(false);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [desktopState, setDesktopState] = useDesktopState();
  const [navMoreOpen, setNavMoreOpen] = useState(false);
  const [quickProvisionOpen, setQuickProvisionOpen] = useState(false);
  const [mobileFleetPane, setMobileFleetPane] = useState<"detail" | "list">("detail");
  const [mobileMoreOpen, setMobileMoreOpen] = useState(false);
  const [chordPending, setChordPending] = useState(false);
  const chordTimerRef = useRef<number | null>(null);
  const bodyGridRef = useRef<HTMLDivElement | null>(null);
  const mainPaneRef = useRef<HTMLElement | null>(null);
  const [tab, setTabState] = useState<Tab>(() => {
    const p = new URLSearchParams(window.location.search).get("tab") ?? "";
    return VALID_TABS[p] ?? "fleet";
  });
  const currentMoreSection = MORE_SECTIONS.find(([id]) => id === tab)?.[1];
  const setTab = useCallback((next: Tab) => {
    preloadTabChunk(next);
    setMobileFleetPane("detail");
    startTransition(() => setTabState(next));
  }, []);
  const [vmFilter, setVmFilter] = useState("");
  const [assistantAsk, setAssistantAsk] = useState<{ id: number; text: string } | null>(null);
  const [assistOpen, setAssistOpen] = useState(false);
  const [vmMenuOpen, setVmMenuOpen] = useState(false);
  const [inv, setInv] = useState<Inventory | null>(null);
  const [selectedVmId, setSelectedVmId] = useState<string>(() => new URLSearchParams(window.location.search).get("vm") ?? "");
  const [vmDetail, setVmDetail] = useState<Record<string, unknown> | null>(null);
  const [services, setServices] = useState<Array<Record<string, unknown>>>([]);
  const [tasks, setTasks] = useState<Array<Record<string, unknown>>>([]);
  const [toast, setToast] = useState<{ text: string; failed: boolean } | null>(null);
  const toastTimer = useRef<number | undefined>(undefined);
  const [newVmName, setNewVmName] = useState("");
  const [newVmHostId, setNewVmHostId] = useState("");
  const [newVmDatastoreId, setNewVmDatastoreId] = useState("");
  const [newVmNetworkId, setNewVmNetworkId] = useState("");
  const [editOpen, setEditOpen] = useState(false);
  const [showTasks, setShowTasks] = useState(false);
  const [cmdOpen, setCmdOpen] = useState(false);
  const [cmdQuery, setCmdQuery] = useState("");
  const [cmdIndex, setCmdIndex] = useState(0);
  const cmdReturnFocusRef = useRef<HTMLElement | null>(null);
  const [ovfImportOpen, setOvfImportOpen] = useState(false);
  const [registerVmxOpen, setRegisterVmxOpen] = useState(false);
  const [migrateModalOpen, setMigrateModalOpen] = useState(false);
  const [wizardOpen, setWizardOpen] = useState(false);
  const [vmLogModalOpen, setVmLogModalOpen] = useState(false);
  const [sidebarNetsOpen, setSidebarNetsOpen] = useState(false);
  // Host Enrollment Drawer State
  const [enrollOpen, setEnrollOpen] = useState(false);
  const [hostName, setHostName] = useState("");
  const [hostAddress, setHostAddress] = useState("");
  const [hostFingerprint, setHostFingerprint] = useState("");
  const [hostDriver, setHostDriver] = useState<"simulator" | "hostd" | "kvm-ssh" | "hyperv" | "esxi-bridge" | "proxmox">("hostd");
  const [hostClusterId, setHostClusterId] = useState("cls-prod");
  const [hostCores, setHostCores] = useState("32");
  const [hostMemGb, setHostMemGb] = useState("128");

  // ESXi -> KVM Migration Planner / Trigger Drawer State
  const [esxiMigOpen, setEsxiMigOpen] = useState(false);
  const [esxiSourceHostId, setEsxiSourceHostId] = useState("");
  const [kvmTargetHostId, setKvmTargetHostId] = useState("");
  const [migVmName, setMigVmName] = useState("legacy-esxi-app-01");
  const [migDryRun, setMigDryRun] = useState(true);
  const [migResult, setMigResult] = useState<Record<string, unknown> | null>(null);
  const [migBusy, setMigBusy] = useState(false);

  useLayoutEffect(() => {
    applyThreeSeedTheme(themeSeed);
  }, [themeSeed]);

  useEffect(() => {
    const grid = bodyGridRef.current;
    if (!grid) return;
    try {
      const sw = Number(localStorage.getItem("opensphere.sidebar.w"));
      const aw = Number(localStorage.getItem("opensphere.assist.w"));
      if (sw >= 200 && sw <= 460) grid.style.setProperty("--sidebar-w", `${sw}px`);
      if (aw >= 340 && aw <= 680) grid.style.setProperty("--assist-w", `${aw}px`);
    } catch {
      /* ignore */
    }
  }, [token]);

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    if (tab === "fleet") params.delete("tab");
    else params.set("tab", tab);
    if (selectedVmId) params.set("vm", selectedVmId);
    else params.delete("vm");
    const qs = params.toString();
    const nextUrl = `${window.location.pathname}${qs ? `?${qs}` : ""}${window.location.hash}`;
    if (nextUrl !== `${window.location.pathname}${window.location.search}${window.location.hash}`) {
      window.history.replaceState(null, "", nextUrl);
    }
  }, [tab, selectedVmId]);

  const closeCmdPalette = useCallback(() => {
    setCmdOpen(false);
    const prev = cmdReturnFocusRef.current;
    cmdReturnFocusRef.current = null;
    if (prev && typeof prev.focus === "function") {
      setTimeout(() => prev.focus(), 0);
    }
  }, []);

  // Global shortcuts: ⌘K palette, ⌘J assistant, [ sidebar, G-then-<key> chords (0ms on Escape per 05-motion.md)
  useEffect(() => {
    const CHORD_TABS: Record<string, Tab> = {
      f: "fleet",
      ...(canUseMissionControl ? { m: "mission-control" as const } : {}),
      c: "console",
      s: "storage",
      e: "monitoring",
      d: "drs-sdn",
      h: "host-services",
      a: "ai-mcp",
      l: "content",
      k: "sso",
      v: "services",
      w: "workflows",
    };
    const clearChord = () => {
      if (chordTimerRef.current !== null) {
        window.clearTimeout(chordTimerRef.current);
        chordTimerRef.current = null;
      }
      setChordPending(false);
    };
    const onKey = (e: KeyboardEvent) => {
      const active = document.activeElement as HTMLElement | null;
      const inEditable = Boolean(
        active &&
          (active.tagName === "INPUT" ||
            active.tagName === "TEXTAREA" ||
            active.tagName === "SELECT" ||
            active.isContentEditable ||
            active.classList.contains("os-console-canvas")),
      );

      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        clearChord();
        setCmdOpen((o) => {
          if (!o) cmdReturnFocusRef.current = document.activeElement as HTMLElement | null;
          return !o;
        });
        setCmdQuery("");
        setCmdIndex(0);
      } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "j") {
        e.preventDefault();
        clearChord();
        setAssistOpen((o) => !o);
      } else if (e.key === "Escape") {
        clearChord();
        closeCmdPalette();
        setVmMenuOpen(false);
        setAppearanceOpen(false);
        setNavMoreOpen(false);
        setMobileMoreOpen(false);
        setEnrollOpen(false);
        setEsxiMigOpen(false);
        setOvfImportOpen(false);
        setRegisterVmxOpen(false);
        setMigrateModalOpen(false);
        setWizardOpen(false);
        setVmLogModalOpen(false);
      } else if (!inEditable && !e.ctrlKey && !e.metaKey && !e.altKey) {
        const k = e.key.toLowerCase();
        if (chordPending && CHORD_TABS[k]) {
          e.preventDefault();
          clearChord();
          setTab(CHORD_TABS[k]);
        } else if (k === "g" && !chordPending) {
          setChordPending(true);
          chordTimerRef.current = window.setTimeout(clearChord, 1200);
        } else if (e.key === "[") {
          e.preventDefault();
          clearChord();
          setSidebarCollapsed((c) => !c);
        } else if (chordPending) {
          clearChord();
        }
      }
    };
    window.addEventListener("keydown", onKey);
    return () => {
      clearChord();
      window.removeEventListener("keydown", onKey);
    };
  }, [canUseMissionControl, closeCmdPalette, chordPending, setTab]);

  const headers = useMemo(
    () => (token ? { Authorization: `Bearer ${token}`, "Content-Type": "application/json" } : undefined),
    [token],
  );
  const selectedVmIdRef = useRef(selectedVmId);
  selectedVmIdRef.current = selectedVmId;
  const refreshInFlightRef = useRef<Promise<void> | null>(null);
  const refreshQueuedRef = useRef(false);

  const logout = useCallback(() => {
    void clearNativeSession();
    sessionStorage.removeItem("opensphere_token");
    sessionStorage.removeItem("opensphere_user");
    setToken(null);
    setUser(null);
    window.dispatchEvent(new CustomEvent("opensphere:session"));
  }, []);

  const refreshAll = useCallback(async () => {
    if (!token || !headers) return;
    if (refreshInFlightRef.current) {
      refreshQueuedRef.current = true;
      return refreshInFlightRef.current;
    }
    const run = (async () => {
      const knownVmId = selectedVmIdRef.current;
      const vmPromise = knownVmId ? fetch(`/api/v1/vms/${encodeURIComponent(knownVmId)}`, { headers }) : null;
      const [invRes, svcRes, taskRes, preVmRes] = await Promise.all([
        fetch("/api/v1/inventory", { headers }),
        fetch("/api/v1/services", { headers }),
        fetch("/api/v1/tasks", { headers }),
        vmPromise,
      ]);
      if (invRes.status === 401) {
        logout();
        return;
      }
      const [invData, svcData, taskData, preVmData] = await Promise.all([
        invRes.json() as Promise<Inventory>,
        svcRes.json() as Promise<{ items?: Array<Record<string, unknown>> }>,
        taskRes.json() as Promise<{ items?: Array<Record<string, unknown>> }>,
        preVmRes && preVmRes.ok ? (preVmRes.json() as Promise<Record<string, unknown>>) : Promise.resolve(null),
      ]);
      setInv(invData);
      setServices(svcData.items || []);
      setTasks(taskData.items || []);
      if (preVmData) {
        setVmDetail(preVmData);
      } else if (!knownVmId) {
        const fallbackVmId = String(
          (invData.vms || []).find((v) => v.group === "Protected infrastructure" || v.group === "Management portal")?.id ??
            invData.vms?.[0]?.id ??
            "",
        );
        if (fallbackVmId) {
          const vmRes = await fetch(`/api/v1/vms/${encodeURIComponent(fallbackVmId)}`, { headers });
          if (vmRes.ok) setVmDetail((await vmRes.json()) as Record<string, unknown>);
        }
      }
    })();
    refreshInFlightRef.current = run;
    try {
      await run;
    } finally {
      refreshInFlightRef.current = null;
      if (refreshQueuedRef.current) {
        refreshQueuedRef.current = false;
        void refreshAll();
      }
    }
  }, [token, headers, logout]);

  // Dedicated lightweight detail fetch when the selected VM changes (no WS reconnect or full inventory reload).
  useEffect(() => {
    if (!token || !headers || !selectedVmId) return;
    const ac = new AbortController();
    fetch(`/api/v1/vms/${encodeURIComponent(selectedVmId)}`, { headers, signal: ac.signal })
      .then((r) => (r.ok ? r.json() : null))
      .then((d) => {
        if (d && !ac.signal.aborted) setVmDetail(d as Record<string, unknown>);
      })
      .catch(() => undefined);
    return () => ac.abort();
  }, [token, headers, selectedVmId]);

  // Single persistent WebSocket + visibility-gated background revalidation (SWR dedup/visibility semantics).
  useEffect(() => {
    if (!token) return;
    void refreshAll();
    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    const ws = new WebSocket(`${proto}//${window.location.host}/ws/events?token=${encodeURIComponent(token)}`);
    let wsDebounce: number | undefined;
    ws.onmessage = (ev) => {
      try {
        const msg = JSON.parse(String(ev.data)) as { type?: string; powered_on?: number };
        if (msg.type === "connected") return;
        if (msg.type === "telemetry.tick" && (!msg.powered_on || document.visibilityState === "hidden")) return;
      } catch {
        /* proceed with coalesced refresh */
      }
      if (wsDebounce) return;
      wsDebounce = window.setTimeout(() => {
        wsDebounce = undefined;
        if (document.visibilityState !== "hidden") void refreshAll();
      }, 200);
    };
    const timer = setInterval(() => {
      if (document.visibilityState !== "hidden") void refreshAll();
    }, 10_000);
    const onVis = () => {
      if (document.visibilityState === "visible") void refreshAll();
    };
    document.addEventListener("visibilitychange", onVis);
    return () => {
      clearTimeout(wsDebounce);
      ws.close();
      clearInterval(timer);
      document.removeEventListener("visibilitychange", onVis);
    };
  }, [token, refreshAll]);

  function notify(text: string) {
    const failed = /^(Error|Failed)\b/.test(text);
    setToast({ text, failed });
    window.clearTimeout(toastTimer.current);
    toastTimer.current = window.setTimeout(() => setToast(null), failed ? 10_000 : 4000);
  }

  async function apiPost(path: string, body: Record<string, unknown> = {}, method = "POST") {
    if (!headers) return null;
    const res = await fetch(path, { method, headers, body: method === "DELETE" ? undefined : JSON.stringify(body) });
    const data = await res.json();
    if (!res.ok) {
      notify(`Error: ${data.detail || res.statusText}`);
      return null;
    }
    await refreshAll();
    return data;
  }

  async function downloadOvf(vmId: string, vmName: string) {
    if (!headers) return;
    const res = await fetch(`/api/v1/vms/${encodeURIComponent(vmId)}/ovf`, { headers });
    if (!res.ok) return;
    const xml = await res.text();
    const blob = new Blob([xml], { type: "application/xml" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `${vmName}.ovf`;
    a.click();
    notify(`Exported ${vmName}.ovf`);
  }

  async function downloadOva(vmId: string, vmName: string) {
    if (!headers) return;
    const res = await fetch(`/api/v1/vms/${encodeURIComponent(vmId)}/ova`, { headers });
    if (!res.ok) {
      notify("Failed to download .OVA archive");
      return;
    }
    const buf = await res.arrayBuffer();
    const blob = new Blob([buf], { type: "application/x-tar" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `${vmName}.ova`;
    a.click();
    notify(`Downloaded ${vmName}.ova (${buf.byteLength} bytes USTAR tar)`);
  }

  function openEnroll(driver: typeof hostDriver, clusterId?: string) {
    setHostDriver(driver);
    const wanted = clusterId || hostClusterId;
    setHostClusterId(String((inv?.clusters.find((c) => c.id === wanted) ?? inv?.clusters[0])?.id ?? ""));
    setHostName("");
    setHostAddress("");
    setHostFingerprint("");
    setEnrollOpen(true);
  }

  async function submitHostEnroll(e: React.FormEvent) {
    e.preventDefault();
    const res = await apiPost("/api/v1/hosts", {
      cluster_id: hostClusterId || inv?.clusters[0]?.id || "cls-prod",
      name: hostName.trim(),
      address: hostAddress.trim(),
      driver: hostDriver,
      cpu_cores: Number(hostCores) || 32,
      memory_mb: (Number(hostMemGb) || 128) * 1024,
      tls_fingerprint: hostDriver === "esxi-bridge" && hostFingerprint.trim() ? hostFingerprint.trim() : undefined,
    });
    if (res) {
      notify(`Enrolled ${res.name} (${res.driver})`);
      setEnrollOpen(false);
    }
  }

  function openEsxiMigration() {
    const esxiHosts = (inv?.hosts || []).filter((h) => h.driver === "esxi-bridge");
    const kvmHosts = (inv?.hosts || []).filter((h) => h.driver === "kvm-ssh");
    setEsxiSourceHostId(String(esxiHosts[0]?.id || inv?.hosts[0]?.id || ""));
    setKvmTargetHostId(String(kvmHosts[0]?.id || inv?.hosts[1]?.id || inv?.hosts[0]?.id || ""));
    setMigResult(null);
    setEsxiMigOpen(true);
  }

  async function runEsxiMigration(e: React.FormEvent) {
    e.preventDefault();
    if (!esxiSourceHostId || !kvmTargetHostId) return notify("Select both source ESXi host and target KVM host.");
    setMigResult(null);
    setMigBusy(true);
    const body = { esxi_host_id: esxiSourceHostId, target_kvm_host_id: kvmTargetHostId, vm_name: migVmName.trim() || "migrated-esxi-vm", dry_run: migDryRun };
    const res = await submitEsxiMigration(`/api/v1/hosts/${encodeURIComponent(esxiSourceHostId)}/migrate-from-esxi`, body, headers, migDryRun, migVmName, refreshAll, notify).finally(() => setMigBusy(false));
    if (res) setMigResult(res);
  }


  const hostById = useMemo(() => new Map((inv?.hosts || []).map((h) => [String(h.id), h])), [inv?.hosts]);
  const vmById = useMemo(() => new Map((inv?.vms || []).map((v) => [String(v.id), v])), [inv?.vms]);

  const selectedVm =
    (selectedVmId ? vmById.get(selectedVmId) : undefined) ||
    (inv?.vms || []).find((v) => v.group === "Protected infrastructure" || v.group === "Management portal") ||
    inv?.vms[0];
  const sampleExercise = inv?.sample_exercise;
  const practiceVm = sampleExercise && vmById.get(sampleExercise.vm_id);
  const selectedHost = selectedVm ? hostById.get(String(selectedVm.host_id)) : undefined;
  const selectedHostDriver = selectedHost?.driver;
  const canExportDisks = selectedHostDriver === undefined || selectedHostDriver === "simulator" || selectedHostDriver === "esxi-bridge";
  const provisionHostId = hostById.has(newVmHostId) ? newVmHostId : String(inv?.hosts[0]?.id ?? "");
  const selectedVmDatastore = selectedVm ? vmDatastoreText(selectedVm, inv?.datastores ?? []) : null;
  const hostScopedDatastores = (inv?.datastores || []).filter((ds) => {
    const dsHost = ds.host_id ? String(ds.host_id) : "";
    return !dsHost || dsHost === provisionHostId;
  });
  const provisionDatastores = hostScopedDatastores.length > 0 ? hostScopedDatastores : inv?.datastores || [];
  const provisionDatastoreId = provisionDatastores.some((d) => String(d.id) === newVmDatastoreId)
    ? newVmDatastoreId
    : String(provisionDatastores[0]?.id ?? "");
  const hostScopedNetworks = (inv?.networks || []).filter((net) => {
    const netHost = net.host_id ? String(net.host_id) : "";
    return !netHost || netHost === provisionHostId;
  });
  const provisionNetworks = hostScopedNetworks.length > 0 ? hostScopedNetworks : inv?.networks || [];
  const provisionNetworkId = provisionNetworks.some((n) => String(n.id) === newVmNetworkId)
    ? newVmNetworkId
    : String(provisionNetworks[0]?.id ?? "");
  const assistantContext = useMemo(
    () => [
      { description: "Current console tab", value: tab },
      ...(selectedVm
        ? [
            {
              description: "Selected VM",
              value: JSON.stringify({
                id: selectedVm.id,
                name: selectedVm.name,
                power_state: selectedVm.power_state,
                guest_os: selectedVm.guest_os,
                host: selectedHost?.name,
                group: selectedVm.group,
                owner: selectedVm.owner,
                vcpus: selectedVm.vcpus,
                memory_mb: selectedVm.memory_mb,
              }),
            },
          ]
        : []),
      ...(vmFilter ? [{ description: "Sidebar filter", value: vmFilter }] : []),
      {
        description: "Fleet summary",
        value: `${inv?.summary.vms_total ?? 0} VMs, ${inv?.summary.vms_powered_on ?? 0} on; hosts: ${(inv?.hosts || [])
          .map((h) => `${String(h.name)} (${String(h.driver)})`)
          .join(", ")}`,
      },
    ],
    [tab, selectedVm, selectedHost, vmFilter, inv?.summary, inv?.hosts],
  );
  const snapshots = (vmDetail?.snapshots as Array<Record<string, unknown>> | undefined) || [];
  const deferredCmdQuery = useDeferredValue(cmdQuery.trim().toLowerCase());
  const cmdItems = useMemo(() => {
    const navItems: Array<{ key: string; label: string; meta: string; run: () => void }> = [
      { key: "tab:fleet", label: "Go to Fleet Inventory", meta: "Tab", run: () => setTab("fleet") },
      ...(canUseMissionControl ? [{ key: "tab:mission-control", label: "Go to Mission Control", meta: "Tab", run: () => setTab("mission-control") }] : []),
      { key: "tab:console", label: "Go to Live RFB Console", meta: "Tab", run: () => setTab("console") },
      { key: "tab:storage", label: "Go to Storage & Networks", meta: "Tab", run: () => setTab("storage") },
      { key: "tab:monitoring", label: "Go to Events & Performance", meta: "Tab", run: () => setTab("monitoring") },
      { key: "tab:drs-sdn", label: "Go to DRS / HA / SDN", meta: "Tab", run: () => setTab("drs-sdn") },
      { key: "tab:host-services", label: "Go to Host Services", meta: "Tab", run: () => setTab("host-services") },
      { key: "tab:ai-mcp", label: "Go to AI & MCP Gateway", meta: "Tab", run: () => setTab("ai-mcp") },
      { key: "tab:content", label: "Go to Content Library", meta: "Tab", run: () => setTab("content") },
      { key: "tab:sso", label: "Go to SSO & PKI", meta: "Tab", run: () => setTab("sso") },
      { key: "act:wizard", label: "Open New VM Wizard", meta: "Action", run: () => setWizardOpen(true) },
    ];
    const filteredNav = deferredCmdQuery ? navItems.filter((n) => n.label.toLowerCase().includes(deferredCmdQuery)) : navItems.slice(0, 4);
    const matchedVms = (inv?.vms || [])
      .filter((v) =>
        !deferredCmdQuery
          ? v.power_state === "poweredOn"
          : [v.name, v.group, v.owner, v.ip_address].some((f) => String(f ?? "").toLowerCase().includes(deferredCmdQuery)),
      )
      .slice(0, 7)
      .map((v) => ({
        key: `vm:${String(v.id)}`,
        label: `Open VM: ${String(v.name)}`,
        meta: `${String(v.power_state)}${v.ip_address ? ` · ${String(v.ip_address)}` : ""}`,
        run: () => {
          setSelectedVmId(String(v.id));
          setTab("fleet");
        },
      }));
    return [...matchedVms, ...filteredNav].slice(0, 9);
  }, [inv?.vms, canUseMissionControl, deferredCmdQuery, setTab]);
  if (!token || !user) {
    return (
      <LoginView
        onAuthenticated={(tok, u) => {
          sessionStorage.setItem("opensphere_token", tok);
          sessionStorage.setItem("opensphere_user", JSON.stringify(u));
          void saveNativeSession(tok, u);
          setToken(tok);
          setUser(u);
          window.dispatchEvent(new CustomEvent("opensphere:session"));
        }}
      />
    );
  }
  return (
    <div className="shell">
      <header
        className="topbar"
        onMouseDown={(e) => {
          if (isNativeDesktop() && e.button === 0 && e.target === e.currentTarget) {
            void sendWindowAction("startDrag");
          }
        }}
        onDoubleClick={(e) => {
          if (isNativeDesktop() && e.target === e.currentTarget) {
            void sendWindowAction("toggleMaximize");
          }
        }}
      >
        <div className="row">
          <button
            type="button"
            className="btn desktop-only"
            style={{ padding: "5px 6px" }}
            aria-label={sidebarCollapsed ? "Expand inventory sidebar" : "Collapse inventory sidebar"}
            data-tooltip={sidebarCollapsed ? "Expand sidebar" : "Collapse sidebar"}
            data-shortcut="["
            onClick={() => setSidebarCollapsed((c) => !c)}
          >
            <PanelLeft size={14} aria-hidden="true" style={{ opacity: sidebarCollapsed ? 0.55 : 1 }} />
          </button>
          <div className="brand">
            <div className="brand-mark" aria-hidden="true">
              <svg aria-hidden="true" width="22" height="22" viewBox="0 0 48 48">
                <rect width="48" height="48" rx="3" fill="#0e1419" stroke="#22303c" strokeWidth="1.5" />
                <path fill="var(--brand-accent)" d="M10.63 17.2A15 15 0 0 1 37.37 17.2ZM9.44 20.4H23.3L20.5 27.6H9.44A15 15 0 0 1 9.44 20.4ZM26.9 20.4H38.56A15 15 0 0 1 38.56 27.6H24.1ZM37.37 30.8A15 15 0 0 1 10.63 30.8Z" />
              </svg>
            </div>
            <span>OpenSphere</span>
          </div>
          <DesktopClusterPill
            state={desktopState}
            onStateChange={setDesktopState}
            notify={notify}
            onClusterSwitched={(saved) => {
              if (saved) {
                sessionStorage.setItem("opensphere_token", saved.access_token);
                sessionStorage.setItem("opensphere_user", JSON.stringify(saved.user));
                setToken(saved.access_token);
                setUser(saved.user);
                void refreshAll();
              } else {
                sessionStorage.removeItem("opensphere_token");
                sessionStorage.removeItem("opensphere_user");
                setToken(null);
                setUser(null);
              }
            }}
          />
          <nav className="nav-tabs" aria-label="Workspace sections">
            <button className={`nav-tab ${tab === "fleet" ? "active" : ""}`} data-tooltip="Fleet inventory" data-shortcut="G F" onClick={() => setTab("fleet")}><Server size={14} aria-hidden="true" /> Fleet</button>
            {canUseMissionControl && (
              <button type="button" className={tab === "mission-control" ? "nav-tab active" : "nav-tab"} aria-current={tab === "mission-control" ? "page" : undefined} data-tooltip="Fleet Operator Mission Control" data-shortcut="G M" onPointerEnter={() => preloadTabChunk("mission-control")} onFocus={() => preloadTabChunk("mission-control")} onClick={() => setTab("mission-control")}>
                <Crosshair size={14} aria-hidden="true" /> Mission Control
              </button>
            )}
            <button
              className={`nav-tab ${tab === "console" ? "active" : ""}`}
              data-tooltip="Live RFB 3.8 guest console"
              data-shortcut="G C"
              onPointerEnter={() => {
                preloadTabChunk("console");
                if (tab !== "mission-control" && selectedVm?.power_state === "poweredOn" && token) prewarmConsole(String(selectedVm.id), token);
              }}
              onFocus={() => preloadTabChunk("console")}
              onClick={() => setTab("console")}
            >
              <Terminal size={14} aria-hidden="true" /> Console
            </button>
            <button className={`nav-tab ${tab === "storage" ? "active" : ""}`} data-tooltip="Datastores & networks" data-shortcut="G S" onPointerEnter={() => preloadTabChunk("storage")} onFocus={() => preloadTabChunk("storage")} onClick={() => setTab("storage")}><Database size={14} aria-hidden="true" /> Storage &amp; Net</button>
            <button className={`nav-tab ${tab === "monitoring" ? "active" : ""}`} data-tooltip="Events, alarms & performance" data-shortcut="G E" onPointerEnter={() => preloadTabChunk("monitoring")} onFocus={() => preloadTabChunk("monitoring")} onClick={() => setTab("monitoring")}><Bell size={14} aria-hidden="true" /> Events &amp; Perf</button>
            <button className={`nav-tab ${tab === "drs-sdn" ? "active" : ""}`} data-tooltip="OpenDRS, HA & OpenSDN DFW" data-shortcut="G D" onPointerEnter={() => preloadTabChunk("drs-sdn")} onFocus={() => preloadTabChunk("drs-sdn")} onClick={() => setTab("drs-sdn")}><Cpu size={14} aria-hidden="true" /> DRS / HA / SDN</button>
            <button className={`nav-tab ${tab === "host-services" ? "active" : ""}`} data-tooltip="ESXi & bare-metal hostd services" data-shortcut="G H" onPointerEnter={() => preloadTabChunk("host-services")} onFocus={() => preloadTabChunk("host-services")} onClick={() => setTab("host-services")}><HardDrive size={14} aria-hidden="true" /> Host Services</button>
            <button className={`nav-tab ${tab === "ai-mcp" ? "active" : ""}`} data-tooltip="AI providers, MCP & A2A" data-shortcut="G A" onPointerEnter={() => preloadTabChunk("ai-mcp")} onFocus={() => preloadTabChunk("ai-mcp")} onClick={() => setTab("ai-mcp")}><Bot size={14} aria-hidden="true" /> AI &amp; MCP</button>
          </nav>
          <div className="action-menu-wrap nav-more">
            <button
              type="button"
              className={`nav-tab ${tab === "content" || tab === "sso" || tab === "services" || tab === "workflows" ? "active" : ""}`}
              aria-expanded={navMoreOpen}
              onClick={() => setNavMoreOpen((v) => !v)}
            >
              {tab === "content" ? "Library" : tab === "sso" ? "SSO & PKI" : tab === "services" ? "vMon" : tab === "workflows" ? "Workflows" : "More"} <ChevronDown size={12} aria-hidden="true" />
            </button>
            {navMoreOpen && (
              <div className="action-popover" role="menu" aria-label="More workspace sections" style={{ left: 0, right: "auto", transformOrigin: "top left" }} onMouseLeave={() => setNavMoreOpen(false)}>
                <button type="button" className="action-item" onPointerEnter={() => preloadTabChunk("content")} onClick={() => { setNavMoreOpen(false); setTab("content"); }}>
                  <Layers size={13} aria-hidden="true" /> Library <span className="kbd-hint" style={{ marginLeft: "auto" }}>G L</span>
                </button>
                <button type="button" className="action-item" onPointerEnter={() => preloadTabChunk("sso")} onClick={() => { setNavMoreOpen(false); setTab("sso"); }}>
                  <Shield size={13} aria-hidden="true" /> SSO &amp; PKI <span className="kbd-hint" style={{ marginLeft: "auto" }}>G K</span>
                </button>
                <button type="button" className="action-item" onClick={() => { setNavMoreOpen(false); setTab("services"); }}>
                  <Activity size={13} aria-hidden="true" /> vMon Health <span className="kbd-hint" style={{ marginLeft: "auto" }}>G V</span>
                </button>
                <button type="button" className="action-item" onPointerEnter={() => preloadTabChunk("workflows")} onClick={() => { setNavMoreOpen(false); setTab("workflows"); }}>
                  <ArrowRightLeft size={13} aria-hidden="true" /> Workflows <span className="kbd-hint" style={{ marginLeft: "auto" }}>G W</span>
                </button>
              </div>
            )}
          </div>
        </div>

        <div className="row">
          <button
            type="button"
            className="btn"
            style={{ fontSize: 12 }}
            aria-label="Search infrastructure"
            data-tooltip="Command palette"
            data-shortcut={modShortcut("K")}
            onClick={(e) => {
              cmdReturnFocusRef.current = e.currentTarget;
              setCmdIndex(0);
              setCmdOpen(true);
            }}
          >
            <Search size={12} aria-hidden="true" /> <span className="desktop-only">Search</span> <span className="kbd-hint desktop-only">{modShortcut("K")}</span>
          </button>
          <button
            type="button"
            className={`btn desktop-only ${assistOpen ? "primary" : ""}`}
            style={{ fontSize: 12 }}
            onClick={() => setAssistOpen((o) => !o)}
            data-tooltip="Toggle Assistant inspector"
            data-shortcut={modShortcut("J")}
          >
            <Bot size={13} aria-hidden="true" /> Assistant <span className="kbd-hint" style={assistOpen ? { background: "transparent", borderColor: "currentColor", color: "inherit", opacity: 0.7 } : undefined}>{modShortcut("J")}</span>
          </button>
          <span className="desktop-only" style={{ fontSize: 12, color: "var(--fg-muted)", padding: "0 4px" }}>{String(user.username)}</span>
          <div className="action-menu-wrap">
            <button
              type="button"
              className="btn"
              onClick={() => setAppearanceOpen((v) => !v)}
              onDoubleClick={() => setTheme(theme === "dark" ? "light" : "dark")}
              data-tooltip="Appearance & OKLCH seeds"
              data-tooltip-tier="fast"
              aria-label="Appearance settings"
            >
              {theme === "dark" ? <Palette size={14} aria-hidden="true" /> : <Sun size={14} aria-hidden="true" />}
            </button>
            {appearanceOpen && (
              <AppearancePopover
                seed={themeSeed}
                onChange={(next) => {
                  setThemeSeed(next);
                  saveThreeSeedTheme(next);
                }}
                onClose={() => setAppearanceOpen(false)}
              />
            )}
          </div>
          <button type="button" className="btn" onClick={logout} data-tooltip="Sign out" data-tooltip-tier="fast" aria-label="Sign out"><LogOut size={14} aria-hidden="true" /></button>
          <DesktopWindowCaption state={desktopState} onStateChange={setDesktopState} />
        </div>
      </header>

      {cmdOpen && (
        <div
          style={{ position: "fixed", inset: 0, background: "oklch(10% 0.01 228 / 0.65)", display: "grid", placeItems: "start center", padding: "90px 12px 12px", zIndex: 50 }}
          onClick={closeCmdPalette}
        >
          <div
            role="dialog"
            aria-label="Command palette"
            className="card"
            style={{ width: "min(500px, 100%)", display: "flex", flexDirection: "column", gap: 6 }}
            onClick={(e) => e.stopPropagation()}
          >
            <input aria-label="Search VMs, groups, IPs or tabs"
              autoFocus
              className="input"
              placeholder="Search VMs, groups, IPs, or jump to tabs (↑/↓/Enter)…"
              value={cmdQuery}
              onChange={(e) => {
                setCmdQuery(e.target.value);
                setCmdIndex(0);
              }}
              onKeyDown={(e) => {
                if (e.key === "ArrowDown") {
                  e.preventDefault();
                  setCmdIndex((i) => (cmdItems.length ? (i + 1) % cmdItems.length : 0));
                } else if (e.key === "ArrowUp") {
                  e.preventDefault();
                  setCmdIndex((i) => (cmdItems.length ? (i - 1 + cmdItems.length) % cmdItems.length : 0));
                } else if (e.key === "Enter" && cmdItems.length > 0) {
                  e.preventDefault();
                  const target = cmdItems[Math.min(cmdIndex, cmdItems.length - 1)];
                  if (target) {
                    target.run();
                    closeCmdPalette();
                  }
                }
              }}
            />
            <div role="listbox" aria-label="Matching commands">
              {cmdItems.map((item, idx) => (
                <button
                  key={item.key}
                  type="button"
                  role="option"
                  aria-selected={idx === cmdIndex}
                  className={`tree-item ${idx === cmdIndex ? "cmd-active" : ""}`}
                  onMouseEnter={() => setCmdIndex(idx)}
                  onClick={() => {
                    item.run();
                    closeCmdPalette();
                  }}
                >
                  <Terminal size={13} /> <span>{item.label}</span>
                  <span className="mono" style={{ marginLeft: "auto", fontSize: 11, color: "var(--fg-muted)" }}>{item.meta}</span>
                </button>
              ))}
            </div>
          </div>
        </div>
      )}

      {enrollOpen && (
        <div
          style={{ position: "fixed", inset: 0, background: "oklch(10% 0.01 228 / 0.65)", display: "grid", placeItems: "center", padding: 12, zIndex: 55 }}
          onClick={() => setEnrollOpen(false)}
        >
          <form className="card" style={{ width: "min(460px, 100%)", maxHeight: "100%", overflowY: "auto", display: "flex", flexDirection: "column", gap: 12 }} onClick={(e) => e.stopPropagation()} onSubmit={submitHostEnroll}>
            <div className="between">
              <div className="row"><Server size={16} /> <strong>Enroll Hypervisor Host</strong></div>
              <button type="button" className="btn" aria-label="Close" style={{ padding: 4 }} onClick={() => setEnrollOpen(false)}><X size={14} /></button>
            </div>
            <div className="field">
              <label htmlFor="app-driver-backend">Driver Backend</label>
              <select id="app-driver-backend" className="select" value={hostDriver} onChange={(e) => setHostDriver(e.target.value as typeof hostDriver)}>
                <option value="hostd">OpenSphere Bare-Metal Host (opensphere-hostd /dev/kvm)</option>
                <option value="esxi-bridge">VMware vCenter / ESXi (vSphere API)</option>
                <option value="kvm-ssh">KVM / Libvirt (virsh + qemu-img over SSH)</option>
                <option value="hyperv">Windows Hyper-V (PowerShell cmdlets)</option>
              </select>
            </div>
            <div className="field">
              <label htmlFor="app-cluster">Cluster</label>
              <select id="app-cluster" className="select" value={hostClusterId} onChange={(e) => setHostClusterId(e.target.value)}>
                {(inv?.clusters || []).map((c) => (
                  <option key={String(c.id)} value={String(c.id)}>{String(c.name)}</option>
                ))}
              </select>
            </div>
            <div className="field">
              <label htmlFor="app-hostname">Hostname</label>
              <input id="app-hostname" className="input mono" value={hostName} onChange={(e) => setHostName(e.target.value)} placeholder={hostDriver === "esxi-bridge" ? "vcenter.example.com" : "node-01.example.com"} required />
            </div>
            <div className="field">
              <label htmlFor="app-management-address-libvirt-uri">{hostDriver === "kvm-ssh" ? "Management Address / Libvirt URI" : "Management Address"}</label>
              <input id="app-management-address-libvirt-uri" className="input mono" value={hostAddress} onChange={(e) => setHostAddress(e.target.value)} required />
            </div>
            {hostDriver === "esxi-bridge" && (
              <div className="field">
                <label htmlFor="app-host-fingerprint">Certificate fingerprint (SHA-256, optional)</label>
                <input id="app-host-fingerprint" className="input mono" value={hostFingerprint} onChange={(e) => setHostFingerprint(e.target.value)} placeholder="AA:BB:CC:…" aria-describedby="app-host-fingerprint-help" />
                <small id="app-host-fingerprint-help" style={{ color: "var(--fg-muted)" }}>Needed when the host uses its factory self-signed certificate. Read it on the host: openssl x509 -in /etc/vmware/ssl/rui.crt -noout -fingerprint -sha256</small>
              </div>
            )}
            <div className="row">
              <div className="field" style={{ flex: 1 }}>
                <label htmlFor="app-cpu-cores">CPU Cores</label>
                <input id="app-cpu-cores" className="input mono" type="number" min={1} value={hostCores} onChange={(e) => setHostCores(e.target.value)} />
              </div>
              <div className="field" style={{ flex: 1 }}>
                <label htmlFor="app-memory">Memory (GiB)</label>
                <input id="app-memory" className="input mono" type="number" min={4} value={hostMemGb} onChange={(e) => setHostMemGb(e.target.value)} />
              </div>
            </div>
            <div className="row" style={{ justifyContent: "flex-end", marginTop: 4 }}>
              <button type="button" className="btn" onClick={() => setEnrollOpen(false)}>Cancel</button>
              <button type="submit" className="btn primary"><Plus size={13} /> Enroll Host</button>
            </div>
          </form>
        </div>
      )}

      {esxiMigOpen && (
        <div
          style={{ position: "fixed", inset: 0, background: "oklch(10% 0.01 228 / 0.65)", display: "grid", placeItems: "center", padding: 12, zIndex: 55 }}
          onClick={() => setEsxiMigOpen(false)}
        >
          <form className="card" style={{ width: "min(540px, 100%)", maxHeight: "100%", overflowY: "auto", display: "flex", flexDirection: "column", gap: 12 }} onClick={(e) => e.stopPropagation()} onSubmit={runEsxiMigration}>
            <div className="between">
              <div className="row"><ArrowRightLeft size={16} /> <strong>Migrate Workload from ESXi -&gt; KVM</strong></div>
              <button type="button" className="btn" aria-label="Close" style={{ padding: 4 }} onClick={() => setEsxiMigOpen(false)}><X size={14} /></button>
            </div>
            <div className="field">
              <label htmlFor="app-source-esxi-host">Source ESXi Host (esxi-bridge)</label>
              <select id="app-source-esxi-host" className="select mono" value={esxiSourceHostId} onChange={(e) => setEsxiSourceHostId(e.target.value)}>
                {(inv?.hosts || []).map((h) => (
                  <option key={String(h.id)} value={String(h.id)}>{String(h.name)} ({String(h.driver)})</option>
                ))}
              </select>
            </div>
            <div className="field">
              <label htmlFor="app-target-kvm-libvirt-host">Target KVM / Libvirt Host</label>
              <select id="app-target-kvm-libvirt-host" className="select mono" value={kvmTargetHostId} onChange={(e) => setKvmTargetHostId(e.target.value)}>
                {(inv?.hosts || []).map((h) => (
                  <option key={String(h.id)} value={String(h.id)}>{String(h.name)} ({String(h.driver)})</option>
                ))}
              </select>
            </div>
            <div className="field">
              <label htmlFor="app-vm-name-to-convert">VM Name to Convert (virt-v2v / qemu-img -&gt; qcow2)</label>
              <input id="app-vm-name-to-convert" className="input mono" value={migVmName} onChange={(e) => setMigVmName(e.target.value)} required />
            </div>
            <label className="row" style={{ fontSize: 12.5, cursor: "pointer" }}>
              <input type="checkbox" checked={migDryRun} onChange={(e) => setMigDryRun(e.target.checked)} />
              <span>Plan only (dry_run preview before disk conversion)</span>
            </label>
            {migResult && <MigrationPlanView result={migResult} />}
            <div className="row" style={{ justifyContent: "flex-end" }}>
              <button type="button" className="btn" onClick={() => setEsxiMigOpen(false)}>Close</button>
              <button type="submit" className="btn primary" disabled={migBusy}>
                <ArrowRightLeft size={13} /> {migBusy ? "Working…" : migDryRun ? "Generate Migration Plan" : "Execute ESXi -> KVM Migration"}
              </button>
            </div>
          </form>
        </div>
      )}

      {ovfImportOpen && (
        <Suspense fallback={null}>
          <OvfBackupModal
            open={ovfImportOpen}
            onClose={() => setOvfImportOpen(false)}
            token={token}
            hosts={inv?.hosts || []}
            datastores={inv?.datastores || []}
            networks={inv?.networks || []}
            onImported={(vmId) => {
              setSelectedVmId(vmId);
              setTab("fleet");
              void refreshAll();
            }}
            notify={notify}
          />
        </Suspense>
      )}

      {wizardOpen && (
        <Suspense fallback={null}>
          <NewVmWizardModal
            open={wizardOpen}
            onClose={() => setWizardOpen(false)}
            token={token}
            hosts={inv?.hosts || []}
            datastores={inv?.datastores || []}
            networks={inv?.networks || []}
            onCreated={refreshAll}
            notify={notify}
          />
        </Suspense>
      )}

      {selectedVm && vmLogModalOpen && (
        <Suspense fallback={null}>
          <VmLogExportModal
            vm={selectedVm}
            open={vmLogModalOpen}
            onClose={() => setVmLogModalOpen(false)}
            token={token}
          />
        </Suspense>
      )}

      {selectedVm && migrateModalOpen && (
        <Suspense fallback={null}>
          <MigrateVmModal
            open={migrateModalOpen}
            onClose={() => setMigrateModalOpen(false)}
            vm={selectedVm}
            hosts={inv?.hosts || []}
            datastores={inv?.datastores || []}
            token={token}
            onMigrated={() => {
              void refreshAll();
            }}
            notify={notify}
          />
        </Suspense>
      )}

      <div
        ref={bodyGridRef}
        className={`body-grid ${assistOpen ? "with-assist" : ""} ${sidebarCollapsed || tab === "mission-control" ? "sidebar-collapsed" : ""}`}
      >
        {PICKS_VM.has(tab) && (
          <div className="mobile-master-bar" role="tablist" aria-label="Mobile view">
            <button
              type="button"
              role="tab"
              aria-selected={mobileFleetPane === "detail"}
              className={`btn ${mobileFleetPane === "detail" ? "primary" : ""}`}
              onClick={() => setMobileFleetPane("detail")}
            >
              {tab === "fleet" ? "Selected VM" : "Console"}
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={mobileFleetPane === "list"}
              className={`btn ${mobileFleetPane === "list" ? "primary" : ""}`}
              onClick={() => {
                setSidebarCollapsed(false);
                setMobileFleetPane("list");
              }}
            >
              All VMs ({inv?.summary?.vms_total ?? 0})
            </button>
          </div>
        )}
        {!sidebarCollapsed && tab !== "mission-control" && (
        <>
        <aside className={`sidebar ${!PICKS_VM.has(tab) || mobileFleetPane === "detail" ? "mobile-pane-hidden" : ""}`}>
          <VmTree
            clusters={(inv?.clusters as Array<Record<string, unknown>>) || []}
            hosts={(inv?.hosts as Array<Record<string, unknown>>) || []}
            vms={(inv?.vms as Array<Record<string, unknown>>) || []}
            selectedId={selectedVm ? String(selectedVm.id) : undefined}
            onSelect={(v) => {
              setSelectedVmId(String(v.id));
              setMobileFleetPane("detail");
              if (tab !== "console") setTab("fleet");
            }}
            query={vmFilter}
            onQuery={setVmFilter}
          />

          <div className="sidebar-block">
            <div className="between" style={{ padding: "0 6px 4px" }}>
              <div className="section-label" style={{ padding: 0 }}>Hypervisor Hosts ({inv?.hosts.length ?? 0})</div>
              {user.role === "Administrator" && (
                <button
                  type="button"
                  className="btn"
                  style={{ padding: "2px 7px", fontSize: 11 }}
                  onClick={() => openEnroll("hostd")}
                  title="Enroll Hypervisor Host"
                >
                  <Plus size={11} /> Enroll
                </button>
              )}
            </div>
            {(inv?.hosts || []).map((h) => {
              const manageable = h.driver === "esxi-bridge" || h.driver === "hostd";
              const memUsedGiB = Math.round(Number(h.memory_used_mb ?? 0) / 1024);
              const memTotGiB = Math.round(Number(h.memory_mb ?? 0) / 1024);
              return (
                <button
                  type="button"
                  key={String(h.id)}
                  className="tree-item"
                  style={{ cursor: manageable ? "pointer" : "default" }}
                  onClick={manageable ? () => setTab("host-services") : undefined}
                >
                  <span className={`dot ${h.status === "failed" ? "err" : h.maintenance_mode ? "warn" : "ok"}`} />
                  <div style={{ minWidth: 0, flex: 1 }}>
                    <div style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", fontSize: 12.5, color: "var(--fg-primary)", fontWeight: 500 }}>
                      {String(h.name)}
                    </div>
                    <div className="mono" style={{ fontSize: 11, color: "var(--fg-muted)" }}>
                      {String(h.driver)} · {String(h.cpu_cores)}c{memTotGiB > 0 ? ` · ${memUsedGiB}/${memTotGiB}G` : ""}
                    </div>
                  </div>
                </button>
              );
            })}
          </div>

          <div className="sidebar-block">
            <div className="between" style={{ padding: "0 6px 4px" }}>
              <div className="section-label" style={{ padding: 0 }}>Storage ({inv?.datastores.length ?? 0})</div>
            </div>
            {(inv?.datastores || []).map((d) => {
              const freeText = freeSpaceText(d);
              return (
                <button
                  type="button"
                  key={String(d.id)}
                  className="tree-item"
                  style={{ fontSize: 12 }}
                  onClick={() => setTab("storage")}
                  title={`${String(d.name)} — ${freeText} (open Storage & Net)`}
                >
                  <Database size={13} style={{ color: "var(--fg-muted)", flexShrink: 0 }} />
                  <span style={{ flex: 1, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{String(d.name)}</span>
                  <span className="mono" style={{ fontSize: 11, color: "var(--fg-muted)" }}>{freeText}</span>
                </button>
              );
            })}

            <div style={{ marginTop: 6 }}>
              <div className="between" style={{ gap: 4 }}>
                <button
                  type="button"
                  className="tree-item"
                  style={{ flex: 1, fontSize: 11.5, fontWeight: 600, color: "var(--fg-secondary)", padding: "5px 6px" }}
                  onClick={() => setSidebarNetsOpen((prev) => !prev)}
                  aria-expanded={sidebarNetsOpen}
                >
                  {sidebarNetsOpen ? <ChevronDown size={12} /> : <ChevronRight size={12} />}
                  <Network size={12} style={{ color: "var(--fg-muted)", flexShrink: 0 }} />
                  <span style={{ flex: 1, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                    Networks ({inv?.networks.length ?? 0})
                  </span>
                </button>
                <button
                  type="button"
                  className="vmtree-link-btn"
                  onClick={() => setTab("storage")}
                  title="Open full Storage & Net view"
                >
                  Open
                </button>
              </div>
              {sidebarNetsOpen && (
                <div className="vmtree-items" style={{ marginLeft: 12 }}>
                  {(inv?.networks || []).map((n) => {
                    const vlan = Number(n.vlan_id ?? 0);
                    const sw = String(n.switch_name ?? "");
                    const tag =
                      vlan === 4095
                        ? "Trunk"
                        : vlan > 0
                          ? `VLAN ${vlan}`
                          : sw && sw !== "vSwitch0" && sw !== "remote"
                            ? sw
                            : "";
                    return (
                      <button
                        type="button"
                        key={String(n.id)}
                        className="tree-item"
                        style={{ fontSize: 11.5, padding: "4px 6px" }}
                        onClick={() => setTab("storage")}
                        title={[String(n.name), sw ? `Switch: ${sw}` : "", vlan > 0 ? `VLAN ${vlan}` : "Untagged"].filter(Boolean).join(" · ")}
                      >
                        <span style={{ flex: 1, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                          {String(n.name)}
                        </span>
                        {tag && (
                          <span className="mono" style={{ fontSize: 10.5, color: "var(--fg-muted)", maxWidth: 88, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                            {tag}
                          </span>
                        )}
                      </button>
                    );
                  })}
                </div>
              )}
            </div>
          </div>
        </aside>
        <PaneSplitter
          side="left"
          cssVar="--sidebar-w"
          minPx={210}
          maxPx={440}
          defaultPx={272}
          storageKey="opensphere.sidebar.w"
          shortcutLabel="["
          gridRef={bodyGridRef}
          onToggleCollapse={() => setSidebarCollapsed(true)}
        />
        </>
        )}

        <main ref={mainPaneRef} className={`main-pane ${PICKS_VM.has(tab) && mobileFleetPane === "list" ? "mobile-pane-hidden" : ""}`}>
          {tab !== "fleet" && tab !== "mission-control" && (
            <h1 className="os-page-h1">
              {tab === "console"
                ? `Live Console · ${String(selectedVm?.name ?? "Select a VM")}`
                : tab === "storage"
                  ? "Storage & Virtual Networks"
                  : tab === "monitoring"
                    ? "Events, Alarms & Performance"
                    : tab === "drs-sdn"
                      ? "OpenDRS, High Availability & OpenSDN"
                      : tab === "host-services"
                        ? "Hypervisor Host Services"
                        : tab === "ai-mcp"
                          ? "AI Providers, MCP & A2A"
                          : tab === "content"
                            ? "Templates & Content Library"
                            : tab === "sso"
                              ? "Zero-Trust SSO, Passkeys & OpenCA PKI"
                              : tab === "workflows"
                                ? "Operator Workflows"
                                : "Service Supervisor (vMon)"}
            </h1>
          )}
          {tab === "fleet" && inv && (
            <>
              {sampleExercise && (
                <section className="card" aria-labelledby="sample-exercise-title">
                  <div className="between" style={{ flexWrap: "wrap", gap: 8 }}>
                    <h2 id="sample-exercise-title" style={{ margin: 0, fontSize: 16 }}>Practice a snapshot rollback</h2>
                    <span className="badge neutral">Simulator only</span>
                  </div>
                  {!practiceVm ? (
                    <p>The practice VM was removed. Restart <code>npm run demo</code> to reset the sample Fleet.</p>
                  ) : selectedVm?.id !== practiceVm.id ? (
                    <button type="button" className="btn" style={{ marginTop: 10, minHeight: 44 }} onClick={() => {
                      setSelectedVmId(String(practiceVm.id));
                      setEditOpen(false);
                      setMobileFleetPane("detail");
                    }}>
                      Open {String(practiceVm.name)}
                    </button>
                  ) : (
                    <ol style={{ margin: "8px 0", paddingInlineStart: 24 }}>
                      <li>With the VM <strong>Running</strong>, enter a name and click <strong>Take Snapshot</strong>. The new snapshot becomes <strong>Current</strong>.</li>
                      <li>Click <strong>Shut Down</strong>. Wait for the VM to show <strong>poweredOff</strong>.</li>
                      <li>Click <strong>Revert</strong> next to <strong>{sampleExercise.baseline}</strong> and confirm. The VM returns to <strong>Running</strong>, the baseline becomes <strong>Current</strong>, and the new snapshot stays in the tree.</li>
                    </ol>
                  )}
                  <p style={{ margin: "8px 0 0", color: "var(--fg-secondary)" }}>The demo does not boot a guest OS or contact a hypervisor. Restart it to reset the sample Fleet.</p>
                </section>
              )}
              <div className="kpi-strip">
                <div className="kpi-cell">
                  <div className="kpi-label">Active workloads</div>
                  <div className="kpi-val">{inv.summary.vms_powered_on}<span className="kpi-unit">/ {inv.summary.vms_total} VMs</span></div>
                </div>
                <div className="kpi-cell">
                  <div className="kpi-label">Cluster compute</div>
                  <div className="kpi-val">{inv.summary.total_cpu_cores}<span className="kpi-unit">cores</span></div>
                </div>
                <div className="kpi-cell">
                  <div className="kpi-label">Allocated memory</div>
                  <div className="kpi-val">{inv.summary.used_memory_gb}<span className="kpi-unit">/ {inv.summary.total_memory_gb} GiB</span></div>
                </div>
                <div className="kpi-cell">
                  <div className="between" style={{ alignItems: "flex-end", flexWrap: "wrap", gap: 8, flex: 1 }}>
                    <div style={{ display: "flex", flexDirection: "column", justifyContent: "space-between", alignSelf: "stretch", gap: 4 }}>
                      <div className="kpi-label">Hypervisor hosts</div>
                      <div className="kpi-val">{inv.summary.hosts}<span className="kpi-unit">{inv.summary.hosts === 1 ? "node" : "nodes"}</span></div>
                    </div>
                    <button className="btn" style={{ padding: "4px 8px", fontSize: 11.5, flexShrink: 0, whiteSpace: "nowrap" }} onClick={openEsxiMigration} data-tooltip="Convert ESXi VM to KVM">
                      <ArrowRightLeft size={11} aria-hidden="true" /> Migrate
                    </button>
                  </div>
                </div>
              </div>

              {selectedVm && (
                <div className="card" style={{ display: "flex", flexDirection: "column", gap: 14 }}>
                  <div className="between" style={{ alignItems: "flex-start" }}>
                    <div>
                      <div className="row" style={{ gap: 8 }}>
                        <span className={`dot ${selectedVm.power_state === "poweredOn" ? "ok" : selectedVm.power_state === "suspended" ? "warn" : "off"}`} />
                        <h1 className="os-page-h1">{String(selectedVm.name)}</h1>
                        <span className={`badge ${selectedVm.power_state === "poweredOn" ? "ok" : selectedVm.power_state === "suspended" ? "warn" : "neutral"}`}>
                          {selectedVm.power_state === "poweredOn" ? "Running" : String(selectedVm.power_state)}
                        </span>
                        {Boolean(selectedVm.is_template) && <span className="badge neutral">Template</span>}
                        {Boolean(selectedVm.protected) && <span className="badge warn">Protected</span>}
                      </div>
                      <div style={{ color: "var(--fg-muted)", fontSize: 12.5, marginTop: 4 }}>
                        {!selectedVm.guest_os || selectedVm.guest_os === "Unknown" ? "OS not reported" : String(selectedVm.guest_os)} · <span className="mono">{String(selectedHost?.name ?? selectedVm.host_id)}</span> · IP <span className="mono">{String(selectedVm.ip_address || "not reported")}</span> · MAC <span className="mono">{!selectedVm.mac_address || selectedVm.mac_address === "00:00:00:00:00:00" ? "not reported" : String(selectedVm.mac_address)}</span>
                      </div>
                    </div>

                    <div className="row" style={{ gap: 6 }}>
                      <button
                        className="btn primary"
                        onPointerEnter={() => prewarmConsole(String(selectedVm.id), token ?? "")}
                        onFocus={() => prewarmConsole(String(selectedVm.id), token ?? "")}
                        onClick={() => setTab("console")}
                      >
                        <Terminal size={13} /> Open Console
                      </button>
                      {selectedVm.power_state === "poweredOn" ? (
                        <button
                          className="btn"
                          title="Ask guest OS to shut down cleanly"
                          onClick={() => apiPost(`/api/v1/vms/${selectedVm.id}/power`, { action: "shutdown" }).then((r) => r && notify("Guest shutdown requested"))}
                        >
                          <Power size={13} /> Shut Down
                        </button>
                      ) : (
                        <button className="btn" onClick={() => apiPost(`/api/v1/vms/${selectedVm.id}/power`, { action: "on" }).then((r) => r && notify("VM powered on"))}>
                          <Play size={13} /> Power On
                        </button>
                      )}
                      <button className="btn" onPointerEnter={() => void loadEditSettings()} onClick={() => setEditOpen((v) => !v)} data-testid="edit-settings-btn">
                        <Settings2 size={13} /> Settings
                      </button>
                      <button
                        className="btn"
                        data-testid="vmotion-btn"
                        onPointerEnter={() => void loadMigrateVmModal()}
                        onClick={() => setMigrateModalOpen(true)}
                      >
                        <ArrowRightLeft size={13} /> Migrate
                      </button>
                      <div className="action-menu-wrap">
                        <button
                          type="button"
                          className="btn"
                          data-testid="vm-more-actions-btn"
                          onClick={() => setVmMenuOpen((v) => !v)}
                        >
                          Actions <ChevronDown size={13} />
                        </button>
                        {vmMenuOpen && (
                          <div className="action-popover" role="menu" aria-label="Virtual machine actions" onMouseLeave={() => setVmMenuOpen(false)}>
                            <button type="button" className="action-item" onClick={() => { setVmMenuOpen(false); void apiPost(`/api/v1/vms/${selectedVm.id}/power`, { action: "on" }).then((r) => r && notify("VM powered on")); }}>
                              <Play size={13} /> Power On
                            </button>
                            <button type="button" className="action-item" disabled={selectedVm.power_state !== "poweredOn"} onClick={() => { setVmMenuOpen(false); void apiPost(`/api/v1/vms/${selectedVm.id}/power`, { action: "reboot" }).then((r) => r && notify("Guest restart requested")); }}>
                              <RotateCcw size={13} /> Restart Guest
                            </button>
                            <button type="button" className="action-item" onClick={() => { setVmMenuOpen(false); void apiPost(`/api/v1/vms/${selectedVm.id}/power`, { action: "reset" }).then((r) => r && notify("VM reset")); }}>
                              <RefreshCw size={13} /> Hard Reset
                            </button>
                            <button type="button" className="action-item" onClick={() => { setVmMenuOpen(false); void apiPost(`/api/v1/vms/${selectedVm.id}/power`, { action: "off" }).then((r) => r && notify("VM powered off")); }}>
                              <Square size={13} /> Power Off (Hard)
                            </button>
                            <div className="action-sep" />
                            <button type="button" className="action-item" onClick={() => { setVmMenuOpen(false); void apiPost(`/api/v1/vms/${selectedVm.id}/clone`, { name: `${selectedVm.name}-clone-${Date.now().toString().slice(-3)}` }).then((r) => r && notify(`Cloned ${r.name}`)); }}>
                              <Copy size={13} /> Clone VM
                            </button>
                            <button type="button" className="action-item" disabled={!canExportDisks} onClick={() => { setVmMenuOpen(false); void apiPost("/api/v1/backups", { vm_id: selectedVm.id, policy: "on-demand" }).then((r) => r && notify(`Backup ${r.id} saved`)); }}>
                              <Archive size={13} /> Capture Backup
                            </button>
                            <button type="button" className="action-item" onClick={() => { setVmMenuOpen(false); downloadOvf(String(selectedVm.id), String(selectedVm.name)); }}>
                              <Download size={13} /> OVF Descriptor
                            </button>
                            {isNativeDesktop() && Boolean(selectedVm.ip_address) && (
                              <button
                                type="button"
                                className="action-item"
                                onClick={() => {
                                  setVmMenuOpen(false);
                                  void launchNativeSsh({ host: String(selectedVm.ip_address), user: "root" })
                                    .then((r) => notify(`Opened native SSH: ${r.command}`))
                                    .catch((err) => notify(`Error: ${err instanceof Error ? err.message : "SSH launch failed"}`));
                                }}
                              >
                                <Terminal size={13} aria-hidden="true" /> Open Native SSH ({String(selectedVm.ip_address)})
                              </button>
                            )}
                            <button type="button" className="action-item" data-testid="export-vm-log-btn" onClick={() => { setVmMenuOpen(false); setVmLogModalOpen(true); }}>
                              <Download size={13} /> Export Diagnostic Logs
                            </button>
                            <button type="button" className="action-item" disabled={!canExportDisks} data-testid="download-ova-btn" onClick={() => { setVmMenuOpen(false); void downloadOva(String(selectedVm.id), String(selectedVm.name)); }}>
                              <Package size={13} /> Export .OVA Archive
                            </button>
                            <div className="action-sep" />
                            <button
                              type="button"
                              className="action-item danger"
                              disabled={selectedVm.power_state === "poweredOn"}
                              onClick={() => {
                                setVmMenuOpen(false);
                                if (!window.confirm(`Permanently delete VM "${String(selectedVm.name)}"?`)) return;
                                void apiPost(`/api/v1/vms/${selectedVm.id}`, {}, "DELETE").then((r) => r && notify("VM deleted"));
                              }}
                            >
                              <Trash2 size={13} /> Delete VM
                            </button>
                          </div>
                        )}
                      </div>
                    </div>
                  </div>
                  {editOpen ? (
                    <Suspense fallback={<div className="os-gen-muted">Loading VM settings…</div>}>
                      <EditSettingsPanel
                        vm={selectedVm}
                        token={token}
                        networks={inv.networks}
                        onRefresh={refreshAll}
                        notify={notify}
                        onClose={() => setEditOpen(false)}
                        onSave={(change) => apiPost(`/api/v1/vms/${selectedVm.id}`, change, "PATCH").then((r) => r && notify("Settings sent to the hypervisor; see Recent Tasks"))}
                      />
                    </Suspense>
                  ) : null}

                  <OrganizeBar
                    vm={selectedVm as Record<string, unknown>}
                    vms={(inv?.vms as Array<Record<string, unknown>>) || []}
                    onSave={(change) => apiPost(`/api/v1/vms/${selectedVm.id}/organize`, change).then((r) => r && notify("Organization saved"))}
                  />

                  <div className="spec-strip">
                    <div className="spec-cell">
                      <div className="kpi-label">Compute</div>
                      <div className="spec-val">{String(selectedVm.vcpus)} vCPU <span className="spec-sub">· {vmUsageText(selectedVm, "cpu_usage_pct")}</span></div>
                    </div>
                    <div className="spec-cell">
                      <div className="kpi-label">Memory</div>
                      <div className="spec-val">{Math.round(Number(selectedVm.memory_mb) / 1024)} GiB <span className="spec-sub">· {vmUsageText(selectedVm, "memory_usage_pct")}</span></div>
                    </div>
                    <div className="spec-cell">
                      <div className="kpi-label">Virtual storage</div>
                      <div className="spec-val" title={selectedVmDatastore ?? undefined}>
                        {vmDiskText(selectedVm)}
                        {selectedVmDatastore && <span className="spec-sub"> · {middleTruncate(selectedVmDatastore, 22)}</span>}
                      </div>
                    </div>
                  </div>

                  <SnapshotTreePanel
                    vm={selectedVm}
                    snapshots={snapshots}
                    token={token}
                    onRefresh={refreshAll}
                    notify={notify}
                  />
                  <Suspense fallback={null}>
                    <VmMetadataPanel vm={selectedVm} token={token} onRefresh={refreshAll} notify={notify} />
                  </Suspense>
                  {selectedHostDriver === "esxi-bridge" && (
                    <Suspense fallback={null}>
                      <FaultTolerancePanel vmId={String(selectedVm.id)} token={token} notify={notify} />
                    </Suspense>
                  )}
                </div>
              )}

              <div className="card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                <div className="between">
                  <strong style={{ fontSize: 14 }}>Provision virtual machine</strong>
                  <div className="row" style={{ gap: 6 }}>
                    <button type="button" className="btn" onClick={() => setQuickProvisionOpen((v) => !v)} aria-expanded={quickProvisionOpen}>
                      <Plus size={13} aria-hidden="true" /> Quick Create
                    </button>
                    <button className="btn" data-testid="new-vm-wizard-btn" onPointerEnter={() => void loadNewVmWizard()} onClick={() => setWizardOpen(true)}>
                      <Plus size={13} aria-hidden="true" /> New VM Wizard
                    </button>
                    <button
                      className="btn"
                      data-testid="import-ovf-ova-btn"
                      onPointerEnter={() => void loadOvfBackupModal()}
                      onClick={() => setOvfImportOpen(true)}
                    >
                      <Upload size={13} aria-hidden="true" /> Import OVF / OVA
                    </button>
                    <button
                      className="btn"
                      data-testid="register-vmx-btn"
                      onPointerEnter={() => void loadEditSettings()}
                      onClick={() => setRegisterVmxOpen(true)}
                    >
                      Register .vmx
                    </button>
                  </div>
                </div>
                {quickProvisionOpen && (
                <div className="row" style={{ flexWrap: "wrap", gap: 8 }}>
                  <input aria-label="New VM name"
                    className="input"
                    style={{ flex: "1.3 1 150px", minWidth: 130 }}
                    placeholder="vm-name (e.g. web-edge-02)"
                    value={newVmName}
                    onChange={(e) => setNewVmName(e.target.value)}
                  />
                  <select
                    className="select"
                    style={{ flex: "1 1 130px", minWidth: 0 }}
                    aria-label="Target host"
                    value={provisionHostId}
                    onChange={(e) => setNewVmHostId(e.target.value)}
                  >
                    {inv.hosts.map((h) => (
                      <option key={String(h.id)} value={String(h.id)}>
                        Host: {String(h.name)} ({String(h.driver)})
                      </option>
                    ))}
                  </select>
                  <select
                    className="select"
                    style={{ flex: "1 1 130px", minWidth: 0 }}
                    aria-label="Target datastore"
                    value={provisionDatastoreId}
                    onChange={(e) => setNewVmDatastoreId(e.target.value)}
                  >
                    {provisionDatastores.map((d) => (
                      <option key={String(d.id)} value={String(d.id)}>
                        Datastore: {String(d.name)} ({freeSpaceText(d)})
                      </option>
                    ))}
                  </select>
                  <select
                    className="select"
                    style={{ flex: "1 1 130px", minWidth: 0 }}
                    aria-label="Target network"
                    value={provisionNetworkId}
                    onChange={(e) => setNewVmNetworkId(e.target.value)}
                  >
                    {provisionNetworks.map((n) => (
                      <option key={String(n.id)} value={String(n.id)}>
                        Network: {String(n.name)} (VLAN {String(n.vlan_id)})
                      </option>
                    ))}
                  </select>
                  <button
                    className="btn primary"
                    style={{ flexShrink: 0, whiteSpace: "nowrap" }}
                    onClick={() => {
                      if (!newVmName.trim()) return;
                      apiPost("/api/v1/vms", {
                        name: newVmName.trim(),
                        host_id: provisionHostId || "host-01",
                        datastore_id: provisionDatastoreId || "ds-nvme-01",
                        network_id: provisionNetworkId || "net-prod",
                        vcpus: 4,
                        memory_mb: 8192,
                        disk_gb: 60,
                        power_on: true,
                      }).then((r) => {
                        if (r) {
                          setNewVmName("");
                          setSelectedVmId(r.id);
                          notify(`Provisioned ${r.name}`);
                        }
                      });
                    }}
                  >
                    <Plus size={13} /> Create VM
                  </button>
                </div>
                )}
              </div>
            </>
          )}

          <Suspense fallback={<div className="card os-gen-muted">Loading view…</div>}>
          {tab === "mission-control" && (canUseMissionControl ? (
            <MissionControl
              key={token}
              token={token}
              vms={inv?.vms}
              hosts={hostById}
              isAdmin={user.role === "Administrator"}
              onConsole={(id) => {
                mainPaneRef.current?.scrollTo(0, 0);
                setSelectedVmId(id);
                setTab("console");
              }}
              onAskAi={(text) => setAssistantAsk({ id: Date.now(), text })}
            />
          ) : (
            <>
              <h1 className="os-page-h1">Mission Control</h1>
              <p className="card">Mission Control requires the Operator or Administrator role.</p>
            </>
          ))}
          {tab === "console" && selectedVm && (
            <ConsolePanel
              vm={{
                id: String(selectedVm.id),
                name: String(selectedVm.name),
                power_state: String(selectedVm.power_state),
                guest_os: String(selectedVm.guest_os),
              }}
              token={token}
              onAskAi={(text) => setAssistantAsk({ id: Date.now(), text })}
            />
          )}
          {tab === "console" && selectedVm && (
            <GuestExecQuickRun
              token={token}
              vm={{ id: String(selectedVm.id), name: String(selectedVm.name), power_state: String(selectedVm.power_state) }}
              driver={String(inv?.hosts.find((h) => String(h.id) === String(selectedVm.host_id))?.driver ?? "")}
              isAdmin={user.role === "Administrator"}
            />
          )}

          {tab === "storage" && inv && (
            <DatastoreBrowserView
              token={token}
              hosts={inv.hosts}
              datastores={inv.datastores}
              networks={inv.networks}
              isAdmin={user.role === "Administrator"}
              onRefresh={refreshAll}
              onEnroll={user.role === "Administrator" ? () => openEnroll("esxi-bridge") : undefined}
            />
          )}

          {tab === "monitoring" && inv && (
            <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
              <MonitoringPerfView
                token={token}
                hosts={inv.hosts}
                vms={inv.vms}
                selectedVmId={selectedVm ? String(selectedVm.id) : undefined}
                notify={notify}
                onEnroll={user.role === "Administrator" ? () => openEnroll("esxi-bridge") : undefined}
              />
              <ScheduledTasksView token={token} hosts={inv.hosts} vms={inv.vms} onRefresh={refreshAll} notify={notify} />
            </div>
          )}

          {tab === "drs-sdn" && inv && (
            <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
              <DrsHaSdnView token={token} clusters={inv.clusters} hosts={inv.hosts} onRefresh={refreshAll} />
              <div className="card">
                <ResourcePoolsDrsPanel token={token} hosts={inv.hosts} vms={inv.vms} onRefresh={refreshAll} notify={notify} />
              </div>
            </div>
          )}

          {tab === "host-services" && inv && (
            <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
              <EsxiHostManageView
                token={token}
                hosts={inv.hosts}
                isAdmin={user.role === "Administrator"}
                onRefresh={refreshAll}
                notify={notify}
                onEnroll={user.role === "Administrator" ? () => openEnroll("esxi-bridge") : undefined}
              />
              <HostServicesView
                token={token}
                clusters={inv.clusters}
                hosts={inv.hosts}
                vms={inv.vms}
                onEnroll={user.role === "Administrator" ? (clusterId) => openEnroll("hostd", clusterId) : undefined}
              />
            </div>
          )}

          {tab === "ai-mcp" && (
            <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
              <AiAssistantPanel token={token} isAdmin={user.role === "Administrator"} />
              {user.role === "Administrator" && <BrowserSetupCard token={token} />}
              <AiAutomationView token={token} />
            </div>
          )}

          {tab === "content" && inv && (
            <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
              <div className="card between">
                <div className="row">
                  <Layers size={16} />
                  <strong>Templates &amp; Content Library</strong>
                  <span style={{ fontSize: 12.5, color: "var(--fg-muted)" }}>
                    Deploy VM templates, sync vCenter Content Libraries, or import OVF / OVA appliances
                  </span>
                </div>
                <button className="btn primary" onClick={() => setOvfImportOpen(true)} data-testid="library-import-ovf-btn">
                  <Upload size={13} /> Import OVF / OVA
                </button>
              </div>
              <TemplatesLibraryView
                token={token}
                hosts={inv.hosts}
                datastores={inv.datastores}
                networks={inv.networks}
                vms={inv.vms}
                contentItems={inv.content_items}
                onRefresh={refreshAll}
                onDeployedVm={(vmId) => {
                  setSelectedVmId(vmId);
                  setTab("fleet");
                  void refreshAll();
                }}
                notify={notify}
              />
            </div>
          )}

          {tab === "sso" && <SsoSecurityView token={token} currentRole={String(user.role)} hosts={inv?.hosts ?? []} />}

          {tab === "workflows" && inv && (
            <WorkflowsView
              token={token}
              isAdmin={user.role === "Administrator"}
              clusters={inv.clusters}
              hosts={inv.hosts}
              datastores={inv.datastores}
              vms={inv.vms}
              onRefresh={refreshAll}
              notify={notify}
            />
          )}

          </Suspense>
          {tab === "services" && (
            <div className="card">
              <div className="between" style={{ marginBottom: 12 }}>
                <strong>Internal Service Supervisor (OpenSphere vMon)</strong>
                <span className={`badge ${services.every((s) => s.status === "RUNNING") ? "ok" : "warn"}`}>
                  {services.filter((s) => s.status === "RUNNING").length} / {services.length} healthy
                  {services.some((s) => s.status !== "RUNNING") &&
                    ` · check ${services.filter((s) => s.status !== "RUNNING").map((s) => String(s.name)).join(", ")}`}
                </span>
              </div>
              <table className="table stack">
                <thead><tr><th>Service</th><th>Status</th><th>Check result</th><th>Replaces (Legacy)</th><th>Depends On</th><th></th></tr></thead>
                <tbody>
                  {[...services].sort((a, b) => Number(a.status === "RUNNING") - Number(b.status === "RUNNING")).map((s) => (
                    <tr key={String(s.name)}>
                      <td><strong className="mono">{String(s.name)}</strong><div style={{ fontSize: 11.5, color: "var(--fg-muted)" }}>{String(s.description)}</div></td>
                      <td data-label="Status"><span className={`badge ${s.status === "RUNNING" ? "ok" : s.status === "DEGRADED" ? "warn" : "err"}`}>{String(s.status)}</span></td>
                      <td data-label="Check result" style={{ fontSize: 12 }}>{String(s.detail ?? "")}</td>
                      <td data-label="Replaces (Legacy)" className="mono" style={{ fontSize: 12 }}>{String(s.legacy_replaces)}</td>
                      <td data-label="Depends On" className="mono" style={{ fontSize: 11.5 }}>{(s.depends_on as string[]).join(", ") || "—"}</td>
                      <td>
                        <button
                          className="btn"
                          title="Run this service's health check again"
                          aria-label={`Check now: ${String(s.name)}`}
                          onClick={() => apiPost(`/api/v1/services/${s.name}/restart`).then((r) => r && notify(`${s.name}: ${String(r.status)} (${String(r.detail ?? "")})`))}
                        >
                          <RefreshCw size={12} /> Check now
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </main>
        {assistOpen && (
          <PaneSplitter
            side="right"
            cssVar="--assist-w"
            minPx={340}
            maxPx={660}
            defaultPx={412}
            storageKey="opensphere.assist.w"
            shortcutLabel={modShortcut("J")}
            gridRef={bodyGridRef}
            onToggleCollapse={() => setAssistOpen(false)}
          />
        )}
        <AssistantDrawer
          token={token}
          vms={(inv?.vms as Array<Record<string, unknown>>) || []}
          hosts={(inv?.hosts as Array<Record<string, unknown>>) || []}
          context={assistantContext}
          open={assistOpen}
          onOpenChange={setAssistOpen}
          onSelectVm={(id) => {
            setSelectedVmId(id);
            if (tab !== "console") setTab("fleet");
          }}
          onOpenTab={(t) => setTab(t as Tab)}
          onFilter={setVmFilter}
          onTheme={setTheme}
          ask={assistantAsk}
        />
      </div>

      {registerVmxOpen && (
        <Suspense fallback={null}>
          <RegisterVmxModal
            open={registerVmxOpen}
            onClose={() => setRegisterVmxOpen(false)}
            token={token}
            hosts={inv?.hosts || []}
            onRegistered={refreshAll}
            notify={notify}
          />
        </Suspense>
      )}

      <footer className="drawer">
        {tasks.length === 0 ? (
          <div style={{ minHeight: 24, display: "flex", alignItems: "center", fontSize: 12, color: "var(--fg-muted)" }}>No recent tasks</div>
        ) : (
          <button type="button" className="between drawer-toggle" aria-expanded={showTasks} onClick={() => setShowTasks(!showTasks)}>
            <strong style={{ fontSize: 12 }}>Recent Tasks ({tasks.length})</strong>
            <span style={{ fontSize: 11.5, color: "var(--fg-muted)" }}>{showTasks ? "Collapse" : "Expand"}</span>
          </button>
        )}
        {showTasks && tasks.length > 0 && (
          <div style={{ maxHeight: 110, overflowY: "auto", marginTop: 6 }}>
            <table className="table" style={{ fontSize: 12 }}>
              <tbody>
                {tasks.slice(0, 6).map((t) => (
                  <tr key={String(t.id)}>
                    <td className="mono" style={{ padding: "4px 6px" }}>{String(t.action)}</td>
                    <td style={{ padding: "4px 6px" }}>{String(t.target_name)}</td>
                    <td style={{ padding: "4px 6px", color: "var(--fg-muted)" }}>{String(t.detail)}</td>
                    <td className="mono" style={{ padding: "4px 6px" }}>{String(t.actor)}</td>
                    <td style={{ padding: "4px 6px" }}><span className={`badge ${t.status === "success" ? "ok" : "err"}`}>{String(t.status)}</span></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </footer>
      {chordPending && (
        <div className="os-chord-pill" role="status" aria-live="polite">
          <kbd className="kbd-hint">G</kbd>
          <span>then</span>
          <span className="mono" style={{ color: "var(--fg-secondary)" }}>F{canUseMissionControl ? " · M" : ""} · C · S · E · D · H · A · L · K · V · W</span>
        </div>
      )}
      {mobileMoreOpen && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label="All workspace sections"
          style={{ position: "fixed", inset: 0, zIndex: 80, background: "oklch(0% 0 0 / 0.45)", display: "flex", alignItems: "flex-end" }}
          onClick={() => setMobileMoreOpen(false)}
        >
          <div
            className="card"
            style={{ width: "100%", borderRadius: "14px 14px 0 0", padding: "14px 14px calc(70px + env(safe-area-inset-bottom))", display: "grid", gridTemplateColumns: "1fr 1fr", gap: 8 }}
            onClick={(e) => e.stopPropagation()}
          >
            {MORE_SECTIONS.map(([id, label]) => (
              <button
                key={id}
                type="button"
                aria-current={tab === id ? "page" : undefined}
                className={`btn ${tab === id ? "primary" : ""}`}
                style={{ justifyContent: "center" }}
                onClick={() => {
                  setMobileMoreOpen(false);
                  setTab(id);
                }}
              >
                {label}
              </button>
            ))}
          </div>
        </div>
      )}
      <nav className={canUseMissionControl ? "mobile-tabbar with-mission-control" : "mobile-tabbar"} aria-label="Mobile navigation">
        <button type="button" className={`mobile-tab-btn ${tab === "fleet" && !assistOpen ? "active" : ""}`} aria-current={tab === "fleet" && !assistOpen ? "page" : undefined} onClick={() => { setAssistOpen(false); setMobileMoreOpen(false); setTab("fleet"); }}>
          <Server size={17} aria-hidden="true" />
          <span>Fleet</span>
        </button>
        {canUseMissionControl && (
          <button type="button" className={tab === "mission-control" && !assistOpen ? "mobile-tab-btn active" : "mobile-tab-btn"} aria-current={tab === "mission-control" && !assistOpen ? "page" : undefined} aria-label="Mission Control" onClick={() => { setAssistOpen(false); setMobileMoreOpen(false); setTab("mission-control"); }}>
            <Crosshair size={17} aria-hidden="true" />
            <span>Mission</span>
          </button>
        )}
        <button type="button" className={`mobile-tab-btn ${tab === "console" && !assistOpen ? "active" : ""}`} aria-current={tab === "console" && !assistOpen ? "page" : undefined} onClick={() => { setAssistOpen(false); setMobileMoreOpen(false); setTab("console"); }}>
          <Terminal size={17} aria-hidden="true" />
          <span>Console</span>
        </button>
        <button type="button" className={`mobile-tab-btn ${tab === "monitoring" && !assistOpen ? "active" : ""}`} aria-current={tab === "monitoring" && !assistOpen ? "page" : undefined} onClick={() => { setAssistOpen(false); setMobileMoreOpen(false); setTab("monitoring"); }}>
          <Bell size={17} aria-hidden="true" />
          <span>Events</span>
        </button>
        <button type="button" className={`mobile-tab-btn ${assistOpen ? "active" : ""}`} onClick={() => { setMobileMoreOpen(false); setAssistOpen((o) => !o); }}>
          <Bot size={17} aria-hidden="true" />
          <span>Assistant</span>
        </button>
        <button type="button" className={`mobile-tab-btn ${mobileMoreOpen || (!assistOpen && !MOBILE_TABS.has(tab)) ? "active" : ""}`} aria-expanded={mobileMoreOpen} aria-label={currentMoreSection && !assistOpen ? `More sections, current: ${currentMoreSection}` : "More sections"} onClick={() => setMobileMoreOpen((o) => !o)}>
          <Menu size={17} aria-hidden="true" />
          <span>More</span>
        </button>
      </nav>
      {toast && <div role="status" aria-live="polite" className={`toast ${toast.failed ? "err" : "ok"}`}>{toast.text}</div>}
      <RovingTooltipLayer />
    </div>
  );
}
