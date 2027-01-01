/** Datastore size text. A host that reported no size shows as unmeasured, never as 0. */
export function measuredCapacity(ds: { free_gb?: unknown; capacity_gb?: unknown }): boolean {
  return Number(ds.capacity_gb ?? 0) > 0 || Number(ds.free_gb ?? 0) > 0;
}

export function freeSpaceText(ds: { free_gb?: unknown; capacity_gb?: unknown }): string {
  if (!measuredCapacity(ds)) return "size not measured";
  const free = Number(ds.free_gb ?? 0);
  return free >= 1024 ? `${(free / 1024).toFixed(1)} TiB free` : `${Math.round(free)} GiB free`;
}

/** Disk size and datastore of a VM. A host that reported neither gets words, not 0 GB and an internal id. */
export function vmDiskText(vm: Record<string, unknown>): string {
  const gb = Number(vm.disk_gb ?? 0);
  return gb > 0 ? `${gb} GB` : "not reported";
}

export function vmDatastoreText(vm: Record<string, unknown>, datastores: Array<Record<string, unknown>>): string | null {
  const id = String(vm.datastore_id ?? "");
  if (!id || id.startsWith("ds-import-")) return null;
  return String(datastores.find((ds) => ds.id === id)?.name ?? id);
}

const MAC_KEYS = /mac|iphone|ipad/i.test(navigator.platform);

/** "K" becomes ⌘K on Apple devices and Ctrl K everywhere else. */
export function modShortcut(key: string): string {
  return MAC_KEYS ? `⌘${key}` : `Ctrl ${key}`;
}

/** CPU or memory use of a VM in percent, or null when its host does not report it. A running VM never uses 0 memory, but may idle at 0 CPU. */
export function vmUsage(vm: Record<string, unknown>, key: "cpu_usage_pct" | "memory_usage_pct"): number | null {
  const value = vm[key];
  if (typeof value !== "number" || !Number.isFinite(value)) return null;
  return vm.power_state === "poweredOn" && value === 0 && vm.memory_usage_pct === 0 ? null : value;
}

export function vmUsageText(vm: Record<string, unknown>, key: "cpu_usage_pct" | "memory_usage_pct"): string {
  const value = vmUsage(vm, key);
  return value === null ? "usage not reported" : `${value}% active`;
}
