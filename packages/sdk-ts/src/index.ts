/**
 * @opensphere/sdk — Clean-Room TypeScript Client SDK v3.0 (MIT)
 */

export interface OpenSphereClientOptions {
  baseUrl: string;
  token?: string;
}

export class OpenSphereClient {
  private baseUrl: string;
  private token: string | null;

  constructor(opts: OpenSphereClientOptions) {
    this.baseUrl = opts.baseUrl.replace(/\/$/, "");
    this.token = opts.token ?? null;
  }

  setToken(token: string | null): void {
    this.token = token;
  }

  private authHeaders(extra?: Record<string, string>): Record<string, string> {
    const headers: Record<string, string> = { ...(extra ?? {}) };
    if (this.token) headers["Authorization"] = `Bearer ${this.token}`;
    return headers;
  }

  async request<T = unknown>(path: string, init: RequestInit = {}): Promise<T> {
    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      ...this.authHeaders(init.headers as Record<string, string> | undefined),
    };
    const res = await fetch(`${this.baseUrl}${path}`, { ...init, headers });
    const body = await res.json().catch(() => ({}));
    if (!res.ok) {
      const msg = (body as { detail?: string; error?: string }).detail || (body as { error?: string }).error || `HTTP ${res.status}`;
      throw new Error(msg);
    }
    return body as T;
  }

  async requestText(path: string, init: RequestInit = {}): Promise<string> {
    const res = await fetch(`${this.baseUrl}${path}`, {
      ...init,
      headers: this.authHeaders(init.headers as Record<string, string> | undefined),
    });
    const txt = await res.text();
    if (!res.ok) throw new Error(txt || `HTTP ${res.status}`);
    return txt;
  }

  async requestBytes(path: string, init: RequestInit = {}): Promise<Uint8Array> {
    const res = await fetch(`${this.baseUrl}${path}`, {
      ...init,
      headers: this.authHeaders(init.headers as Record<string, string> | undefined),
    });
    if (!res.ok) throw new Error((await res.text()) || `HTTP ${res.status}`);
    return new Uint8Array(await res.arrayBuffer());
  }

  // ---- Auth, SSO, WebAuthn & Federation ----
  login(username: string, password: string, totpCode?: string) {
    return this.request<{ access_token: string; id_token: string; user: unknown }>("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({ username, password, totp_code: totpCode }),
    });
  }

  getDiscovery() {
    return this.request<Record<string, unknown>>("/.well-known/openid-configuration");
  }

  getJwks() {
    return this.request<{ keys: Array<Record<string, unknown>> }>("/.well-known/jwks.json");
  }

  rotateSigningKey() {
    return this.request<{ active_kid: string; previous_kids: string[]; jwks: Record<string, unknown> }>(
      "/api/v1/sso/keys/rotate",
      { method: "POST", body: "{}" },
    );
  }

  createWebAuthnChallenge(type: "registration" | "authentication" = "authentication", userId?: string) {
    return this.request<{ challenge: string; type: string; expires_at: string; rp: { name: string; id: string } }>(
      "/api/v1/auth/webauthn/challenge",
      { method: "POST", body: JSON.stringify({ type, user_id: userId }) },
    );
  }

  registerPasskey(payload: {
    label: string;
    credential_id: string;
    public_key_spki: string;
    challenge?: string;
    sign_count?: number;
  }) {
    return this.request<Record<string, unknown>>("/api/v1/auth/webauthn/register", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  authenticateWebAuthn(payload: {
    challenge: string;
    credentialId: string;
    authenticatorDataB64Url: string;
    clientDataJsonB64Url: string;
    signatureB64Url: string;
    expectedOrigin?: string;
    expectedRpId?: string;
  }) {
    return this.request<{ access_token: string; id_token: string; user: unknown; sign_count: number }>(
      "/api/v1/auth/webauthn/authenticate",
      { method: "POST", body: JSON.stringify(payload) },
    );
  }

  startExternalFederation(idpId: string, redirectUri?: string) {
    const q = redirectUri ? `?redirect_uri=${encodeURIComponent(redirectUri)}` : "";
    return this.request<{ idp_id: string; state: string; nonce: string; authorizeUrl: string; expires_at: string }>(
      `/oauth2/federation/${encodeURIComponent(idpId)}/start${q}`,
    );
  }

  completeExternalFederation(idpId: string, params: { code: string; state: string; redirect_uri?: string }) {
    return this.request<{ access_token: string; id_token: string; user: unknown; mapped_role: string }>(
      `/oauth2/federation/${encodeURIComponent(idpId)}/callback`,
      { method: "POST", body: JSON.stringify(params) },
    );
  }

  // ---- OpenCA X.509v3 PKI ----
  getRootCaPem() {
    return this.requestText("/api/v1/pki/ca.pem");
  }

  getCertificateChainPem(certId: string) {
    return this.requestText(`/api/v1/pki/certificates/${encodeURIComponent(certId)}/chain.pem`);
  }

  getCrl() {
    return this.request<Record<string, unknown>>("/api/v1/pki/crl");
  }

  verifyCertificate(pem: string) {
    return this.request<Record<string, unknown>>("/api/v1/pki/verify", {
      method: "POST",
      body: JSON.stringify({ pem }),
    });
  }

  revokeCertificate(certId: string) {
    return this.request<{ id: string; revoked: boolean }>(`/api/v1/pki/certificates/${encodeURIComponent(certId)}/revoke`, {
      method: "POST",
      body: "{}",
    });
  }

  // ---- Multi-Hypervisor Hosts & Fleet ----
  getInventory() {
    return this.request<Record<string, unknown>>("/api/v1/inventory");
  }

  registerHost(payload: {
    cluster_id: string;
    name: string;
    address: string;
    driver: "simulator" | "hostd" | "kvm-ssh" | "hyperv" | "esxi-bridge" | "proxmox";
    cpu_cores?: number;
    memory_mb?: number;
    /** SHA-256 certificate fingerprint (AA:BB:...) of an esxi-bridge host with a self-signed certificate. */
    tls_fingerprint?: string;
  }) {
    return this.request<Record<string, unknown>>("/api/v1/hosts", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  migrateFromEsxi(hostId: string, payload: Record<string, unknown>) {
    return this.request<Record<string, unknown>>(`/api/v1/hosts/${encodeURIComponent(hostId)}/migrate-from-esxi`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  getVmDevices(vmId: string) {
    return this.request<Record<string, unknown>>(`/api/v1/vms/${encodeURIComponent(vmId)}/devices`);
  }

  manageVmDevice(
    vmId: string,
    action: "add" | "remove",
    kind: "vtpm" | "serial" | "watchdog" | "usb_xhci" | "usb_controller" | "usb_device" | "pci" | "vgpu",
    details: { device_key?: string; bdf?: string; profile?: string } = {},
  ) {
    const base = `/api/v1/vms/${encodeURIComponent(vmId)}/devices`;
    if (action === "remove") {
      if (!details.device_key) throw new Error("device_key is required when removing a VM device");
      return this.request<Record<string, unknown>>(`${base}/${encodeURIComponent(kind)}/${encodeURIComponent(details.device_key)}`, {
        method: "DELETE",
      });
    }
    return this.request<Record<string, unknown>>(base, {
      method: "POST",
      body: JSON.stringify({ action, kind, ...details }),
    });
  }

  listHostPciDevices(hostId: string) {
    return this.request<Array<Record<string, unknown>>>(`/api/v1/hosts/${encodeURIComponent(hostId)}/pci-devices`);
  }

  listStoragePolicies(hostId: string) {
    return this.request<unknown[]>(`/api/v1/hosts/${encodeURIComponent(hostId)}/storage-policies`);
  }

  configureVmSecurity(vmId: string, payload: Record<string, unknown>) {
    return this.request<Record<string, unknown>>(`/api/v1/vms/${encodeURIComponent(vmId)}/security-config`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    });
  }

  unregisterVm(vmId: string) {
    return this.request<Record<string, unknown>>(`/api/v1/vms/${encodeURIComponent(vmId)}/unregister`, {
      method: "POST",
      body: "{}",
    });
  }

  registerVmx(hostId: string, payload: { vmx_datastore_path: string; name?: string; as_template?: boolean }) {
    return this.request<Record<string, unknown>>(`/api/v1/hosts/${encodeURIComponent(hostId)}/register-vmx`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  getEsxiConfig(hostId: string) {
    return this.request<Record<string, unknown>>(`/api/v1/hosts/${encodeURIComponent(hostId)}/esxi/config`);
  }

  configureEsxiNtp(hostId: string, payload: Record<string, unknown>) {
    return this.request<Record<string, unknown>>(`/api/v1/hosts/${encodeURIComponent(hostId)}/esxi/ntp`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    });
  }

  configureEsxiSyslog(hostId: string, payload: Record<string, unknown>) {
    return this.request<Record<string, unknown>>(`/api/v1/hosts/${encodeURIComponent(hostId)}/esxi/syslog`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    });
  }

  configureEsxiLockdown(hostId: string, payload: Record<string, unknown>) {
    return this.request<Record<string, unknown>>(`/api/v1/hosts/${encodeURIComponent(hostId)}/esxi/lockdown`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  replaceEsxiCertificate(hostId: string, payload: Record<string, unknown>) {
    return this.request<Record<string, unknown>>(`/api/v1/hosts/${encodeURIComponent(hostId)}/esxi/certificate`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  manageEsxiLifecycle(hostId: string, payload: Record<string, unknown>) {
    return this.request<Record<string, unknown>>(`/api/v1/hosts/${encodeURIComponent(hostId)}/esxi/lifecycle`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  listScheduledTasks() {
    return this.request<{ items: unknown[] }>("/api/v1/scheduled-tasks");
  }

  createScheduledTask(payload: Record<string, unknown>) {
    return this.request<Record<string, unknown>>("/api/v1/scheduled-tasks", { method: "POST", body: JSON.stringify(payload) });
  }

  runScheduledTask(taskId: string) {
    return this.request<Record<string, unknown>>(`/api/v1/scheduled-tasks/${encodeURIComponent(taskId)}/run`, {
      method: "POST",
      body: "{}",
    });
  }

  deleteScheduledTask(taskId: string) {
    return this.request<Record<string, unknown>>(`/api/v1/scheduled-tasks/${encodeURIComponent(taskId)}`, { method: "DELETE" });
  }

  getVmrcLink(vmId: string) {
    return this.request<Record<string, unknown>>(`/api/v1/vms/${encodeURIComponent(vmId)}/vmrc-link`);
  }

  getConsolePolicy() {
    return this.request<Record<string, unknown>>("/api/v1/console/policy");
  }

  updateConsolePolicy(payload: Record<string, unknown>) {
    return this.request<Record<string, unknown>>("/api/v1/console/policy", { method: "PATCH", body: JSON.stringify(payload) });
  }

  listVms() {
    return this.request<{ items: unknown[] }>("/api/v1/vms");
  }

  createVm(payload: Record<string, unknown>) {
    return this.request("/api/v1/vms", { method: "POST", body: JSON.stringify(payload) });
  }

  powerVm(vmId: string, action: "on" | "off" | "reset" | "suspend" | "shutdown" | "reboot") {
    return this.request(`/api/v1/vms/${encodeURIComponent(vmId)}/power`, {
      method: "POST",
      body: JSON.stringify({ action }),
    });
  }

  cloneVm(vmId: string, name: string, targetHostId?: string) {
    return this.request(`/api/v1/vms/${encodeURIComponent(vmId)}/clone`, {
      method: "POST",
      body: JSON.stringify({ name, host_id: targetHostId }),
    });
  }

  migrateVm(vmId: string, targetHostId: string) {
    return this.request(`/api/v1/vms/${encodeURIComponent(vmId)}/migrate`, {
      method: "POST",
      body: JSON.stringify({ host_id: targetHostId }),
    });
  }

  createSnapshot(vmId: string, name: string, description = "") {
    return this.request(`/api/v1/vms/${encodeURIComponent(vmId)}/snapshots`, {
      method: "POST",
      body: JSON.stringify({ name, description }),
    });
  }

  revertSnapshot(vmId: string, snapshotId: string) {
    return this.request(`/api/v1/vms/${encodeURIComponent(vmId)}/snapshots/${encodeURIComponent(snapshotId)}/revert`, {
      method: "POST",
    });
  }

  downloadVmOva(vmId: string) {
    return this.requestBytes(`/api/v1/vms/${encodeURIComponent(vmId)}/ova`);
  }

  acquireConsoleTicket(vmId: string) {
    return this.request<{ ticket: string; ws_path: string; expires_at: string; protocol: string }>(
      `/api/v1/vms/${encodeURIComponent(vmId)}/console-ticket`,
      { method: "POST" },
    );
  }

  // ---- OpenSDN Compilers & Backups ----
  exportNftables() {
    return this.request<{ ruleset: string; sha256: string; rules_count: number }>("/api/v1/firewall/export/nftables");
  }

  exportOvsFlows() {
    return this.request<{ script: string; sha256: string; flows_count: number }>("/api/v1/firewall/export/ovs");
  }

  pruneBackups(vmId?: string, retentionCount = 3) {
    return this.request<{ deleted_count: number; kept_count: number; freed_mb: number }>("/api/v1/backups/prune", {
      method: "POST",
      body: JSON.stringify({ vm_id: vmId, retention_count: retentionCount }),
    });
  }

  listDatastores(hostId?: string) {
    const q = hostId ? `?host_id=${encodeURIComponent(hostId)}` : "";
    return this.request<{ items: Array<Record<string, unknown>>; total: number }>(`/api/v1/datastores${q}`);
  }

  listNetworks(hostId?: string) {
    const q = hostId ? `?host_id=${encodeURIComponent(hostId)}` : "";
    return this.request<{ items: Array<Record<string, unknown>>; total: number }>(`/api/v1/networks${q}`);
  }

  browseDatastore(hostId: string, datastore: string, folder?: string) {
    const q = folder ? `?folder=${encodeURIComponent(folder)}` : "";
    return this.request<Record<string, unknown>>(
      `/api/v1/hosts/${encodeURIComponent(hostId)}/datastores/${encodeURIComponent(datastore)}/files${q}`,
    );
  }

  downloadDatastoreFile(hostId: string, datastore: string, filePath: string) {
    return this.requestBytes(
      `/api/v1/hosts/${encodeURIComponent(hostId)}/datastores/${encodeURIComponent(datastore)}/download?path=${encodeURIComponent(filePath)}`,
    );
  }

  uploadDatastoreFile(hostId: string, datastore: string, filePath: string, bytes: Uint8Array) {
    return this.request<Record<string, unknown>>(
      `/api/v1/hosts/${encodeURIComponent(hostId)}/datastores/${encodeURIComponent(datastore)}/upload?path=${encodeURIComponent(filePath)}`,
      {
        method: "PUT",
        headers: { "Content-Type": "application/octet-stream" },
        body: new Uint8Array(bytes),
      },
    );
  }

  deleteDatastoreFile(hostId: string, datastore: string, filePath: string) {
    return this.request<Record<string, unknown>>(
      `/api/v1/hosts/${encodeURIComponent(hostId)}/datastores/${encodeURIComponent(datastore)}/files?path=${encodeURIComponent(filePath)}`,
      { method: "DELETE" },
    );
  }

  listSnapshots(vmId: string, sync = false) {
    const q = sync ? "?sync=true" : "";
    return this.request<Record<string, unknown>>(`/api/v1/vms/${encodeURIComponent(vmId)}/snapshots${q}`);
  }

  createSnapshotWithOptions(
    vmId: string,
    payload: { name: string; description?: string; memory?: boolean; quiesce?: boolean },
  ) {
    return this.request<Record<string, unknown>>(`/api/v1/vms/${encodeURIComponent(vmId)}/snapshots`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  deleteSnapshot(vmId: string, snapshotId: string, removeChildren = false) {
    const q = removeChildren ? "?remove_children=true" : "";
    return this.request<Record<string, unknown>>(
      `/api/v1/vms/${encodeURIComponent(vmId)}/snapshots/${encodeURIComponent(snapshotId)}${q}`,
      {
        method: "DELETE",
        body: JSON.stringify({ remove_children: removeChildren }),
      },
    );
  }

  deleteAllSnapshots(vmId: string, consolidate = true) {
    const q = `?consolidate=${consolidate ? "true" : "false"}`;
    return this.request<Record<string, unknown>>(`/api/v1/vms/${encodeURIComponent(vmId)}/snapshots${q}`, {
      method: "DELETE",
      body: JSON.stringify({ consolidate }),
    });
  }

  consolidateVmDisks(vmId: string) {
    return this.request<Record<string, unknown>>(`/api/v1/vms/${encodeURIComponent(vmId)}/snapshots/consolidate`, {
      method: "POST",
      body: "{}",
    });
  }

  listMonitoringEvents(params?: { host_id?: string; vm_id?: string; limit?: number }) {
    const qs = new URLSearchParams();
    if (params?.host_id) qs.set("host_id", params.host_id);
    if (params?.vm_id) qs.set("vm_id", params.vm_id);
    if (params?.limit !== undefined) qs.set("limit", String(params.limit));
    const s = qs.toString();
    return this.request<Record<string, unknown>>(`/api/v1/monitoring/events${s ? `?${s}` : ""}`);
  }

  listVcenterTasks(hostId?: string, limit = 50) {
    const qs = new URLSearchParams({ limit: String(limit) });
    if (hostId) qs.set("host_id", hostId);
    return this.request<Record<string, unknown>>(`/api/v1/monitoring/vcenter-tasks?${qs.toString()}`);
  }

  listAlarms(hostId?: string) {
    const q = hostId ? `?host_id=${encodeURIComponent(hostId)}` : "";
    return this.request<Record<string, unknown>>(`/api/v1/monitoring/alarms${q}`);
  }

  acknowledgeAlarm(payload: { host_id: string; entity_type: string; entity_ref: string; alarm_ref: string }) {
    return this.request<Record<string, unknown>>("/api/v1/monitoring/alarms/acknowledge", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  queryPerformance(params: { entity_type: "vm" | "host"; entity_id: string; range_minutes?: number }) {
    const qs = new URLSearchParams({ entity_type: params.entity_type, entity_id: params.entity_id });
    if (params.range_minutes !== undefined) qs.set("range_minutes", String(params.range_minutes));
    return this.request<Record<string, unknown>>(`/api/v1/monitoring/performance?${qs.toString()}`);
  }

  markVmAsTemplate(vmId: string) {
    return this.request<Record<string, unknown>>(`/api/v1/vms/${encodeURIComponent(vmId)}/mark-template`, {
      method: "POST",
      body: "{}",
    });
  }

  markTemplateAsVm(vmId: string) {
    return this.request<Record<string, unknown>>(`/api/v1/vms/${encodeURIComponent(vmId)}/mark-vm`, {
      method: "POST",
      body: "{}",
    });
  }

  cloneToTemplate(vmId: string, name: string) {
    return this.request<Record<string, unknown>>(`/api/v1/vms/${encodeURIComponent(vmId)}/clone-template`, {
      method: "POST",
      body: JSON.stringify({ name }),
    });
  }

  deployFromTemplate(vmId: string, payload: Record<string, unknown>) {
    return this.request<Record<string, unknown>>(`/api/v1/vms/${encodeURIComponent(vmId)}/deploy-template`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  syncContentLibrary(hostId?: string) {
    return this.request<Record<string, unknown>>("/api/v1/content-library/sync", {
      method: "POST",
      body: JSON.stringify(hostId ? { host_id: hostId } : {}),
    });
  }

  deployContentLibraryItem(payload: Record<string, unknown>) {
    return this.request<Record<string, unknown>>("/api/v1/content-library/deploy", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  getVmHardware(vmId: string) {
    return this.request<Record<string, unknown>>(`/api/v1/vms/${encodeURIComponent(vmId)}/hardware`);
  }

  addVmNic(vmId: string, payload: Record<string, unknown>) {
    return this.request<Record<string, unknown>>(`/api/v1/vms/${encodeURIComponent(vmId)}/hardware/nics`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  updateVmNic(vmId: string, nicId: string, payload: Record<string, unknown>) {
    return this.request<Record<string, unknown>>(
      `/api/v1/vms/${encodeURIComponent(vmId)}/hardware/nics/${encodeURIComponent(nicId)}`,
      {
        method: "PATCH",
        body: JSON.stringify(payload),
      },
    );
  }

  deleteVmNic(vmId: string, nicId: string) {
    return this.request<Record<string, unknown>>(
      `/api/v1/vms/${encodeURIComponent(vmId)}/hardware/nics/${encodeURIComponent(nicId)}`,
      { method: "DELETE" },
    );
  }

  configureVmOptions(vmId: string, payload: Record<string, unknown>) {
    return this.request<Record<string, unknown>>(`/api/v1/vms/${encodeURIComponent(vmId)}/options`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    });
  }

  setHostMaintenance(hostId: string, enabled: boolean, opts?: Record<string, unknown>) {
    return this.request<Record<string, unknown>>(`/api/v1/hosts/${encodeURIComponent(hostId)}/maintenance`, {
      method: "POST",
      body: JSON.stringify({ ...(opts ?? {}), enabled }),
    });
  }

  powerEsxiHost(hostId: string, action: "reboot" | "shutdown", confirmHostName: string, force = false) {
    return this.request<Record<string, unknown>>(`/api/v1/hosts/${encodeURIComponent(hostId)}/esxi/power`, {
      method: "POST",
      body: JSON.stringify({ action, confirm_host_name: confirmHostName, force }),
    });
  }

  listEsxiServices(hostId: string) {
    return this.request<Record<string, unknown>>(`/api/v1/hosts/${encodeURIComponent(hostId)}/esxi/services`);
  }

  manageEsxiService(hostId: string, serviceKey: string, action: string, policy?: string) {
    return this.request<Record<string, unknown>>(
      `/api/v1/hosts/${encodeURIComponent(hostId)}/esxi/services/${encodeURIComponent(serviceKey)}`,
      {
        method: "POST",
        body: JSON.stringify(policy !== undefined ? { action, policy } : { action }),
      },
    );
  }

  listEsxiFirewall(hostId: string) {
    return this.request<Record<string, unknown>>(`/api/v1/hosts/${encodeURIComponent(hostId)}/esxi/firewall`);
  }

  updateEsxiFirewall(hostId: string, rulesetKey: string, payload: Record<string, unknown>) {
    return this.request<Record<string, unknown>>(
      `/api/v1/hosts/${encodeURIComponent(hostId)}/esxi/firewall/${encodeURIComponent(rulesetKey)}`,
      {
        method: "PATCH",
        body: JSON.stringify(payload),
      },
    );
  }

  deployOva(payload: Record<string, unknown>) {
    return this.request<Record<string, unknown>>("/api/v1/ova/deploy", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  createBackup(vmId: string, policy = "on-demand") {
    return this.request<Record<string, unknown>>("/api/v1/backups", {
      method: "POST",
      body: JSON.stringify({ vm_id: vmId, policy }),
    });
  }

  restoreBackup(backupId: string, name?: string) {
    return this.request<Record<string, unknown>>(`/api/v1/backups/${encodeURIComponent(backupId)}/restore`, {
      method: "POST",
      body: JSON.stringify(name !== undefined ? { name } : {}),
    });
  }

  storageMigrateVm(vmId: string, datastoreId: string) {
    return this.request<Record<string, unknown>>(`/api/v1/vms/${encodeURIComponent(vmId)}/storage-migrate`, {
      method: "POST",
      body: JSON.stringify({ datastore_id: datastoreId }),
    });
  }

  relocateVm(vmId: string, payload: Record<string, unknown>) {
    return this.request<Record<string, unknown>>(`/api/v1/vms/${encodeURIComponent(vmId)}/relocate`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  listRelocateTargets(hostId: string) {
    return this.request<Record<string, unknown>>(`/api/v1/hosts/${encodeURIComponent(hostId)}/relocate-targets`);
  }

  getHostMetadataCatalog(hostId: string) {
    return this.request<{ categories: unknown[]; tags: unknown[]; custom_fields: unknown[]; folders: unknown[] }>(
      `/api/v1/hosts/${encodeURIComponent(hostId)}/metadata-catalog`,
    );
  }

  manageHostMetadataCatalog(
    hostId: string,
    payload:
      | { action: "create_category" | "delete_category" | "create_tag" | "delete_tag" | "define_custom_field" | "remove_custom_field" | "create_folder" | "delete_folder"; [key: string]: unknown },
  ) {
    return this.request<Record<string, unknown>>(`/api/v1/hosts/${encodeURIComponent(hostId)}/metadata-catalog`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  getVmMetadata(vmId: string) {
    return this.request<{ vm_id: string; tags: unknown[]; custom_attributes: Array<Record<string, unknown>>; folder_ref: string; hardware_version: string }>(
      `/api/v1/vms/${encodeURIComponent(vmId)}/metadata`,
    );
  }

  manageVmMetadata(
    vmId: string,
    payload:
      | { action: "attach_tag" | "detach_tag"; tag_id: string }
      | { action: "set_custom_attribute"; key: number | string; value: string }
      | { action: "move_folder"; folder_ref: string },
  ) {
    return this.request<Record<string, unknown>>(`/api/v1/vms/${encodeURIComponent(vmId)}/metadata`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  createVmWithWizard(payload: {
    name: string;
    host_id: string;
    datastore_id: string;
    network_id: string;
    guest_os: string;
    vcpus: number;
    memory_mb: number;
    disk_gb: number;
    hardware_version?: "vmx-19" | "vmx-20" | "vmx-21";
    iso_datastore_path?: string;
    storage_policy_id?: string;
    folder_ref?: string;
    power_on?: boolean;
  }) {
    return this.request<Record<string, unknown>>("/api/v1/vms/wizard", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  upgradeVmHardware(vmId: string, version?: "vmx-19" | "vmx-20" | "vmx-21") {
    return this.request<Record<string, unknown>>(`/api/v1/vms/${encodeURIComponent(vmId)}/upgrade-hardware`, {
      method: "POST",
      body: JSON.stringify(version ? { version } : {}),
    });
  }

  getEsxiHealth(hostId: string, esxiHostRef?: string) {
    const query = esxiHostRef ? `?esxi_host_ref=${encodeURIComponent(esxiHostRef)}` : "";
    return this.request<{ sensors: unknown[]; cpu_status: Array<Record<string, unknown>>; memory_status: Array<Record<string, unknown>>; storage_status: Array<Record<string, unknown>>; overall_status: string }>(
      `/api/v1/hosts/${encodeURIComponent(hostId)}/esxi/health${query}`,
    );
  }

  getEsxiLogs(hostId: string, options: { esxiHostRef?: string; key?: string; start?: number; lines?: number } = {}) {
    const query = new URLSearchParams();
    if (options.esxiHostRef) query.set("esxi_host_ref", options.esxiHostRef);
    if (options.key) query.set("key", options.key);
    if (options.start !== undefined) query.set("start", String(options.start));
    if (options.lines !== undefined) query.set("lines", String(options.lines));
    const suffix = query.size ? `?${query}` : "";
    return this.request<
      { logs: Array<Record<string, unknown>> } | { key: string; line_start: number; line_end: number; lines: string[] }
    >(
      `/api/v1/hosts/${encodeURIComponent(hostId)}/esxi/logs${suffix}`,
    );
  }

  generateEsxiSupportBundle(hostId: string, payload: { include_default?: boolean; esxi_host_ref?: string } = {}) {
    return this.request<Record<string, unknown>>(`/api/v1/hosts/${encodeURIComponent(hostId)}/esxi/support-bundle`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  getVmwareLog(vmId: string, tailBytes?: number) {
    const query = tailBytes === undefined ? "" : `?tail_bytes=${encodeURIComponent(String(tailBytes))}`;
    return this.request<{ vm_id: string; log_path: string; content: string; size_bytes: number }>(
      `/api/v1/vms/${encodeURIComponent(vmId)}/logs/vmware${query}`,
    );
  }

  getVcenterResourcePools(hostId: string) {
    return this.request<{ pools: unknown[] }>(`/api/v1/hosts/${encodeURIComponent(hostId)}/vcenter-resource-pools`);
  }

  manageVcenterResourcePools(
    hostId: string,
    payload: { action: "create" | "update" | "move_vm" | "delete"; [key: string]: unknown },
  ) {
    return this.request<Record<string, unknown>>(`/api/v1/hosts/${encodeURIComponent(hostId)}/vcenter-resource-pools`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  getVcenterDrsRules(hostId: string) {
    return this.request<{ rules: unknown[] }>(`/api/v1/hosts/${encodeURIComponent(hostId)}/vcenter-drs-rules`);
  }

  manageVcenterDrsRules(
    hostId: string,
    payload: { action: "create" | "update" | "delete"; [key: string]: unknown },
  ) {
    return this.request<Record<string, unknown>>(`/api/v1/hosts/${encodeURIComponent(hostId)}/vcenter-drs-rules`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  getEsxiNetworking(hostId: string, esxiHostRef?: string) {
    const query = esxiHostRef ? `?esxi_host_ref=${encodeURIComponent(esxiHostRef)}` : "";
    return this.request<{ vswitches: unknown[]; portgroups: unknown[]; vnics: unknown[]; pnics: unknown[] }>(
      `/api/v1/hosts/${encodeURIComponent(hostId)}/esxi/networking${query}`,
    );
  }

  manageEsxiNetworking(
    hostId: string,
    payload: {
      action: "add_vswitch" | "update_vswitch" | "remove_vswitch" | "add_portgroup" | "update_portgroup" | "remove_portgroup" | "add_vnic" | "update_vnic" | "remove_vnic";
      [key: string]: unknown;
    },
  ) {
    return this.request<Record<string, unknown>>(`/api/v1/hosts/${encodeURIComponent(hostId)}/esxi/networking`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  relocateVmAcrossVcenters(
    vmId: string,
    payload: {
      target_host_id: string;
      target_datastore_ref: string;
      target_pool_ref?: string;
      target_esxi_host_ref?: string;
      target_folder_ref?: string;
      ssl_thumbprint?: string;
      target_username?: string;
      target_password?: string;
    },
  ) {
    return this.request<Record<string, unknown>>(`/api/v1/vms/${encodeURIComponent(vmId)}/cross-vcenter-relocate`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  getVmFaultTolerance(vmId: string) {
    return this.request<{ state: string; role: string; secondary_vm_ref: string | null; peer_host_ref: string | null; compatible: boolean }>(
      `/api/v1/vms/${encodeURIComponent(vmId)}/fault-tolerance`,
    );
  }

  manageVmFaultTolerance(
    vmId: string,
    payload: { action: "enable" | "turn_off"; secondary_host_ref?: string; datastore_ref?: string },
  ) {
    return this.request<Record<string, unknown>>(`/api/v1/vms/${encodeURIComponent(vmId)}/fault-tolerance`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  getVcenterDvs(hostId: string) {
    return this.request<{ host_id: string; driver: string; switches: unknown[] }>(
      `/api/v1/hosts/${encodeURIComponent(hostId)}/vcenter-dvs`,
    );
  }

  manageVcenterDvs(
    hostId: string,
    payload: {
      action: "create_dvs" | "reconfigure_dvs" | "delete_dvs" | "add_portgroup" | "reconfigure_portgroup" | "delete_portgroup" | "add_host" | "remove_host";
      [key: string]: unknown;
    },
  ) {
    return this.request<Record<string, unknown>>(`/api/v1/hosts/${encodeURIComponent(hostId)}/vcenter-dvs`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  getVcenterRbac(hostId: string) {
    return this.request<{ roles: unknown[]; permissions: unknown[]; role_mappings: unknown[] }>(
      `/api/v1/hosts/${encodeURIComponent(hostId)}/vcenter-rbac`,
    );
  }

  manageVcenterRbac(
    hostId: string,
    payload: {
      action: "create_role" | "update_role" | "delete_role" | "set_permission" | "remove_permission" | "check_privileges" | "set_role_mapping";
      [key: string]: unknown;
    },
  ) {
    return this.request<Record<string, unknown>>(`/api/v1/hosts/${encodeURIComponent(hostId)}/vcenter-rbac`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  getLinkedModeTopology(hostId?: string) {
    const query = hostId ? `?host_id=${encodeURIComponent(hostId)}` : "";
    return this.request<Record<string, unknown>>(`/api/v1/vcenter/linked-mode/topology${query}`);
  }

  manageLinkedMode(payload: {
    action: "federated_search" | "sync_all_nodes" | "create_replication_agreement" | "delete_replication_agreement";
    [key: string]: unknown;
  }) {
    return this.request<Record<string, unknown>>("/api/v1/vcenter/linked-mode/actions", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  // ---- AI-Native MCP JSON-RPC 2.0 ----
  mcpCall(name: string, args: Record<string, unknown> = {}) {
    return this.request<Record<string, unknown>>("/mcp", {
      method: "POST",
      body: JSON.stringify({ jsonrpc: "2.0", id: Date.now(), method: "tools/call", params: { name, arguments: args } }),
    });
  }
}
