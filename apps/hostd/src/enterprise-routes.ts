/**
 * Modular Enterprise HTTP Routes for opensphere-hostd (SPEC-01..SPEC-06 & SPEC-15/16) — Clean-Room MIT.
 * Keeps apps/hostd/src/index.ts compact while exposing metrics, capabilities, PCIe, lifecycle,
 * TLS hot-reload, SAN/multipath/shared-LVM, Ceph HA ops, ZFS scrub/health, enterprise networking, and VM PATCH.
 */
import type http from "node:http";
import type { HostVmRecord } from "./index.js";
import {
  collectHostMetrics,
  detectHostCpuCapabilities,
  inspectDatastoreMeta,
  listHostPciDevices,
  normalizeVmDisks,
} from "./compute-enterprise.js";
import { HostSanManager } from "./san.js";
import { SharedLvmManager } from "./lvm-shared.js";
import { HostEnterpriseNetworking } from "./network-enterprise.js";
import { applyHostUpdate, inspectHostUpdates, rollbackHostSlot } from "./lifecycle.js";
import * as cephStore from "./ceph.js";
import * as zfsStore from "./zfs.js";

export interface EnterpriseRouteContext {
  req: http.IncomingMessage;
  res: http.ServerResponse;
  pathname: string;
  url: URL;
  stateDir: string;
  vms: Map<string, HostVmRecord>;
  datastores: Record<string, string>;
  datastoreShared: Map<string, boolean>;
  san: HostSanManager;
  lvm: SharedLvmManager;
  netEnt: HostEnterpriseNetworking;
  readJsonBody: (req: http.IncomingMessage) => Promise<Record<string, unknown>>;
  sendJson: (res: http.ServerResponse, status: number, body: unknown) => void;
  persistState: () => void;
  saveProfile: () => void;
  addDatastore: (name: string, root: string, shared?: boolean) => Record<string, unknown>;
  resolveDiskPath: (id: string, datastore: unknown) => { diskPath: string; ds: string | null };
  ensureDisk: (diskPath: string, sizeGb: number, baseImage?: string | null) => Promise<void>;
  resizeDisk: (diskPath: string, currentSizeGb: number, newSizeGb: number) => Promise<void>;
  reloadTls?: (opts: { cert: string; key: string; ca?: string }) => { reloaded: boolean };
}

export async function handleEnterpriseHostdRoute(ctx: EnterpriseRouteContext): Promise<boolean> {
  const { req, res, pathname, sendJson, readJsonBody } = ctx;

  // ---- SPEC-01 / SPEC-14: Metrics, Capabilities & PCIe ----
  if (pathname === "/host/v1/metrics" && req.method === "GET") {
    sendJson(res, 200, collectHostMetrics(Array.from(ctx.vms.values()), ctx.datastores, ctx.datastoreShared));
    return true;
  }
  if (pathname === "/host/v1/capabilities" && req.method === "GET") {
    sendJson(res, 200, detectHostCpuCapabilities());
    return true;
  }
  if (pathname === "/host/v1/hardware/pci" && req.method === "GET") {
    sendJson(res, 200, { items: listHostPciDevices() });
    return true;
  }
  if (pathname === "/host/v1/storage" && req.method === "GET") {
    const dsOut: Record<string, unknown> = {};
    for (const [n, r] of Object.entries(ctx.datastores)) {
      dsOut[n] = inspectDatastoreMeta(n, r, ctx.datastoreShared.get(n));
    }
    sendJson(res, 200, { datastores: dsOut, zfs_pools: await zfsStore.poolStatus() });
    return true;
  }

  // ---- SPEC-16: Zero-downtime hostd TLS hot-reload ----
  if (pathname === "/host/v1/tls/reload" && req.method === "POST") {
    const b = await readJsonBody(req);
    if (!ctx.reloadTls) {
      sendJson(res, 409, { error: "hostd is not running in HTTPS/TLS mode" });
      return true;
    }
    if (!b.cert || !b.key) {
      sendJson(res, 400, { error: "cert and key PEM strings are required" });
      return true;
    }
    sendJson(res, 200, ctx.reloadTls({ cert: String(b.cert), key: String(b.key), ca: b.ca ? String(b.ca) : undefined }));
    return true;
  }

  // ---- SPEC-15: Native hostd OS Lifecycle & A/B Patching ----
  if (pathname === "/host/v1/lifecycle/updates" && req.method === "GET") {
    sendJson(res, 200, await inspectHostUpdates(ctx.stateDir));
    return true;
  }
  if (pathname === "/host/v1/lifecycle/apply" && req.method === "POST") {
    const b = await readJsonBody(req);
    sendJson(res, 200, await applyHostUpdate(ctx.stateDir, b as never));
    return true;
  }
  if (pathname === "/host/v1/lifecycle/rollback" && req.method === "POST") {
    sendJson(res, 200, rollbackHostSlot(ctx.stateDir));
    return true;
  }

  // ---- SPEC-02: Enterprise SAN (iSCSI, FC, NVMe-oF, DM-Multipath, Shared LVM) ----
  if (pathname === "/host/v1/storage/san/iscsi/discover" && req.method === "POST") {
    const b = await readJsonBody(req);
    sendJson(res, 200, { targets: await ctx.san.iscsiDiscover(b.portal as string) });
    return true;
  }
  if (pathname === "/host/v1/storage/san/iscsi/login" && req.method === "POST") {
    const b = await readJsonBody(req);
    sendJson(res, 200, await ctx.san.iscsiLogin(b as never));
    return true;
  }
  if (pathname === "/host/v1/storage/san/iscsi/logout" && req.method === "POST") {
    const b = await readJsonBody(req);
    sendJson(res, 200, await ctx.san.iscsiLogout(b.portal as string, b.iqn as string));
    return true;
  }
  if (pathname === "/host/v1/storage/san/iscsi/sessions" && req.method === "GET") {
    sendJson(res, 200, { items: await ctx.san.iscsiSessions() });
    return true;
  }
  if (pathname === "/host/v1/storage/san/fc" && req.method === "GET") {
    sendJson(res, 200, { items: ctx.san.listFcHbas() });
    return true;
  }
  if (pathname === "/host/v1/storage/san/fc/rescan" && req.method === "POST") {
    sendJson(res, 200, ctx.san.rescanFcHbas());
    return true;
  }
  if (pathname === "/host/v1/storage/san/nvme/discover" && req.method === "POST") {
    const b = await readJsonBody(req);
    sendJson(res, 200, await ctx.san.nvmeDiscover(b.addr as string, b.port === undefined ? 4420 : (b.port as number), b.transport === "rdma" ? "rdma" : "tcp"));
    return true;
  }
  if (pathname === "/host/v1/storage/san/nvme/connect" && req.method === "POST") {
    const b = await readJsonBody(req);
    sendJson(res, 200, await ctx.san.nvmeConnect(b as never));
    return true;
  }
  if (pathname === "/host/v1/storage/san/nvme/disconnect" && req.method === "POST") {
    const b = await readJsonBody(req);
    sendJson(res, 200, await ctx.san.nvmeDisconnect(b.nqn as string));
    return true;
  }
  if (pathname === "/host/v1/storage/multipath" && req.method === "GET") {
    sendJson(res, 200, { items: await ctx.san.listMultipath() });
    return true;
  }
  if (pathname === "/host/v1/storage/multipath/reload" && req.method === "POST") {
    sendJson(res, 200, await ctx.san.reloadMultipath());
    return true;
  }
  if (pathname === "/host/v1/storage/san/lvm-shared" && req.method === "POST") {
    const b = await readJsonBody(req);
    const created = await ctx.lvm.createSharedVg(String(b.vg_name || ""), (b.devices as string[]) || [], b.lock_type === "dlm" ? "dlm" : "sanlock");
    const ds = b.datastore ? ctx.addDatastore(String(b.datastore), created.datastore_root, true) : null;
    if (ds) ctx.saveProfile();
    sendJson(res, 201, { ...created, datastore: ds });
    return true;
  }

  // ---- SPEC-04: Ceph HA Mon/Mgr/EC/CephFS/OSD Remove + ZFS Scrub/Health ----
  if (pathname === "/host/v1/storage/ceph/mon/add" && req.method === "POST") {
    sendJson(res, 201, await cephStore.addMon(await readJsonBody(req)));
    return true;
  }
  if (pathname === "/host/v1/storage/ceph/mon/remove" && req.method === "POST") {
    const b = await readJsonBody(req);
    sendJson(res, 200, await cephStore.removeMon(String(b.mon_id || "")));
    return true;
  }
  if (pathname === "/host/v1/storage/ceph/mgr/add" && req.method === "POST") {
    const b = await readJsonBody(req);
    sendJson(res, 201, await cephStore.addMgr(b.mgr_id ? String(b.mgr_id) : undefined));
    return true;
  }
  if (pathname === "/host/v1/storage/ceph/osd/remove" && req.method === "POST") {
    const b = await readJsonBody(req);
    sendJson(res, 200, await cephStore.removeOsd(Number(b.osd_id)));
    return true;
  }
  if (pathname === "/host/v1/storage/ceph/ec-pool" && req.method === "POST") {
    sendJson(res, 201, await cephStore.createErasurePool(await readJsonBody(req)));
    return true;
  }
  if (pathname === "/host/v1/storage/ceph/fs" && req.method === "POST") {
    sendJson(res, 201, await cephStore.createCephFs(await readJsonBody(req)));
    return true;
  }
  const zfsAct = pathname.match(/^\/host\/v1\/storage\/zfs\/pools\/([^/]+)\/(scrub|health)$/);
  if (zfsAct) {
    const pool = decodeURIComponent(zfsAct[1]);
    if (zfsAct[2] === "scrub" && req.method === "POST") {
      const b = await readJsonBody(req);
      sendJson(res, 200, await zfsStore.scrubPool(pool, b.stop === true));
      return true;
    }
    if (zfsAct[2] === "health" && req.method === "GET") {
      sendJson(res, 200, await zfsStore.poolHealthDetailed(pool));
      return true;
    }
  }

  // ---- SPEC-03: Enterprise Networking (Bonds, VLANs, OVS DFW, EVPN, Anti-Spoof, QoS, SR-IOV, SPAN) ----
  if (pathname === "/host/v1/network/bonds" && req.method === "GET") {
    sendJson(res, 200, { items: ctx.netEnt.listBonds() });
    return true;
  }
  if (pathname === "/host/v1/network/bonds" && req.method === "POST") {
    sendJson(res, 201, await ctx.netEnt.configureBond((await readJsonBody(req)) as never));
    return true;
  }
  if (pathname === "/host/v1/network/vlans" && req.method === "POST") {
    sendJson(res, 200, await ctx.netEnt.configureVlanPort((await readJsonBody(req)) as never));
    return true;
  }
  if (pathname === "/host/v1/network/dfw/ovs" && req.method === "POST") {
    const b = await readJsonBody(req);
    sendJson(res, 200, await ctx.netEnt.applyOvsDfw(String(b.bridge || ""), (b.flows as never) || []));
    return true;
  }
  if (pathname === "/host/v1/network/evpn" && req.method === "POST") {
    const b = await readJsonBody(req);
    const frrConfig = ctx.netEnt.generateFrrEvpnConfig(b as never);
    sendJson(res, 200, { generated: true, frr_config: frrConfig });
    return true;
  }
  if (pathname === "/host/v1/network/anti-spoof" && req.method === "POST") {
    sendJson(res, 200, await ctx.netEnt.applyPortAntiSpoofing((await readJsonBody(req)) as never));
    return true;
  }
  if (pathname === "/host/v1/network/qos" && req.method === "POST") {
    sendJson(res, 200, await ctx.netEnt.applyPortQos((await readJsonBody(req)) as never));
    return true;
  }
  if (pathname === "/host/v1/network/sriov" && req.method === "POST") {
    const b = await readJsonBody(req);
    sendJson(res, 200, ctx.netEnt.configureSriovVfs(String(b.pci_address || ""), Number(b.num_vfs ?? 0)));
    return true;
  }
  if (pathname === "/host/v1/network/span" && req.method === "POST") {
    sendJson(res, 200, await ctx.netEnt.configureSpanMirror((await readJsonBody(req)) as never));
    return true;
  }

  // ---- SPEC-01: VM Hardware Reconfiguration (PATCH /host/v1/vms/:id) ----
  const patchVm = pathname.match(/^\/host\/v1\/vms\/([^/]+)$/);
  if (patchVm && req.method === "PATCH") {
    const vmId = decodeURIComponent(patchVm[1]);
    const vm = ctx.vms.get(vmId);
    if (!vm) {
      sendJson(res, 404, { error: `Host VM ${vmId} not found` });
      return true;
    }
    const b = await readJsonBody(req);
    const coldOnlyFields = [
      "vcpus",
      "memory_mb",
      "evc_mode",
      "vtpm",
      "secure_boot",
      "balloon",
      "pci_devices",
      "usb_devices",
      "numa",
      "disks",
      "disk_gb",
    ];
    const requestedCold = coldOnlyFields.filter((f) => b[f] !== undefined);
    if (requestedCold.length > 0 && (vm.power_state === "poweredOn" || vm.power_state === "migrating" || vm.power_state === "incoming")) {
      sendJson(res, 409, {
        error: `Cannot apply cold-only hardware changes (${requestedCold.join(", ")}) while VM ${vmId} is ${vm.power_state}; power off the VM first`,
      });
      return true;
    }

    const existingDisks = vm.disks?.length
      ? vm.disks
      : [{ id: "disk0", bus: "virtio-blk" as const, path: vm.disk_path, size_gb: vm.disk_gb, datastore: vm.datastore ?? null }];
    const prevById = new Map(existingDisks.map((d) => [d.id, d]));
    const prevByPath = new Map(existingDisks.map((d) => [d.path, d]));

    if (Array.isArray(b.disks)) {
      const normalized = normalizeVmDisks(
        b.disks,
        { disk_path: vm.disk_path, disk_gb: vm.disk_gb, datastore: vm.datastore },
        (diskId, ds) => ctx.resolveDiskPath(`${vm.id}-${diskId}`, ds).diskPath,
      );
      // Reject disk shrinks up front before mutating any storage
      for (const d of normalized) {
        const prev = prevById.get(d.id) ?? prevByPath.get(d.path);
        if (prev && d.size_gb < prev.size_gb) {
          sendJson(res, 400, { error: `Disk ${d.id} cannot be shrunk from ${prev.size_gb}G to ${d.size_gb}G` });
          return true;
        }
      }
      for (const d of normalized) {
        const prev = prevById.get(d.id) ?? prevByPath.get(d.path);
        if (prev) {
          if (d.size_gb > prev.size_gb) {
            await ctx.resizeDisk(d.path, prev.size_gb, d.size_gb);
          }
        } else {
          await ctx.ensureDisk(d.path, d.size_gb, d.id === "disk0" ? vm.base_image : null);
        }
      }
      vm.disks = normalized;
      vm.disk_gb = normalized[0].size_gb;
      vm.disk_path = normalized[0].path;
    } else if (b.disk_gb !== undefined) {
      const newGb = Math.max(1, Math.min(65536, Math.floor(Number(b.disk_gb))));
      if (newGb < vm.disk_gb) {
        sendJson(res, 400, { error: `Disk disk0 cannot be shrunk from ${vm.disk_gb}G to ${newGb}G` });
        return true;
      }
      if (newGb > vm.disk_gb) {
        await ctx.resizeDisk(vm.disk_path, vm.disk_gb, newGb);
        vm.disk_gb = newGb;
        if (vm.disks?.length) vm.disks[0] = { ...vm.disks[0], size_gb: newGb };
      }
    }

    if (b.vcpus !== undefined) vm.vcpus = Math.max(1, Math.min(256, Math.floor(Number(b.vcpus))));
    if (b.memory_mb !== undefined) vm.memory_mb = Math.max(256, Math.min(4_194_304, Math.floor(Number(b.memory_mb))));
    if (b.evc_mode !== undefined) vm.evc_mode = b.evc_mode ? (String(b.evc_mode) as HostVmRecord["evc_mode"]) : null;
    if (b.vtpm !== undefined) vm.vtpm = b.vtpm === true;
    if (b.secure_boot !== undefined) vm.secure_boot = b.secure_boot === true;
    if (b.balloon !== undefined) vm.balloon = b.balloon === true;
    if (Array.isArray(b.pci_devices)) vm.pci_devices = b.pci_devices as HostVmRecord["pci_devices"];
    if (Array.isArray(b.usb_devices)) vm.usb_devices = b.usb_devices as HostVmRecord["usb_devices"];
    if (b.numa !== undefined) vm.numa = b.numa as HostVmRecord["numa"];
    if (b.ha_protected !== undefined) vm.ha_protected = b.ha_protected === true;
    if (b.ha_priority !== undefined) vm.ha_priority = String(b.ha_priority) as HostVmRecord["ha_priority"];

    ctx.persistState();
    sendJson(res, 200, vm);
    return true;
  }

  return false;
}
