import fs from "node:fs";
import path from "node:path";
import type { McpToolDef } from "./mcp-server.js";
import { parseOvfDiskDescriptors } from "../drivers/vcenter/ovf-nfc.js";
import type { AuthPrincipal } from "../sso/oidc.js";
import {
  DRY_RUN_PROP,
  SAFE_ID_PROP,
  type DryRunEnvelope,
  type ParityMcpModule,
  type ParityServerContext,
} from "../virtualization/parity-context.js";
import {
  createRealOrSimBackup,
  deployOvfOrOva,
  exportVmOvaRealOrSim,
  parseOvfMetadata,
  restoreRealBackup,
  unpackAndVerifyOvaBuffer,
} from "../virtualization/vcenter-ovf-backup.js";

const OVF_BACKUP_TOOLS: McpToolDef[] = [
  {
    name: "opensphere_export_vm_ova",
    title: "Export VM OVA archive",
    description:
      "Export a virtual machine (vCenter HttpNfcLease or simulator) into a standards-compliant POSIX USTAR .ova archive and return its filename, byte size, member file list, and SHA-256 digests.",
    minRole: "ReadOnly",
    mutating: false,
    openWorld: true,
    tags: ["vcenter", "ova", "backup", "read"],
    inputSchema: {
      type: "object",
      required: ["vm_id"],
      properties: {
        vm_id: SAFE_ID_PROP,
      },
      additionalProperties: false,
    },
    outputSchema: {
      type: "object",
      required: ["vm_id", "filename", "size_bytes", "files", "manifest_sha256", "archive_sha256"],
      properties: {
        vm_id: { type: "string" },
        filename: { type: "string" },
        size_bytes: { type: "integer" },
        files: { type: "array", items: { type: "string" } },
        manifest_sha256: { type: "string" },
        archive_sha256: { type: "string" },
      },
    },
  },
  {
    name: "opensphere_deploy_ovf_ova",
    title: "Deploy OVF or OVA package",
    description:
      "Import and deploy a DMTF OVF XML descriptor or base64-encoded POSIX USTAR .ova archive onto a target vCenter host (via OvfManager + ResourcePool.ImportVApp HttpNfcLease) or simulator host. Supports dry_run=true.",
    minRole: "Operator",
    mutating: true,
    openWorld: true,
    tags: ["vcenter", "ova", "provisioning"],
    inputSchema: {
      type: "object",
      required: ["name", "host_id"],
      properties: {
        name: { type: "string", minLength: 1, maxLength: 128 },
        host_id: SAFE_ID_PROP,
        ovf_xml: { type: "string", minLength: 20, maxLength: 1_048_576 },
        ova_base64: { type: "string", minLength: 16, maxLength: 67_108_864 },
        datastore_id: SAFE_ID_PROP,
        network_id: SAFE_ID_PROP,
        power_on: { type: "boolean" },
        allow_empty_disks: { type: "boolean" },
        dry_run: DRY_RUN_PROP,
      },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_backup_vm_real",
    title: "Capture disk-level VM backup",
    description:
      "Capture a SHA-256 verified disk-level .ova backup of a VM via vCenter HttpNfcLease (persisting the verified archive on disk) or simulator snapshot backup. Supports dry_run=true.",
    minRole: "Operator",
    mutating: true,
    openWorld: true,
    tags: ["vcenter", "backup"],
    inputSchema: {
      type: "object",
      required: ["vm_id"],
      properties: {
        vm_id: SAFE_ID_PROP,
        policy: { type: "string", minLength: 1, maxLength: 64 },
        dry_run: DRY_RUN_PROP,
      },
      additionalProperties: false,
    },
  },
  {
    name: "opensphere_restore_backup",
    title: "Restore VM backup",
    description:
      "Verify backup SHA-256 integrity on disk and restore a disk-backed .ova backup onto vCenter via HttpNfcLease (or simulator host). Supports dry_run=true.",
    minRole: "Operator",
    mutating: true,
    openWorld: true,
    tags: ["vcenter", "backup"],
    inputSchema: {
      type: "object",
      required: ["backup_id"],
      properties: {
        backup_id: SAFE_ID_PROP,
        name: { type: "string", minLength: 1, maxLength: 128 },
        host_id: SAFE_ID_PROP,
        dry_run: DRY_RUN_PROP,
      },
      additionalProperties: false,
    },
  },
];

function planOvfBackupDryRun(
  toolName: string,
  args: Record<string, unknown>,
  ctx: ParityServerContext,
): DryRunEnvelope | undefined {
  const errors: string[] = [];
  const warnings: string[] = [];
  let plan: Record<string, unknown> = {};

  if (toolName === "opensphere_deploy_ovf_ova") {
    const name = String(args.name ?? "").trim();
    const hostId = String(args.host_id ?? "");
    const hostRow = ctx.db
      .prepare("SELECT id, name, driver, maintenance_mode, status FROM hosts WHERE id = ?")
      .get(hostId) as
      | { id: string; name: string; driver: string; maintenance_mode: number; status: string }
      | undefined;

    if (!hostRow) {
      errors.push(`Host ${hostId} not found`);
    } else {
      if (Number(hostRow.maintenance_mode) === 1) {
        errors.push(`Host ${hostRow.name} is in maintenance mode`);
      }
      if (hostRow.driver !== "esxi-bridge" && hostRow.driver !== "simulator") {
        errors.push(`OVF/OVA deployment is not supported on ${hostRow.driver} hosts`);
      }
      if (hostRow.driver === "esxi-bridge") {
        warnings.push(`Deploying onto ${hostRow.name} contacts vCenter OvfManager + HttpNfcLease`);
      }
    }

    if (typeof args.datastore_id === "string" && args.datastore_id) {
      const ds = ctx.db
        .prepare("SELECT id, name FROM datastores WHERE id = ? OR external_id = ? OR name = ? LIMIT 1")
        .get(args.datastore_id, args.datastore_id, args.datastore_id) as { id: string; name: string } | undefined;
      if (!ds) errors.push(`Datastore ${args.datastore_id} not found`);
    }

    if (typeof args.network_id === "string" && args.network_id) {
      const net = ctx.db
        .prepare("SELECT id, name FROM networks WHERE id = ? OR external_id = ? OR name = ? LIMIT 1")
        .get(args.network_id, args.network_id, args.network_id) as { id: string; name: string } | undefined;
      if (!net) errors.push(`Network ${args.network_id} not found`);
    }

    const existingVm = ctx.db.prepare("SELECT id FROM vms WHERE name = ? LIMIT 1").get(name) as { id: string } | undefined;
    if (existingVm) {
      warnings.push(`A VM named ${name} already exists`);
    }

    let sourceFormat: "ova_base64" | "ovf_xml" | "missing" = "missing";
    let parsedMeta: Record<string, unknown> | null = null;

    if (typeof args.ova_base64 === "string" && args.ova_base64.trim().length > 0) {
      sourceFormat = "ova_base64";
      try {
        const unpacked = unpackAndVerifyOvaBuffer(Buffer.from(args.ova_base64.trim(), "base64"));
        parsedMeta = {
          ovf_filename: unpacked.ovf_filename,
          disks_count: unpacked.disks.length,
          manifest_sha256: unpacked.manifest_sha256,
          ...unpacked.meta,
        };
      } catch (err: unknown) {
        errors.push(err instanceof Error ? err.message : String(err));
      }
    } else if (typeof args.ovf_xml === "string" && args.ovf_xml.trim().length > 0) {
      sourceFormat = "ovf_xml";
      const xml = args.ovf_xml.trim();
      if (!xml.includes("Envelope") && !xml.includes("VirtualSystem")) {
        errors.push("Invalid OVF XML descriptor: missing <Envelope> or <VirtualSystem>");
      } else {
        parsedMeta = { ...parseOvfMetadata(xml), disks_count: 0 };
        if (hostRow?.driver === "esxi-bridge" && !args.allow_empty_disks) {
          const missingDisk = parseOvfDiskDescriptors(xml).find((d) => d.fileRef.length > 0);
          if (missingDisk) {
            errors.push(
              `OVF descriptor references external disk file "${missingDisk.href || missingDisk.fileRef}" which was not provided; upload a complete .ova archive or set allow_empty_disks=true`,
            );
          }
        }
      }
    } else {
      errors.push("Either ovf_xml or ova_base64 must be provided");
    }

    plan = {
      vm_name: name,
      target_host: hostRow ? { id: hostRow.id, name: hostRow.name, driver: hostRow.driver } : null,
      datastore_id: args.datastore_id ?? null,
      network_id: args.network_id ?? null,
      power_on: Boolean(args.power_on),
      allow_empty_disks: Boolean(args.allow_empty_disks),
      source_format: sourceFormat,
      package: parsedMeta,
    };
    return { valid: errors.length === 0, errors, warnings, plan };
  }

  if (toolName === "opensphere_backup_vm_real") {
    const vmId = String(args.vm_id ?? "");
    const vmRow = ctx.db
      .prepare("SELECT id, name, host_id, disk_gb, external_id FROM vms WHERE id = ?")
      .get(vmId) as
      | { id: string; name: string; host_id: string; disk_gb: number; external_id: string | null }
      | undefined;

    if (!vmRow) {
      errors.push(`VM ${vmId} not found`);
    } else {
      const hostRow = ctx.db.prepare("SELECT id, name, driver FROM hosts WHERE id = ?").get(vmRow.host_id) as
        | { id: string; name: string; driver: string }
        | undefined;
      if (!hostRow) {
        errors.push(`Host ${vmRow.host_id} not found`);
      } else if (hostRow.driver !== "esxi-bridge" && hostRow.driver !== "simulator") {
        errors.push(`Disk backup is not supported on ${hostRow.driver} hosts`);
      } else if (hostRow.driver === "esxi-bridge") {
        warnings.push(
          `Streams VMDK disk(s) from vCenter ${hostRow.name} via HttpNfcLease into ${path.join(ctx.dataDir, "backups-ova")}`,
        );
      }
      plan = {
        vm: { id: vmRow.id, name: vmRow.name, disk_gb: vmRow.disk_gb, external_id: vmRow.external_id },
        host: hostRow ? { id: hostRow.id, name: hostRow.name, driver: hostRow.driver } : null,
        policy: String(args.policy ?? "agent-triggered"),
        mode: hostRow?.driver === "esxi-bridge" ? "http_nfc_ova_archive" : "simulator_snapshot",
      };
    }
    return { valid: errors.length === 0, errors, warnings, plan };
  }

  if (toolName === "opensphere_restore_backup") {
    const backupId = String(args.backup_id ?? "");
    const bkp = ctx.db.prepare("SELECT * FROM backups WHERE id = ?").get(backupId) as Record<string, unknown> | undefined;
    if (!bkp) {
      errors.push(`Backup ${backupId} not found`);
      return { valid: false, errors, warnings, plan: { backup_id: backupId } };
    }

    let origHostId = "";
    try {
      const parsed = JSON.parse(String(bkp.snapshot_state)) as { host_id?: string };
      origHostId = String(parsed.host_id ?? "");
    } catch {
      errors.push(`Backup ${backupId} has malformed snapshot_state metadata`);
    }

    const targetHostId = typeof args.host_id === "string" && args.host_id ? args.host_id : origHostId;
    const hostRow = targetHostId
      ? (ctx.db
          .prepare("SELECT id, name, driver, maintenance_mode FROM hosts WHERE id = ?")
          .get(targetHostId) as
          | { id: string; name: string; driver: string; maintenance_mode: number }
          | undefined)
      : undefined;

    if (!hostRow) {
      errors.push(`Target host ${targetHostId || "(unknown)"} not found`);
    } else {
      if (Number(hostRow.maintenance_mode) === 1) {
        errors.push(`Target host ${hostRow.name} is in maintenance mode`);
      }
      if (hostRow.driver !== "esxi-bridge" && hostRow.driver !== "simulator") {
        errors.push(`Backup restore is not supported onto ${hostRow.driver} hosts`);
      }
    }

    const archivePath = typeof bkp.archive_path === "string" && bkp.archive_path ? bkp.archive_path : null;
    if (archivePath) {
      const backupsRoot = path.resolve(ctx.dataDir, "backups-ova");
      const resolved = path.resolve(archivePath);
      const rel = path.relative(backupsRoot, resolved);
      if (!rel || rel.startsWith("..") || path.isAbsolute(rel)) {
        errors.push("Backup archive path falls outside the managed backups-ova directory");
      } else if (!fs.existsSync(resolved)) {
        errors.push(`Backup archive file is missing on disk for ${backupId}`);
      }
    } else if (hostRow && hostRow.driver !== "simulator") {
      errors.push(`Backup ${backupId} has no .ova disk archive and cannot be restored onto ${hostRow.driver}`);
    }

    const desiredName =
      typeof args.name === "string" && args.name.trim() ? args.name.trim() : `${String(bkp.vm_name)}-restored`;
    const dup = ctx.db.prepare("SELECT id FROM vms WHERE name = ? LIMIT 1").get(desiredName) as { id: string } | undefined;
    if (dup) warnings.push(`A VM named ${desiredName} already exists`);

    plan = {
      backup: {
        id: bkp.id,
        vm_id: bkp.vm_id,
        vm_name: bkp.vm_name,
        size_mb: bkp.size_mb,
        sha256: bkp.sha256,
        has_ova_archive: Boolean(archivePath),
      },
      restored_vm_name: desiredName,
      target_host: hostRow ? { id: hostRow.id, name: hostRow.name, driver: hostRow.driver } : null,
    };
    return { valid: errors.length === 0, errors, warnings, plan };
  }

  return undefined;
}

export const ovfBackupMcpModule: ParityMcpModule = {
  tools: OVF_BACKUP_TOOLS,
  planDryRun: planOvfBackupDryRun,
  async execute(
    toolName: string,
    args: Record<string, unknown>,
    ctx: ParityServerContext,
    principal: AuthPrincipal,
  ): Promise<unknown> {
    const actor = `agent:${principal.username}`;

    switch (toolName) {
      case "opensphere_export_vm_ova": {
        const vmId = String(args.vm_id);
        const ova = await exportVmOvaRealOrSim(ctx, vmId, actor);
        return {
          vm_id: vmId,
          filename: ova.filename,
          size_bytes: ova.sizeBytes,
          files: ova.files,
          manifest_sha256: ova.manifestSha256,
          archive_sha256: ova.archiveSha256,
        };
      }

      case "opensphere_deploy_ovf_ova": {
        const vm = await deployOvfOrOva(
          ctx,
          {
            name: String(args.name),
            host_id: String(args.host_id),
            datastore_id: typeof args.datastore_id === "string" ? args.datastore_id : undefined,
            network_id: typeof args.network_id === "string" ? args.network_id : undefined,
            power_on: Boolean(args.power_on),
            allow_empty_disks: Boolean(args.allow_empty_disks),
            ovf_xml: typeof args.ovf_xml === "string" ? args.ovf_xml : undefined,
            ova_base64: typeof args.ova_base64 === "string" ? args.ova_base64 : undefined,
          },
          actor,
        );
        return { deployed_vm: vm };
      }

      case "opensphere_backup_vm_real": {
        const vmId = String(args.vm_id);
        const policy = typeof args.policy === "string" && args.policy ? args.policy : "agent-triggered";
        const realBkp = await createRealOrSimBackup(ctx, vmId, policy, actor);
        if (realBkp !== undefined) {
          return { backup: realBkp, mode: "http_nfc_ova_archive" };
        }
        const simBkp = ctx.sdn.createBackup(vmId, policy, actor);
        return { backup: simBkp, mode: "simulator_snapshot" };
      }

      case "opensphere_restore_backup": {
        const backupId = String(args.backup_id);
        const name = typeof args.name === "string" && args.name.trim() ? args.name.trim() : undefined;
        const hostId = typeof args.host_id === "string" && args.host_id.trim() ? args.host_id.trim() : undefined;
        const restored = await restoreRealBackup(ctx, backupId, name, hostId, actor);
        return { restored_vm: restored };
      }

      default:
        return undefined;
    }
  },
};
