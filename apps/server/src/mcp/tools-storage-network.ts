import crypto from "node:crypto";
import type { AuthPrincipal } from "../sso/oidc.js";
import type { McpToolDef } from "./mcp-server.js";
import {
  browseDatastoreFolder,
  deleteDatastoreFile,
  downloadDatastoreFile,
  normalizeDatastoreSubpath,
  uploadDatastoreFile,
  validateDatastoreName,
} from "../drivers/vcenter/storage-network.js";
import {
  DRY_RUN_PROP,
  SAFE_ID_PROP,
  type DryRunEnvelope,
  type ParityMcpModule,
  type ParityServerContext,
} from "../virtualization/parity-context.js";
import {
  checkDatastoreDeleteVmGuard,
  listDatastoresFromDb,
  listNetworksFromDb,
  resolveRemoteDatastoreName,
} from "../virtualization/vcenter-storage-network.js";

const MCP_INLINE_DOWNLOAD_MAX_BYTES = 4 * 1024 * 1024;
const BASE64_FORMAT_RE = /^[A-Za-z0-9+/]*={0,2}$/;

function decodeUploadPayload(args: Record<string, unknown>): {
  bytes: Buffer | null;
  error: string | null;
} {
  const hasBase64 = typeof args.content_base64 === "string";
  const hasText = typeof args.content_text === "string";

  if (!hasBase64 && !hasText) {
    return { bytes: null, error: "Provide either content_base64 or content_text" };
  }
  if (hasBase64 && hasText) {
    return { bytes: null, error: "Provide either content_base64 or content_text, not both" };
  }
  if (hasBase64) {
    const cleaned = String(args.content_base64).replace(/\s+/g, "");
    if (cleaned.length % 4 !== 0 || !BASE64_FORMAT_RE.test(cleaned)) {
      return { bytes: null, error: "content_base64 is not valid base64" };
    }
    return { bytes: Buffer.from(cleaned, "base64"), error: null };
  }
  return { bytes: Buffer.from(String(args.content_text), "utf8"), error: null };
}

const STORAGE_NETWORK_TOOLS: McpToolDef[] = [
  {
    name: "opensphere_list_datastores",
    title: "List Datastores",
    description:
      "List datastores with type, capacity, free space and whether they are reachable, including those synced from vCenter. Use it to choose a datastore_id for a new VM or a migration. Read-only.",
    minRole: "ReadOnly",
    mutating: false,
    openWorld: false,
    tags: ["vcenter", "storage"],
    inputSchema: {
      type: "object",
      properties: {
        host_id: {
          ...SAFE_ID_PROP,
          description: "Optional host ID to filter datastores synced from a specific host.",
        },
        ds_type: {
          type: "string",
          minLength: 1,
          maxLength: 32,
          description: "Optional datastore type filter (e.g. VMFS, NFS, NFS41, VSAN, VVOL).",
        },
        accessible_only: {
          type: "boolean",
          description: "When true, return only accessible datastores.",
        },
      },
      additionalProperties: false,
    },
    outputSchema: { type: "object" },
  },
  {
    name: "opensphere_list_networks",
    title: "List Networks and Portgroups",
    description:
      "List OpenSphere virtual networks and synced vCenter portgroups (STANDARD_PORTGROUP, DISTRIBUTED_PORTGROUP, OPAQUE_NETWORK), switch names, and VLAN IDs.",
    minRole: "ReadOnly",
    mutating: false,
    openWorld: false,
    tags: ["vcenter", "network"],
    inputSchema: {
      type: "object",
      properties: {
        host_id: {
          ...SAFE_ID_PROP,
          description: "Optional host ID to filter networks synced from a specific host.",
        },
        network_type: {
          type: "string",
          enum: ["STANDARD_PORTGROUP", "DISTRIBUTED_PORTGROUP", "OPAQUE_NETWORK"],
          description: "Optional vCenter portgroup/network type filter.",
        },
      },
      additionalProperties: false,
    },
    outputSchema: { type: "object" },
  },
  {
    name: "opensphere_browse_datastore",
    title: "Browse Datastore Folder",
    description:
      "List files and folders on a vCenter datastore. Use the paths with opensphere_register_vmx, opensphere_download_datastore_file or opensphere_delete_datastore_file. Read-only.",
    minRole: "ReadOnly",
    mutating: false,
    openWorld: true,
    tags: ["vcenter", "storage"],
    inputSchema: {
      type: "object",
      required: ["host_id", "datastore"],
      properties: {
        host_id: {
          ...SAFE_ID_PROP,
          description: "ID of the esxi-bridge host owning the datastore.",
        },
        datastore: {
          type: "string",
          minLength: 1,
          maxLength: 256,
          description: "Datastore name (e.g. datastore1) or OpenSphere datastore ID.",
        },
        folder: {
          type: "string",
          maxLength: 512,
          description: "Relative folder path inside the datastore (empty or omitted for root).",
        },
      },
      additionalProperties: false,
    },
    outputSchema: { type: "object" },
  },
  {
    name: "opensphere_upload_datastore_file",
    title: "Upload Datastore File",
    description:
      "Upload a file to a vCenter datastore, from base64 or plain text. Check the folder first with opensphere_browse_datastore. Supports dry_run=true.",
    minRole: "Administrator",
    mutating: true,
    destructive: true,
    openWorld: true,
    tags: ["vcenter", "storage"],
    inputSchema: {
      type: "object",
      required: ["host_id", "datastore", "path"],
      properties: {
        host_id: {
          ...SAFE_ID_PROP,
          description: "ID of the esxi-bridge host.",
        },
        datastore: {
          type: "string",
          minLength: 1,
          maxLength: 256,
          description: "Target datastore name or OpenSphere datastore ID.",
        },
        path: {
          type: "string",
          minLength: 1,
          maxLength: 512,
          description: "Destination relative path inside the datastore (e.g. ISOs/seed.iso).",
        },
        content_base64: {
          type: "string",
          maxLength: 8_388_608,
          description: "Base64-encoded file payload.",
        },
        content_text: {
          type: "string",
          maxLength: 8_388_608,
          description: "UTF-8 text file payload when content_base64 is omitted.",
        },
        content_type: {
          type: "string",
          minLength: 1,
          maxLength: 128,
          description: "Optional Content-Type header (default application/octet-stream).",
        },
        dry_run: DRY_RUN_PROP,
      },
      additionalProperties: false,
    },
    outputSchema: { type: "object" },
  },
  {
    name: "opensphere_download_datastore_file",
    title: "Download Datastore File",
    description:
      "Download a file from a vCenter datastore. Returns its SHA-256 and, up to 4 MiB, its content as base64. Find the path with opensphere_browse_datastore. Read-only.",
    minRole: "Operator",
    mutating: false,
    openWorld: true,
    tags: ["vcenter", "storage"],
    inputSchema: {
      type: "object",
      required: ["host_id", "datastore", "path"],
      properties: {
        host_id: {
          ...SAFE_ID_PROP,
          description: "ID of the esxi-bridge host.",
        },
        datastore: {
          type: "string",
          minLength: 1,
          maxLength: 256,
          description: "Source datastore name or OpenSphere datastore ID.",
        },
        path: {
          type: "string",
          minLength: 1,
          maxLength: 512,
          description: "Relative file path inside the datastore.",
        },
        max_bytes: {
          type: "integer",
          minimum: 1,
          maximum: 67_108_864,
          description: "Maximum allowed download byte size (default 64 MiB).",
        },
      },
      additionalProperties: false,
    },
    outputSchema: { type: "object" },
  },
  {
    name: "opensphere_delete_datastore_file",
    title: "Delete Datastore File",
    description:
      "Permanently delete a file or folder on a vCenter datastore. This cannot be undone and does not check whether a VM still needs the file. To remove a VM use opensphere_delete_vm. Supports dry_run=true.",
    minRole: "Administrator",
    mutating: true,
    destructive: true,
    openWorld: true,
    tags: ["vcenter", "storage"],
    inputSchema: {
      type: "object",
      required: ["host_id", "datastore", "path"],
      properties: {
        host_id: {
          ...SAFE_ID_PROP,
          description: "ID of the esxi-bridge host.",
        },
        datastore: {
          type: "string",
          minLength: 1,
          maxLength: 256,
          description: "Datastore name or OpenSphere datastore ID.",
        },
        path: {
          type: "string",
          minLength: 1,
          maxLength: 512,
          description: "Relative path inside the datastore to delete.",
        },
        dry_run: DRY_RUN_PROP,
      },
      additionalProperties: false,
    },
    outputSchema: { type: "object" },
  },
];

function planStorageNetworkDryRun(
  toolName: string,
  args: Record<string, unknown>,
  ctx: ParityServerContext,
): DryRunEnvelope | undefined {
  if (
    toolName !== "opensphere_upload_datastore_file" &&
    toolName !== "opensphere_delete_datastore_file"
  ) {
    return undefined;
  }

  const errors: string[] = [];
  const warnings: string[] = [];
  const hostId = String(args.host_id ?? "");
  const dsInput = String(args.datastore ?? "");
  const rawPath = String(args.path ?? "");

  const hostRow = ctx.db
    .prepare("SELECT id, name, address, driver, maintenance_mode FROM hosts WHERE id = ?")
    .get(hostId) as
    | { id: string; name: string; address: string; driver: string; maintenance_mode: number }
    | undefined;

  if (!hostRow) {
    errors.push(`Host ${hostId} not found`);
  } else if (hostRow.driver !== "esxi-bridge") {
    errors.push(`Host ${hostRow.name} uses driver ${hostRow.driver}; esxi-bridge is required`);
  }

  let remoteDsName = dsInput.trim();
  try {
    if (hostRow && hostRow.driver === "esxi-bridge") {
      remoteDsName = resolveRemoteDatastoreName(ctx, ctx.getHost(hostId), dsInput);
    } else {
      remoteDsName = validateDatastoreName(dsInput);
    }
  } catch (err) {
    errors.push(err instanceof Error ? err.message : String(err));
  }

  let cleanPath = "";
  try {
    cleanPath = normalizeDatastoreSubpath(rawPath, { allowEmpty: false, label: "path" });
  } catch (err) {
    errors.push(err instanceof Error ? err.message : String(err));
  }

  if (hostRow && remoteDsName) {
    const localDs = ctx.db
      .prepare("SELECT id, free_gb, accessible FROM datastores WHERE (id = ? OR name = ?) AND (host_id = ? OR host_id IS NULL)")
      .get(dsInput, remoteDsName, hostRow.id) as
      | { id: string; free_gb: number; accessible: number }
      | undefined;
    if (!localDs) {
      warnings.push(`Datastore "${remoteDsName}" has not been synced into local inventory yet`);
    } else if (Number(localDs.accessible) === 0) {
      errors.push(`Datastore "${remoteDsName}" is marked inaccessible`);
    }
  }

  if (toolName === "opensphere_upload_datastore_file") {
    const decoded = decodeUploadPayload(args);
    if (decoded.error) {
      errors.push(decoded.error);
    }
    const sizeBytes = decoded.bytes ? decoded.bytes.length : 0;
    const sha256 = decoded.bytes
      ? crypto.createHash("sha256").update(decoded.bytes).digest("hex")
      : null;
    const contentType =
      typeof args.content_type === "string" && args.content_type.trim()
        ? args.content_type.trim()
        : "application/octet-stream";

    return {
      valid: errors.length === 0,
      errors,
      warnings,
      plan: {
        action: "upload_datastore_file",
        host: hostRow ? { id: hostRow.id, name: hostRow.name, address: hostRow.address } : null,
        datastore: remoteDsName || null,
        path: cleanPath || null,
        target: remoteDsName && cleanPath ? `[${remoteDsName}] ${cleanPath}` : null,
        size_bytes: sizeBytes,
        sha256,
        content_type: contentType,
      },
    };
  }

  if (hostRow && cleanPath) {
    const guardReason = checkDatastoreDeleteVmGuard(ctx, hostRow.id, cleanPath);
    if (guardReason) {
      errors.push(guardReason);
    }
  }
  warnings.push("Deleting datastore files is permanent and cannot be undone.");

  return {
    valid: errors.length === 0,
    errors,
    warnings,
    plan: {
      action: "delete_datastore_file",
      host: hostRow ? { id: hostRow.id, name: hostRow.name, address: hostRow.address } : null,
      datastore: remoteDsName || null,
      path: cleanPath || null,
      would_delete: remoteDsName && cleanPath ? `[${remoteDsName}] ${cleanPath}` : null,
      irreversible: true,
    },
  };
}

async function executeStorageNetworkTool(
  toolName: string,
  args: Record<string, unknown>,
  ctx: ParityServerContext,
  principal: AuthPrincipal,
): Promise<unknown> {
  const actor = `agent:${principal.username}`;

  switch (toolName) {
    case "opensphere_list_datastores": {
      const hostId = typeof args.host_id === "string" ? args.host_id : undefined;
      const dsType = typeof args.ds_type === "string" ? args.ds_type : undefined;
      const accessibleOnly = args.accessible_only === true;
      const items = listDatastoresFromDb(ctx, { hostId, dsType, accessibleOnly });
      return { items, total: items.length };
    }

    case "opensphere_list_networks": {
      const hostId = typeof args.host_id === "string" ? args.host_id : undefined;
      const networkType = typeof args.network_type === "string" ? args.network_type : undefined;
      const items = listNetworksFromDb(ctx, { hostId, networkType });
      return { items, total: items.length };
    }

    case "opensphere_browse_datastore": {
      const host = ctx.getHost(String(args.host_id));
      if (host.driver !== "esxi-bridge") {
        throw new Error(`Host ${host.name} uses driver ${host.driver}; esxi-bridge is required`);
      }
      const remoteDsName = resolveRemoteDatastoreName(ctx, host, String(args.datastore));
      const cleanFolder = normalizeDatastoreSubpath(
        typeof args.folder === "string" ? args.folder : "",
        { allowEmpty: true, label: "folder" },
      );
      return browseDatastoreFolder(ctx.vcenterFor(host), host, remoteDsName, cleanFolder);
    }

    case "opensphere_upload_datastore_file": {
      const host = ctx.getHost(String(args.host_id));
      if (host.driver !== "esxi-bridge") {
        throw new Error(`Host ${host.name} uses driver ${host.driver}; esxi-bridge is required`);
      }
      const remoteDsName = resolveRemoteDatastoreName(ctx, host, String(args.datastore));
      const cleanPath = normalizeDatastoreSubpath(String(args.path), {
        allowEmpty: false,
        label: "path",
      });
      const decoded = decodeUploadPayload(args);
      if (decoded.error || !decoded.bytes) {
        throw new Error(decoded.error ?? "Invalid upload payload");
      }
      const contentType =
        typeof args.content_type === "string" && args.content_type.trim()
          ? args.content_type.trim()
          : "application/octet-stream";

      const uploaded = await uploadDatastoreFile(
        ctx.vcenterFor(host),
        host,
        remoteDsName,
        cleanPath,
        decoded.bytes,
        contentType,
      );
      ctx.sso.recordAudit(
        actor,
        "datastore.file.upload",
        `[${uploaded.datastore}] ${uploaded.path}`,
        "success",
        {
          host_id: host.id,
          datastore: uploaded.datastore,
          path: uploaded.path,
          size_bytes: uploaded.size_bytes,
          sha256: uploaded.sha256,
          dry_run: uploaded.dry_run,
        },
      );
      return {
        datastore: uploaded.datastore,
        path: uploaded.path,
        size_bytes: uploaded.size_bytes,
        sha256: uploaded.sha256,
        content_type: uploaded.content_type,
        dry_run: uploaded.dry_run,
        live_executed: uploaded.live_executed,
      };
    }

    case "opensphere_download_datastore_file": {
      const host = ctx.getHost(String(args.host_id));
      if (host.driver !== "esxi-bridge") {
        throw new Error(`Host ${host.name} uses driver ${host.driver}; esxi-bridge is required`);
      }
      const remoteDsName = resolveRemoteDatastoreName(ctx, host, String(args.datastore));
      const cleanPath = normalizeDatastoreSubpath(String(args.path), {
        allowEmpty: false,
        label: "path",
      });
      const maxBytes =
        typeof args.max_bytes === "number" ? args.max_bytes : 64 * 1024 * 1024;

      const downloaded = await downloadDatastoreFile(
        ctx.vcenterFor(host),
        host,
        remoteDsName,
        cleanPath,
        maxBytes,
      );
      const rawBytes = downloaded.bytes ?? Buffer.alloc(0);
      const inline = rawBytes.length <= MCP_INLINE_DOWNLOAD_MAX_BYTES;

      return {
        datastore: downloaded.datastore,
        path: downloaded.path,
        size_bytes: downloaded.size_bytes,
        sha256: downloaded.sha256,
        content_type: downloaded.content_type,
        inline,
        content_base64: inline ? rawBytes.toString("base64") : null,
      };
    }

    case "opensphere_delete_datastore_file": {
      const host = ctx.getHost(String(args.host_id));
      if (host.driver !== "esxi-bridge") {
        throw new Error(`Host ${host.name} uses driver ${host.driver}; esxi-bridge is required`);
      }
      const remoteDsName = resolveRemoteDatastoreName(ctx, host, String(args.datastore));
      const cleanPath = normalizeDatastoreSubpath(String(args.path), {
        allowEmpty: false,
        label: "path",
      });
      const guardReason = checkDatastoreDeleteVmGuard(ctx, host.id, cleanPath);
      if (guardReason) {
        ctx.sso.recordAudit(
          actor,
          "datastore.file.delete",
          `[${remoteDsName}] ${cleanPath}`,
          "denied",
          { host_id: host.id, reason: guardReason },
        );
        throw new Error(guardReason);
      }

      const delRes = await deleteDatastoreFile(
        ctx.vcenterFor(host),
        host,
        remoteDsName,
        cleanPath,
      );
      ctx.sso.recordAudit(
        actor,
        "datastore.file.delete",
        `[${remoteDsName}] ${cleanPath}`,
        "success",
        {
          host_id: host.id,
          datastore: remoteDsName,
          path: cleanPath,
          dry_run: delRes.dry_run,
        },
      );
      return {
        deleted: `[${remoteDsName}] ${cleanPath}`,
        datastore: remoteDsName,
        path: cleanPath,
        dry_run: delRes.dry_run,
        live_executed: delRes.live_executed,
      };
    }

    default:
      return undefined;
  }
}

export const storageNetworkMcpModule: ParityMcpModule = {
  tools: STORAGE_NETWORK_TOOLS,
  planDryRun: (toolName, args, ctx) => planStorageNetworkDryRun(toolName, args, ctx),
  execute: (toolName, args, ctx, principal) =>
    executeStorageNetworkTool(toolName, args, ctx, principal),
};
