import type { Tool } from "@ag-ui/core";

/**
 * AG-UI frontend tools: the assistant calls these to draw things in the chat (generative UI) or to change the console
 * view for the user. The server never runs them; the page does, when the TOOL_CALL_END event arrives.
 */
export const UI_TOOLS: Tool[] = [
  {
    name: "show_vms",
    description:
      "Show a table of VMs from the user's inventory in the chat. Filter instead of listing names when possible. Rows are clickable (opens the VM).",
    parameters: {
      type: "object",
      properties: {
        title: { type: "string" },
        power_state: { type: "string", enum: ["poweredOn", "poweredOff", "suspended"] },
        group: { type: "string", description: "Exact group name, e.g. Demo lab" },
        owner: { type: "string" },
        host: { type: "string", description: "Host name, e.g. lab-vcenter" },
        name_contains: { type: "string" },
        vm_ids: { type: "array", items: { type: "string" } },
        limit: { type: "integer", minimum: 1, maximum: 200 },
      },
      additionalProperties: false,
    },
  },
  {
    name: "show_table",
    description: "Show any small table (rows of text/numbers) in the chat.",
    parameters: {
      type: "object",
      required: ["columns", "rows"],
      properties: {
        title: { type: "string" },
        columns: { type: "array", items: { type: "string" }, maxItems: 8 },
        rows: { type: "array", items: { type: "array", items: { type: ["string", "number"] } }, maxItems: 100 },
      },
      additionalProperties: false,
    },
  },
  {
    name: "show_cards",
    description: "Show a row of big-number cards (counts, totals, health) in the chat. tone: good, warn, bad or neutral.",
    parameters: {
      type: "object",
      required: ["cards"],
      properties: {
        title: { type: "string" },
        cards: {
          type: "array",
          maxItems: 8,
          items: {
            type: "object",
            required: ["label", "value"],
            properties: { label: { type: "string" }, value: { type: ["string", "number"] }, hint: { type: "string" }, tone: { type: "string", enum: ["good", "warn", "bad", "neutral"] } },
          },
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: "show_chart",
    description: "Show a bar or pie chart in the chat (up to 12 slices/bars).",
    parameters: {
      type: "object",
      required: ["kind", "data"],
      properties: {
        title: { type: "string" },
        kind: { type: "string", enum: ["bar", "pie"] },
        data: { type: "array", maxItems: 12, items: { type: "object", required: ["label", "value"], properties: { label: { type: "string" }, value: { type: "number" } } } },
      },
      additionalProperties: false,
    },
  },
  {
    name: "show_steps",
    description: "Explain something as short numbered steps in the chat.",
    parameters: {
      type: "object",
      required: ["steps"],
      properties: { title: { type: "string" }, steps: { type: "array", items: { type: "string" }, maxItems: 12 } },
      additionalProperties: false,
    },
  },
  {
    name: "show_actions",
    description:
      "Offer buttons that run an OpenSphere tool when the user clicks and confirms (e.g. power on a VM). tool must be an opensphere_* tool; args its arguments.",
    parameters: {
      type: "object",
      required: ["actions"],
      properties: {
        title: { type: "string" },
        actions: {
          type: "array",
          maxItems: 6,
          items: {
            type: "object",
            required: ["label", "tool", "args"],
            properties: { label: { type: "string" }, tool: { type: "string" }, args: { type: "object" }, danger: { type: "boolean" } },
          },
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: "ui_select_vm",
    description: "Open a VM in the console (by id or exact name) so the user can see its details.",
    parameters: { type: "object", properties: { vm_id: { type: "string" }, name: { type: "string" } }, additionalProperties: false },
  },
  {
    name: "ui_open_tab",
    description: "Switch the console to a tab.",
    parameters: {
      type: "object",
      required: ["tab"],
      properties: { tab: { type: "string", enum: ["fleet", "console", "storage", "monitoring", "drs-sdn", "host-services", "ai-mcp", "content", "sso", "services"] } },
      additionalProperties: false,
    },
  },
  {
    name: "ui_filter_vms",
    description: "Filter the VM sidebar (by VM name, person or group). Empty string clears it.",
    parameters: { type: "object", required: ["query"], properties: { query: { type: "string" } }, additionalProperties: false },
  },
  {
    name: "ui_set_theme",
    description: "Switch the console between dark and light.",
    parameters: { type: "object", required: ["theme"], properties: { theme: { type: "string", enum: ["dark", "light"] } }, additionalProperties: false },
  },
  {
    name: "show_a2ui",
    description:
      "Render a declarative A2UI v1.0 component surface (flat adjacency-list components starting at id 'root' + optional dataModel bound via {'@path': '/...'}).",
    parameters: {
      type: "object",
      required: ["components"],
      properties: {
        title: { type: "string" },
        components: {
          type: "array",
          items: {
            type: "object",
            required: ["id", "component"],
            properties: {
              id: { type: "string" },
              component: { type: "string", enum: ["Column", "Row", "Card", "Text", "Metric", "Badge", "Button", "Divider"] },
              child: { type: "string" },
              children: { type: "array", items: { type: "string" } },
              text: {},
              label: {},
              value: {},
              tone: { type: "string", enum: ["good", "warn", "bad", "neutral"] },
              actionTool: { type: "string" },
              actionArgs: { type: "object" },
            },
          },
        },
        dataModel: { type: "object" },
      },
    },
  },
];

export const UI_TOOL_NAMES = new Set(UI_TOOLS.map((t) => t.name));

/** Plain-English past-tense labels for completed tool calls. */
export function friendlyTool(name: string): string {
  const map: Record<string, string> = {
    opensphere_inventory: "Read the inventory",
    opensphere_list_vms: "Looked up VMs",
    opensphere_power_vm: "Power action",
    opensphere_create_vm: "Create VM",
    opensphere_clone_vm: "Clone VM",
    opensphere_delete_vm: "Delete VM",
    opensphere_migrate_vm: "Move VM",
    opensphere_sync_host_inventory: "Refreshed from the host",
    opensphere_organize_vms: "Organized VMs",
    opensphere_sort_rules: "Sort rules",
    opensphere_drs_analyze: "Checked load balance",
    opensphere_create_backup: "Backup",
    opensphere_verify_audit: "Checked the audit log",
    opensphere_browse_datastore: "Browsed datastore",
    opensphere_list_vm_snapshots: "Listed VM snapshots",
    opensphere_consolidate_vm_disks: "Consolidated VM disks",
    opensphere_list_alarms: "Checked active alarms",
    opensphere_query_performance: "Queried performance metrics",
    opensphere_sync_content_library: "Synced content library",
    opensphere_get_vm_hardware: "Read VM hardware",
    opensphere_host_maintenance: "Host maintenance action",
    opensphere_relocate_vm: "Relocated VM",
    opensphere_export_vm_ova: "Exported VM OVA",
    opensphere_get_vm_devices: "Read VM devices",
    opensphere_manage_vm_device: "Manage VM device",
    opensphere_register_vmx: "Register VM from .vmx",
    opensphere_unregister_vm: "Unregister VM",
    opensphere_get_esxi_config: "Read ESXi configuration",
    opensphere_replace_esxi_certificate: "Replace ESXi certificate",
    opensphere_list_scheduled_tasks: "Listed scheduled tasks",
    opensphere_create_scheduled_task: "Create scheduled task",
    opensphere_acquire_vmrc_link: "Acquired VMRC link",
    opensphere_get_vm_metadata: "Read VM metadata",
    opensphere_manage_vm_metadata: "Manage VM metadata",
    opensphere_get_host_health_and_logs: "Read host health and logs",
    opensphere_export_diagnostic_bundle: "Export diagnostic bundle",
    opensphere_list_vcenter_pools_and_rules: "Listed resource pools and DRS rules",
    opensphere_manage_vcenter_pools_and_rules: "Manage resource pools and DRS rules",
    opensphere_get_esxi_networking: "Read ESXi networking",
    opensphere_manage_esxi_networking: "Manage ESXi networking",
    opensphere_get_vm_fault_tolerance: "Read VM fault tolerance",
    opensphere_manage_xvc_and_ft: "Manage cross-vCenter migration and fault tolerance",
    ui_select_vm: "Opened a VM",
    ui_open_tab: "Switched tab",
    ui_filter_vms: "Filtered the sidebar",
    ui_set_theme: "Changed the theme",
  };
  return map[name] ?? (name.startsWith("show_") ? "Drew a view" : name.replace(/^opensphere_/, "").replace(/_/g, " "));
}

const RUNNING_VERBS: Record<string, string> = {
  opensphere_inventory: "Reading inventory…",
  opensphere_list_vms: "Looking up VMs…",
  opensphere_power_vm: "Running power action…",
  opensphere_create_vm: "Creating VM…",
  opensphere_clone_vm: "Cloning VM…",
  opensphere_delete_vm: "Deleting VM…",
  opensphere_migrate_vm: "Moving VM…",
  opensphere_sync_host_inventory: "Refreshing from host…",
  opensphere_organize_vms: "Organizing VMs…",
  opensphere_drs_analyze: "Checking load balance…",
  opensphere_list_vm_snapshots: "Listing VM snapshots…",
  opensphere_list_alarms: "Checking active alarms…",
  opensphere_query_performance: "Querying performance metrics…",
  opensphere_get_vm_hardware: "Reading VM hardware…",
};

/** State-matched verbs per 04a-agent-ui.md (Running… -> Ran / Failed to run / Denied). */
export function friendlyToolState(name: string, state: "running" | "done" | "error" | "denied"): string {
  if (state === "running") {
    return RUNNING_VERBS[name] ?? (name.startsWith("show_") ? "Rendering view…" : `Running ${name.replace(/^opensphere_/, "").replace(/_/g, " ")}…`);
  }
  const doneLabel = friendlyTool(name);
  if (state === "denied") return `Denied: ${doneLabel.toLowerCase()}`;
  if (state === "error") return `Failed: ${doneLabel.toLowerCase()}`;
  return doneLabel;
}
