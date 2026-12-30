import {
  assertVcenterSafeId,
  xmlEscape,
  xmlTag,
  xmlUnescape,
  type VcenterTransport,
} from "./transport.js";
import type {
  DriverExecutionResult,
  HypervisorHost,
  HypervisorVmSpec,
  RemoteSnapshotNode,
  RemoteVmSnapshotTree,
  SnapshotCreateOptions,
  SnapshotDeleteOptions,
  VcenterSoapSession,
} from "./types.js";

interface BalancedTagBlock {
  innerXml: string;
  start: number;
  end: number;
}

/**
 * Depth-tracking scanner for vim25 recursive tags (`rootSnapshotList` / `childSnapshotList`)
 * where nested children repeat the outer tag name and would truncate regex matchers.
 */
function extractBalancedTagBlocks(xml: string, localTagName: string): BalancedTagBlock[] {
  const escaped = localTagName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const tokenRe = new RegExp(
    `<(?:[A-Za-z0-9_.-]+:)?${escaped}(?:\\s[^>]*?)?>|<\\/(?:[A-Za-z0-9_.-]+:)?${escaped}\\s*>`,
    "g",
  );
  const blocks: BalancedTagBlock[] = [];
  let depth = 0;
  let outerStart = 0;
  let innerStart = 0;

  for (const match of xml.matchAll(tokenRe)) {
    const token = match[0];
    const index = match.index ?? 0;
    if (token.startsWith("</")) {
      if (depth > 0) {
        depth -= 1;
        if (depth === 0) {
          blocks.push({
            innerXml: xml.slice(innerStart, index),
            start: outerStart,
            end: index + token.length,
          });
        }
      }
      continue;
    }

    if (token.endsWith("/>")) {
      if (depth === 0) {
        blocks.push({
          innerXml: "",
          start: index,
          end: index + token.length,
        });
      }
      continue;
    }

    if (depth === 0) {
      outerStart = index;
      innerStart = index + token.length;
    }
    depth += 1;
  }

  return blocks;
}

function stripBalancedBlocks(xml: string, blocks: BalancedTagBlock[]): string {
  if (blocks.length === 0) return xml;
  const parts: string[] = [];
  let cursor = 0;
  for (const block of blocks) {
    if (block.start > cursor) {
      parts.push(xml.slice(cursor, block.start));
    }
    cursor = block.end;
  }
  if (cursor < xml.length) {
    parts.push(xml.slice(cursor));
  }
  return parts.join("");
}

function readTextTag(xml: string, tag: string): string | null {
  const raw = xmlTag(xml, tag);
  return raw === null ? null : xmlUnescape(raw).trim();
}

function readBoolTag(xml: string, tag: string): boolean | null {
  const val = readTextTag(xml, tag);
  if (val === null || !val) return null;
  const lower = val.toLowerCase();
  if (lower === "true" || lower === "1") return true;
  if (lower === "false" || lower === "0") return false;
  return null;
}

function normalizeSnapshotPowerState(raw: string | null): "poweredOn" | "poweredOff" | "suspended" {
  const trimmed = (raw ?? "").trim();
  if (trimmed === "poweredOn" || trimmed.toUpperCase() === "POWERED_ON") return "poweredOn";
  if (trimmed === "suspended" || trimmed.toUpperCase() === "SUSPENDED") return "suspended";
  return "poweredOff";
}

function assertSnapshotName(raw: string): string {
  const trimmed = String(raw ?? "").trim();
  if (!trimmed || trimmed.length > 128 || /[\r\n\0]/.test(trimmed)) {
    throw new Error("Invalid snapshot name: must be 1-128 printable characters");
  }
  return trimmed;
}

function assertSnapshotDescription(raw: string | undefined): string {
  const value = String(raw ?? "");
  if (value.length > 2048 || /\0/.test(value)) {
    throw new Error("Invalid snapshot description: must be at most 2048 characters");
  }
  return value;
}

function extractCreatedSnapshotMoRef(resultXml: string): string | null {
  const trimmed = resultXml.trim();
  if (!trimmed) return null;
  const inner =
    xmlTag(trimmed, "val") ??
    xmlTag(trimmed, "ManagedObjectReference") ??
    xmlTag(trimmed, "returnval");
  const candidate = xmlUnescape(inner ?? trimmed).trim();
  if (!candidate || candidate.includes("<")) return null;
  return assertVcenterSafeId(candidate, "snapshot MoRef");
}

function parseSnapshotSubtree(
  nodeInnerXml: string,
  parentExternalId: string | null,
  currentSnapshotExternalId: string | null,
  out: RemoteSnapshotNode[],
): void {
  const childBlocks = extractBalancedTagBlocks(nodeInnerXml, "childSnapshotList");
  const ownXml = stripBalancedBlocks(nodeInnerXml, childBlocks);
  const rawRef = readTextTag(ownXml, "snapshot");
  if (!rawRef) return;

  const externalId = assertVcenterSafeId(rawRef, "snapshot MoRef");
  const name = readTextTag(ownXml, "name") ?? externalId;
  const description = xmlUnescape(xmlTag(ownXml, "description") ?? "");
  const createdAt = readTextTag(ownXml, "createTime") ?? new Date(0).toISOString();
  const powerState = normalizeSnapshotPowerState(readTextTag(ownXml, "state"));
  const quiesced = readBoolTag(ownXml, "quiesced") ?? false;
  // Read replaySupported so malformed values never leak into child parsing; vim25 encodes memory snapshots via state=poweredOn unless overridden.
  void readBoolTag(ownXml, "replaySupported");
  const explicitMemory = readBoolTag(ownXml, "memory") ?? readBoolTag(ownXml, "includeMemory");
  const includeMemory = explicitMemory !== null ? explicitMemory : powerState === "poweredOn";

  out.push({
    external_id: externalId,
    parent_external_id: parentExternalId,
    name,
    description,
    created_at: createdAt,
    power_state: powerState,
    quiesced,
    include_memory: includeMemory,
    is_current: currentSnapshotExternalId !== null && externalId === currentSnapshotExternalId,
  });

  for (const child of childBlocks) {
    if (child.innerXml.trim()) {
      parseSnapshotSubtree(child.innerXml, externalId, currentSnapshotExternalId, out);
    }
  }
}

export function parseVmSnapshotTreeXml(
  vmExternalId: string,
  snapshotInfoXml: string,
  consolidationNeeded: boolean,
): RemoteVmSnapshotTree {
  const rootBlocks = extractBalancedTagBlocks(snapshotInfoXml, "rootSnapshotList");
  const headerXml = stripBalancedBlocks(snapshotInfoXml, rootBlocks);
  const rawCurrent = readTextTag(headerXml, "currentSnapshot");
  const currentSnapshotExternalId = rawCurrent
    ? assertVcenterSafeId(rawCurrent, "currentSnapshot MoRef")
    : null;

  const snapshots: RemoteSnapshotNode[] = [];
  for (const root of rootBlocks) {
    if (root.innerXml.trim()) {
      parseSnapshotSubtree(root.innerXml, null, currentSnapshotExternalId, snapshots);
    }
  }

  return {
    vm_external_id: vmExternalId,
    current_snapshot_external_id: currentSnapshotExternalId,
    consolidation_needed: consolidationNeeded,
    snapshots,
  };
}

async function fetchSnapshotTreeInSession(
  soap: VcenterSoapSession,
  vmRef: string,
): Promise<RemoteVmSnapshotTree> {
  const objs = await soap.retrieveProps("VirtualMachine", [vmRef], [
    "snapshot",
    "runtime.consolidationNeeded",
  ]);
  const obj = objs[0];
  const snapshotXml = obj?.props.get("snapshot") ?? "";
  const consolidationNeeded = Boolean(obj?.bool("runtime.consolidationNeeded"));
  return parseVmSnapshotTreeXml(vmRef, snapshotXml, consolidationNeeded);
}

async function resolveSnapshotMoRefInSession(
  soap: VcenterSoapSession,
  vmRef: string,
  snapRefOrName: string,
): Promise<string> {
  const needle = String(snapRefOrName ?? "").trim();
  if (!needle) {
    throw new Error("Snapshot identifier must not be empty");
  }
  const tree = await fetchSnapshotTreeInSession(soap, vmRef);
  const byExternalId = tree.snapshots.find((s) => s.external_id === needle);
  if (byExternalId) {
    return assertVcenterSafeId(byExternalId.external_id, "snapshot MoRef");
  }
  const byName = tree.snapshots.filter((s) => s.name === needle);
  if (byName.length === 0) {
    throw new Error(`snapshot "${needle}" not found on ${vmRef}`);
  }
  if (byName.length > 1) {
    throw new Error(`${byName.length} snapshots named "${needle}" on ${vmRef}; refusing to guess`);
  }
  return assertVcenterSafeId(byName[0]!.external_id, "snapshot MoRef");
}

function extractTaskRef(taskResponseXml: string, opName: string): string {
  const raw = readTextTag(taskResponseXml, "returnval");
  if (!raw) {
    throw new Error(`vCenter ${opName} returned no task reference`);
  }
  return assertVcenterSafeId(raw, "task id");
}

export async function getVmSnapshotTree(
  transport: VcenterTransport,
  host: HypervisorHost,
  vm: HypervisorVmSpec,
): Promise<RemoteVmSnapshotTree> {
  const vmRef = transport.vmRef(vm);
  if (!transport.canExecuteLiveHttp()) {
    return {
      vm_external_id: vmRef,
      current_snapshot_external_id: null,
      consolidation_needed: false,
      snapshots: [],
    };
  }
  return transport.withSoap(host, (soap) => fetchSnapshotTreeInSession(soap, vmRef));
}

export async function createVmSnapshotWithOptions(
  transport: VcenterTransport,
  host: HypervisorHost,
  vm: HypervisorVmSpec,
  name: string,
  opts: SnapshotCreateOptions = {},
): Promise<DriverExecutionResult> {
  const vmRef = transport.vmRef(vm);
  const safeName = assertSnapshotName(name);
  const description = assertSnapshotDescription(opts.description);
  const memory = Boolean(opts.memory);
  const quiesce = Boolean(opts.quiesce);
  const commands: DriverExecutionResult["commands"] = [
    {
      cmd: "SOAP",
      args: [
        `${transport.baseUrl(host)}/sdk`,
        "CreateSnapshot_Task",
        vmRef,
        safeName,
        `memory=${memory}`,
        `quiesce=${quiesce}`,
      ],
    },
  ];

  if (!transport.canExecuteLiveHttp()) {
    return transport.dryRun(
      "createSnapshot",
      commands,
      `vCenter CreateSnapshot_Task "${safeName}" prepared for ${vmRef}`,
      { vm_external_id: vmRef, name: safeName, memory, quiesce },
    );
  }

  try {
    const out = await transport.withSoap(host, async (soap) => {
      const taskXml = await soap.call(
        `<vim25:CreateSnapshot_Task><vim25:_this type="VirtualMachine">${xmlEscape(vmRef)}</vim25:_this><vim25:name>${xmlEscape(safeName)}</vim25:name><vim25:description>${xmlEscape(description)}</vim25:description><vim25:memory>${memory}</vim25:memory><vim25:quiesce>${quiesce}</vim25:quiesce></vim25:CreateSnapshot_Task>`,
      );
      const taskId = extractTaskRef(taskXml, "CreateSnapshot_Task");
      const { resultXml } = await soap.waitTask(taskId);
      const snapshotExternalId = extractCreatedSnapshotMoRef(resultXml);
      return { taskId, snapshotExternalId };
    });

    return transport.okResult(
      "createSnapshot",
      commands,
      `vCenter CreateSnapshot_Task "${safeName}" on ${vmRef}: OK (${out.taskId})`,
      {
        task_id: out.taskId,
        vm_external_id: vmRef,
        memory,
        quiesce,
        ...(out.snapshotExternalId
          ? { external_id: out.snapshotExternalId, snapshot_external_id: out.snapshotExternalId }
          : {}),
      },
    );
  } catch (err: unknown) {
    return transport.failResult("createSnapshot", commands, err);
  }
}

export async function revertVmSnapshot(
  transport: VcenterTransport,
  host: HypervisorHost,
  vm: HypervisorVmSpec,
  snapRefOrName: string,
  suppressPowerOn = false,
): Promise<DriverExecutionResult> {
  const vmRef = transport.vmRef(vm);
  const target = String(snapRefOrName ?? "").trim();
  if (!target || /[\r\n\0]/.test(target)) {
    throw new Error("Invalid snapshot target");
  }
  const commands: DriverExecutionResult["commands"] = [
    {
      cmd: "SOAP",
      args: [`${transport.baseUrl(host)}/sdk`, "RevertToSnapshot_Task", vmRef, target],
    },
  ];

  if (!transport.canExecuteLiveHttp()) {
    return transport.dryRun(
      "revertSnapshot",
      commands,
      `vCenter RevertToSnapshot_Task "${target}" prepared for ${vmRef}`,
      { vm_external_id: vmRef, snapshot: target },
    );
  }

  try {
    const out = await transport.withSoap(host, async (soap) => {
      const snapRef = await resolveSnapshotMoRefInSession(soap, vmRef, target);
      const suppressXml = suppressPowerOn ? "<vim25:suppressPowerOn>true</vim25:suppressPowerOn>" : "";
      const taskXml = await soap.call(
        `<vim25:RevertToSnapshot_Task><vim25:_this type="VirtualMachineSnapshot">${xmlEscape(snapRef)}</vim25:_this>${suppressXml}</vim25:RevertToSnapshot_Task>`,
      );
      const taskId = extractTaskRef(taskXml, "RevertToSnapshot_Task");
      await soap.waitTask(taskId);
      return { taskId, snapRef };
    });

    return transport.okResult(
      "revertSnapshot",
      commands,
      `vCenter RevertToSnapshot_Task "${out.snapRef}" on ${vmRef}: OK (${out.taskId})`,
      { task_id: out.taskId, snapshot_external_id: out.snapRef },
    );
  } catch (err: unknown) {
    return transport.failResult("revertSnapshot", commands, err);
  }
}

export async function deleteVmSnapshotWithOptions(
  transport: VcenterTransport,
  host: HypervisorHost,
  vm: HypervisorVmSpec,
  snapRefOrName: string,
  opts: SnapshotDeleteOptions = {},
): Promise<DriverExecutionResult> {
  const vmRef = transport.vmRef(vm);
  const target = String(snapRefOrName ?? "").trim();
  if (!target || /[\r\n\0]/.test(target)) {
    throw new Error("Invalid snapshot target");
  }
  const removeChildren = Boolean(opts.remove_children);
  const commands: DriverExecutionResult["commands"] = [
    {
      cmd: "SOAP",
      args: [
        `${transport.baseUrl(host)}/sdk`,
        "RemoveSnapshot_Task",
        vmRef,
        target,
        `removeChildren=${removeChildren}`,
      ],
    },
  ];

  if (!transport.canExecuteLiveHttp()) {
    return transport.dryRun(
      "deleteSnapshot",
      commands,
      `vCenter RemoveSnapshot_Task "${target}" prepared for ${vmRef}`,
      { vm_external_id: vmRef, snapshot: target, remove_children: removeChildren },
    );
  }

  try {
    const out = await transport.withSoap(host, async (soap) => {
      const snapRef = await resolveSnapshotMoRefInSession(soap, vmRef, target);
      const taskXml = await soap.call(
        `<vim25:RemoveSnapshot_Task><vim25:_this type="VirtualMachineSnapshot">${xmlEscape(snapRef)}</vim25:_this><vim25:removeChildren>${removeChildren}</vim25:removeChildren><vim25:consolidate>true</vim25:consolidate></vim25:RemoveSnapshot_Task>`,
      );
      const taskId = extractTaskRef(taskXml, "RemoveSnapshot_Task");
      await soap.waitTask(taskId);
      return { taskId, snapRef };
    });

    return transport.okResult(
      "deleteSnapshot",
      commands,
      `vCenter RemoveSnapshot_Task "${out.snapRef}" on ${vmRef}: OK (${out.taskId})`,
      {
        task_id: out.taskId,
        snapshot_external_id: out.snapRef,
        remove_children: removeChildren,
      },
    );
  } catch (err: unknown) {
    return transport.failResult("deleteSnapshot", commands, err);
  }
}

export async function deleteAllVmSnapshots(
  transport: VcenterTransport,
  host: HypervisorHost,
  vm: HypervisorVmSpec,
  consolidate = true,
): Promise<DriverExecutionResult> {
  const vmRef = transport.vmRef(vm);
  const consolidateFlag = Boolean(consolidate);
  const commands: DriverExecutionResult["commands"] = [
    {
      cmd: "SOAP",
      args: [
        `${transport.baseUrl(host)}/sdk`,
        "RemoveAllSnapshots_Task",
        vmRef,
        `consolidate=${consolidateFlag}`,
      ],
    },
  ];

  if (!transport.canExecuteLiveHttp()) {
    return transport.dryRun(
      "deleteAllSnapshots",
      commands,
      `vCenter RemoveAllSnapshots_Task prepared for ${vmRef}`,
      { vm_external_id: vmRef, consolidate: consolidateFlag },
    );
  }

  try {
    const taskId = await transport.withSoap(host, async (soap) => {
      const taskXml = await soap.call(
        `<vim25:RemoveAllSnapshots_Task><vim25:_this type="VirtualMachine">${xmlEscape(vmRef)}</vim25:_this><vim25:consolidate>${consolidateFlag}</vim25:consolidate></vim25:RemoveAllSnapshots_Task>`,
      );
      const ref = extractTaskRef(taskXml, "RemoveAllSnapshots_Task");
      await soap.waitTask(ref);
      return ref;
    });

    return transport.okResult(
      "deleteAllSnapshots",
      commands,
      `vCenter RemoveAllSnapshots_Task on ${vmRef}: OK (${taskId})`,
      { task_id: taskId, vm_external_id: vmRef, consolidate: consolidateFlag },
    );
  } catch (err: unknown) {
    return transport.failResult("deleteAllSnapshots", commands, err);
  }
}

export async function consolidateVmDisks(
  transport: VcenterTransport,
  host: HypervisorHost,
  vm: HypervisorVmSpec,
): Promise<DriverExecutionResult> {
  const vmRef = transport.vmRef(vm);
  const commands: DriverExecutionResult["commands"] = [
    {
      cmd: "SOAP",
      args: [`${transport.baseUrl(host)}/sdk`, "ConsolidateVMDisks_Task", vmRef],
    },
  ];

  if (!transport.canExecuteLiveHttp()) {
    return transport.dryRun(
      "consolidateVmDisks",
      commands,
      `vCenter ConsolidateVMDisks_Task prepared for ${vmRef}`,
      { vm_external_id: vmRef },
    );
  }

  try {
    const taskId = await transport.withSoap(host, async (soap) => {
      const taskXml = await soap.call(
        `<vim25:ConsolidateVMDisks_Task><vim25:_this type="VirtualMachine">${xmlEscape(vmRef)}</vim25:_this></vim25:ConsolidateVMDisks_Task>`,
      );
      const ref = extractTaskRef(taskXml, "ConsolidateVMDisks_Task");
      await soap.waitTask(ref);
      return ref;
    });

    return transport.okResult(
      "consolidateVmDisks",
      commands,
      `vCenter ConsolidateVMDisks_Task on ${vmRef}: OK (${taskId})`,
      { task_id: taskId, vm_external_id: vmRef },
    );
  } catch (err: unknown) {
    return transport.failResult("consolidateVmDisks", commands, err);
  }
}
