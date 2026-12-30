import React from "react";
import type { WorkflowPanelProps } from "./types";
import { ProxmoxWorkflow } from "./proxmox";
import { EvacuationWorkflow } from "./evacuation";
import { GuestExecWorkflow } from "./guest-exec";
import { HygieneWorkflow } from "./hygiene";
import { BackupStreamWorkflow } from "./backup-stream";

export type { WorkflowPanelProps } from "./types";

/** The "Workflows" tab: one panel per operator-workflow feature, each in its own file. */
export function WorkflowsView(props: WorkflowPanelProps) {
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <EvacuationWorkflow {...props} />
      <HygieneWorkflow {...props} />
      <BackupStreamWorkflow {...props} />
      <GuestExecWorkflow {...props} />
      <ProxmoxWorkflow {...props} />
    </div>
  );
}
