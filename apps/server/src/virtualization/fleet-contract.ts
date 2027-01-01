export type FleetAction = "inspect" | "start" | "shutdown" | "snapshot" | "restore" | "guest";

export interface FleetRequest {
  action: FleetAction;
  vm_ids: string[];
  concurrency?: number;
  snapshot_name?: string;
  command?: string[];
  verify_command?: string[];
  checkpoint?: boolean;
  assignments?: { vm_id: string; command: string[] }[];
}

export interface FleetWorker {
  vm_id: string;
  name: string;
  driver: string;
  /** `unknown`: a driver call was submitted and its outcome is unconfirmed. The VM stays reserved until it is. */
  state: "pending" | "queued" | "running" | "verified" | "failed" | "unknown" | "cancelled" | "interrupted";
  steps: string[];
  evidence: string[];
  error?: string;
}

export interface FleetMission {
  id: string;
  request: FleetRequest;
  created_at: string;
  expires_at: string;
  actor: string;
  approved_by?: string;
  state: "pending" | "active" | "completed" | "failed" | "cancelled" | "expired" | "interrupted";
  workers: FleetWorker[];
}

export interface FleetStatus {
  paused: boolean;
  held_vm_ids: string[];
  missions: FleetMission[];
}
