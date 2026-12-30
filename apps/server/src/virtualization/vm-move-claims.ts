/**
 * In-flight VM moves: the OpenDRS loop and evacuations must never migrate the same VM at the same time.
 * Claims are per database (one control plane process per DB) and live in memory only.
 */
import type { DatabaseSync } from "node:sqlite";

const vmMoves = new WeakMap<DatabaseSync, Map<string, { owner: string; done: Promise<void> }>>();

function movesOf(db: DatabaseSync): Map<string, { owner: string; done: Promise<void> }> {
  let m = vmMoves.get(db);
  if (!m) vmMoves.set(db, (m = new Map()));
  return m;
}

/**
 * Claim a VM for one migration. Returns a release function, or null when another mover (`owner` of the current claim)
 * is already moving it; `vmMoveInFlight` tells who and lets the caller wait for it to finish.
 */
export function claimVmMove(db: DatabaseSync, vmId: string, owner: string): (() => void) | null {
  const moves = movesOf(db);
  if (moves.has(vmId)) return null;
  let release!: () => void;
  const done = new Promise<void>((r) => (release = r));
  moves.set(vmId, { owner, done });
  let released = false;
  return () => {
    if (released) return;
    released = true;
    moves.delete(vmId);
    release();
  };
}

/** The current claim on a VM, if any. */
export function vmMoveInFlight(db: DatabaseSync, vmId: string): { owner: string; done: Promise<void> } | null {
  return movesOf(db).get(vmId) ?? null;
}

/** Wait until no other mover holds the VM, then claim it. */
export async function claimVmMoveWhenFree(db: DatabaseSync, vmId: string, owner: string): Promise<() => void> {
  const release = claimVmMove(db, vmId, owner);
  if (release) return release;
  await vmMoveInFlight(db, vmId)?.done;
  return claimVmMoveWhenFree(db, vmId, owner);
}
