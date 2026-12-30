/**
 * What hostd passes to feature route modules (guest-agent.ts, backup-stream.ts, hygiene.ts).
 *
 * `createHostdApp` calls each handler once, after authentication, inside its try/catch: a thrown error becomes a JSON
 * `{error}` reply (its `status` property when 4xx, else 400). A handler returns true when it answered the request and
 * false to let routing continue.
 */
import type { IncomingMessage, ServerResponse } from "node:http";
import type { HostVmRecord } from "./index.js";

export interface HostdRouteContext {
  readonly req: IncomingMessage;
  readonly res: ServerResponse;
  readonly url: URL;
  readonly pathname: string;
  readonly method: string;
  readonly hostId: string;
  readonly stateDir: string;
  /** datastore name -> root (absolute path, rbd:<pool> or zfs:<pool>/<dataset>). */
  readonly datastores: Readonly<Record<string, string>>;
  readonly vms: ReadonlyMap<string, HostVmRecord>;
  readJsonBody(): Promise<Record<string, unknown>>;
  sendJson(status: number, data: unknown): void;
}

/** Context for routes under /host/v1/vms/{id}/<sub>, for a VM that exists. */
export interface HostdVmRouteContext extends HostdRouteContext {
  readonly vm: HostVmRecord;
  /** Path after /host/v1/vms/{id}/, e.g. "guest/exec" or "backup/bitmaps". */
  readonly sub: string;
}

export type HostdRouteHandler = (ctx: HostdRouteContext) => Promise<boolean>;
export type HostdVmRouteHandler = (ctx: HostdVmRouteContext) => Promise<boolean>;
