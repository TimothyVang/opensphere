/**
 * A2A 1.0 gRPC binding, served by the official @a2a-js/sdk gRPC service (lf.a2a.v1.A2AService).
 *
 * The SDK owns protobuf encoding and gRPC status mapping; this adapter only bridges its request
 * handler interface onto OpenSphereA2aHandler. Requests and results cross the bridge as canonical
 * A2A 1.0 JSON via the SDK's own toJSON/fromJSON codecs, so every binding shares one task engine.
 * Auth: a Bearer token in the `authorization` metadata, verified before any handler runs.
 */
import { AsyncLocalStorage } from "node:async_hooks";
import * as grpc from "@grpc/grpc-js";
import {
  AgentCard,
  ListTaskPushNotificationConfigsResponse,
  ListTasksResponse,
  Message,
  StreamResponse,
  Task,
  TaskPushNotificationConfig,
  SendMessageRequest,
  GetTaskRequest,
  ListTasksRequest,
  CancelTaskRequest,
  GetTaskPushNotificationConfigRequest,
  ListTaskPushNotificationConfigsRequest,
  DeleteTaskPushNotificationConfigRequest,
} from "@a2a-js/sdk";
import * as A2AErrors from "@a2a-js/sdk/errors";
import { A2AService, grpcService } from "@a2a-js/sdk/server/grpc";
import { audienceAllows, type AuthPrincipal, type SsoService } from "../sso/oidc.js";
import { A2aError, type OpenSphereA2aHandler } from "./a2a-server.js";

type Json = Record<string, unknown>;

const ERROR_CLASS: Record<string, keyof typeof A2AErrors> = {
  TASK_NOT_FOUND: "TaskNotFoundError",
  TASK_NOT_CANCELABLE: "TaskNotCancelableError",
  PUSH_NOTIFICATION_NOT_SUPPORTED: "PushNotificationNotSupportedError",
  UNSUPPORTED_OPERATION: "UnsupportedOperationError",
  CONTENT_TYPE_NOT_SUPPORTED: "ContentTypeNotSupportedError",
  VERSION_NOT_SUPPORTED: "VersionNotSupportedError",
  INVALID_PARAMS: "RequestMalformedError",
  INVALID_REQUEST: "RequestMalformedError",
  METHOD_NOT_FOUND: "UnsupportedOperationError",
};

/** Our errors -> the SDK's typed A2A errors, which the SDK maps to the right gRPC status. */
function toSdkError(err: unknown): Error {
  if (err instanceof A2aError) {
    const name = ERROR_CLASS[err.reason];
    const Ctor = name ? (A2AErrors[name] as unknown as new (m: string) => Error) : undefined;
    if (Ctor) return new Ctor(err.message);
  }
  return err instanceof Error ? err : new Error(String(err));
}

class OpenSphereUser {
  constructor(readonly principal: AuthPrincipal | null) {}
  get isAuthenticated() {
    return this.principal !== null;
  }
  get userName() {
    return this.principal?.username ?? "";
  }
}

/** Per-call abort signal, so a streaming generator can stop when the client cancels. */
const callScope = new AsyncLocalStorage<{ signal: AbortSignal }>();

export interface A2aGrpcServer {
  target: string;
  close(): Promise<void>;
}

export async function startA2aGrpcServer(opts: {
  a2a: OpenSphereA2aHandler;
  sso: SsoService;
  issuer: () => string;
  host: string;
  port: number;
  tls?: { cert: Buffer; key: Buffer };
}): Promise<A2aGrpcServer> {
  const { a2a, sso } = opts;
  // Tokens audience-restricted to another resource (e.g. /mcp) are not valid for A2A.
  const a2aPrincipal = (auth: string): AuthPrincipal | null => {
    const p = sso.verifyBearer(auth);
    return p && audienceAllows(p, "a2a", opts.issuer()) ? p : null;
  };
  const principalOf = (ctx: { user?: unknown }): AuthPrincipal => {
    const p = (ctx.user as OpenSphereUser | undefined)?.principal;
    if (!p) throw new A2AErrors.RequestMalformedError("Missing or invalid bearer token");
    return p;
  };
  const call = async <T>(fn: () => Promise<T>): Promise<T> => {
    try {
      return await fn();
    } catch (err) {
      throw toSdkError(err);
    }
  };
  /** Bridges our callback-style stream into the async generator the SDK expects. */
  async function* streamOf(op: string, params: Json, principal: AuthPrincipal): AsyncGenerator<ReturnType<typeof StreamResponse.fromJSON>> {
    const started = await call(() => a2a.prepareStream(op, params, principal, "1.0"));
    const queue: Json[] = [];
    let wake: (() => void) | null = null;
    let finished = false;
    // The SDK only iterates; it never returns the generator on cancel, so stop it ourselves.
    const signal = callScope.getStore()?.signal;
    const onAbort = () => {
      started.cancel();
      finished = true;
      wake?.();
    };
    if (signal?.aborted) onAbort();
    signal?.addEventListener("abort", onAbort, { once: true });
    const done = started
      .run((ev) => {
        queue.push(ev);
        wake?.();
      })
      .finally(() => {
        finished = true;
        wake?.();
      });
    try {
      while (true) {
        while (queue.length) yield StreamResponse.fromJSON(queue.shift());
        if (finished) break;
        await new Promise<void>((r) => (wake = r));
        wake = null;
      }
      await done;
    } finally {
      signal?.removeEventListener("abort", onAbort);
      started.cancel();
    }
  }

  const requestHandler = {
    getAgentCard: async () => AgentCard.fromJSON(a2a.publicCard(opts.issuer())),
    getAuthenticatedExtendedAgentCard: async (_p: unknown, ctx: { user?: unknown }) => AgentCard.fromJSON(a2a.extendedCard(opts.issuer(), principalOf(ctx))),
    sendMessage: (params: ReturnType<typeof SendMessageRequest.fromJSON>, ctx: { user?: unknown }) =>
      call(async () => {
        const out = (await a2a.operate("SendMessage", SendMessageRequest.toJSON(params) as Json, principalOf(ctx), "1.0", opts.issuer())) as Json;
        return out.task ? Task.fromJSON(out.task) : Message.fromJSON(out.message);
      }),
    sendMessageStream: (params: ReturnType<typeof SendMessageRequest.fromJSON>, ctx: { user?: unknown }) =>
      streamOf("SendStreamingMessage", SendMessageRequest.toJSON(params) as Json, principalOf(ctx)),
    resubscribe: (params: { id: string }, ctx: { user?: unknown }) => streamOf("SubscribeToTask", { id: params.id }, principalOf(ctx)),
    getTask: (params: ReturnType<typeof GetTaskRequest.fromJSON>, ctx: { user?: unknown }) =>
      call(async () => Task.fromJSON(await a2a.operate("GetTask", GetTaskRequest.toJSON(params) as Json, principalOf(ctx), "1.0", opts.issuer()))),
    listTasks: (params: ReturnType<typeof ListTasksRequest.fromJSON>, ctx: { user?: unknown }) =>
      call(async () => ListTasksResponse.fromJSON(await a2a.operate("ListTasks", ListTasksRequest.toJSON(params) as Json, principalOf(ctx), "1.0", opts.issuer()))),
    cancelTask: (params: ReturnType<typeof CancelTaskRequest.fromJSON>, ctx: { user?: unknown }) =>
      call(async () => Task.fromJSON(await a2a.operate("CancelTask", CancelTaskRequest.toJSON(params) as Json, principalOf(ctx), "1.0", opts.issuer()))),
    createTaskPushNotificationConfig: (params: ReturnType<typeof TaskPushNotificationConfig.fromJSON>, ctx: { user?: unknown }) =>
      call(async () =>
        TaskPushNotificationConfig.fromJSON(await a2a.operate("CreateTaskPushNotificationConfig", TaskPushNotificationConfig.toJSON(params) as Json, principalOf(ctx), "1.0", opts.issuer())),
      ),
    getTaskPushNotificationConfig: (params: ReturnType<typeof GetTaskPushNotificationConfigRequest.fromJSON>, ctx: { user?: unknown }) =>
      call(async () =>
        TaskPushNotificationConfig.fromJSON(
          await a2a.operate("GetTaskPushNotificationConfig", GetTaskPushNotificationConfigRequest.toJSON(params) as Json, principalOf(ctx), "1.0", opts.issuer()),
        ),
      ),
    listTaskPushNotificationConfigs: (params: ReturnType<typeof ListTaskPushNotificationConfigsRequest.fromJSON>, ctx: { user?: unknown }) =>
      call(async () =>
        ListTaskPushNotificationConfigsResponse.fromJSON(
          await a2a.operate("ListTaskPushNotificationConfigs", ListTaskPushNotificationConfigsRequest.toJSON(params) as Json, principalOf(ctx), "1.0", opts.issuer()),
        ),
      ),
    deleteTaskPushNotificationConfig: (params: ReturnType<typeof DeleteTaskPushNotificationConfigRequest.fromJSON>, ctx: { user?: unknown }) =>
      call(async () => {
        await a2a.operate("DeleteTaskPushNotificationConfig", DeleteTaskPushNotificationConfigRequest.toJSON(params) as Json, principalOf(ctx), "1.0", opts.issuer());
      }),
  };

  const service = grpcService({
    requestHandler: requestHandler as never,
    userBuilder: async (c) => {
      const auth = c.metadata.get("authorization")[0];
      return new OpenSphereUser(typeof auth === "string" ? a2aPrincipal(auth) : null) as never;
    },
  }) as unknown as grpc.UntypedServiceImplementation;

  // Reject unauthenticated calls with UNAUTHENTICATED before the SDK runs (it would map to UNKNOWN).
  const guarded: grpc.UntypedServiceImplementation = {};
  for (const [name, impl] of Object.entries(service)) {
    guarded[name] = ((callObj: grpc.ServerUnaryCall<unknown, unknown> & grpc.ServerWritableStream<unknown, unknown>, cb?: grpc.sendUnaryData<unknown>) => {
      const auth = callObj.metadata.get("authorization")[0];
      if (typeof auth !== "string" || !a2aPrincipal(auth)) {
        const err = { code: grpc.status.UNAUTHENTICATED, details: "Provide a valid Bearer token in the authorization metadata" };
        if (cb) return cb(err as grpc.ServiceError, null);
        callObj.emit("error", err);
        return;
      }
      const ac = new AbortController();
      callObj.on?.("cancelled", () => ac.abort());
      return callScope.run({ signal: ac.signal }, () => (impl as (...a: unknown[]) => unknown)(callObj, cb));
    }) as grpc.UntypedHandleCall;
  }

  const server = new grpc.Server();
  server.addService(A2AService as unknown as grpc.ServiceDefinition, guarded);
  const creds = opts.tls ? grpc.ServerCredentials.createSsl(null, [{ cert_chain: opts.tls.cert, private_key: opts.tls.key }], false) : grpc.ServerCredentials.createInsecure();
  const port = await new Promise<number>((resolve, reject) => server.bindAsync(`${opts.host}:${opts.port}`, creds, (err, p) => (err ? reject(err) : resolve(p))));
  return {
    target: `${opts.host}:${port}`,
    close: () =>
      new Promise<void>((resolve) => {
        server.tryShutdown(() => resolve());
        setTimeout(() => {
          server.forceShutdown();
          resolve();
        }, 2000).unref();
      }),
  };
}
