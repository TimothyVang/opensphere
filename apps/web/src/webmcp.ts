/**
 * WebMCP (W3C Web Machine Learning CG draft, 2026-11-19): exposes the signed-in user's OpenSphere tools
 * to browser agents through document.modelContext.registerTool(). Tools are the same role-filtered
 * catalog the MCP endpoint serves, executed by calling /mcp with the console's own session token, so a
 * browser agent can never do more than the person who is signed in.
 *
 * Registration follows the session: tools appear after sign-in, are replaced when the user changes,
 * and are unregistered (via AbortSignal, the spec's only removal mechanism) on sign-out.
 */

interface WebMcpToolDescriptor {
  name: string;
  title?: string;
  description: string;
  inputSchema?: Record<string, unknown>;
  outputSchema?: Record<string, unknown>;
  annotations?: { readOnlyHint?: boolean; untrustedContentHint?: boolean; consequentialHint?: boolean };
  execute: (input: Record<string, unknown>, options: { signal: AbortSignal }) => Promise<unknown>;
}

interface ModelContextLike {
  registerTool(tool: WebMcpToolDescriptor, options?: { signal?: AbortSignal }): Promise<void> | void;
}

interface McpTool {
  name: string;
  title?: string;
  description: string;
  inputSchema?: Record<string, unknown>;
  outputSchema?: Record<string, unknown>;
  annotations?: { readOnlyHint?: boolean; destructiveHint?: boolean };
}

const TOKEN_KEY = "opensphere_token";
const DEFAULT_POLL_MS = 1500;

function modelContext(): ModelContextLike | null {
  const mc = (document as unknown as { modelContext?: ModelContextLike }).modelContext;
  return mc && typeof mc.registerTool === "function" ? mc : null;
}

function currentToken(): string | null {
  try {
    return sessionStorage.getItem(TOKEN_KEY);
  } catch {
    return null;
  }
}

async function mcpRequest(token: string, method: string, params: Record<string, unknown>, signal?: AbortSignal): Promise<Record<string, unknown>> {
  const res = await fetch("/mcp", {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
    body: JSON.stringify({ jsonrpc: "2.0", id: Date.now(), method, params }),
    signal,
  });
  const body = (await res.json()) as { result?: Record<string, unknown>; error?: { message?: string } };
  if (body.error) throw new Error(body.error.message || "OpenSphere request failed");
  return body.result ?? {};
}

/** `token` is the session the tool was registered for; it never runs under a different session. */
function toWebMcp(tool: McpTool, token: string): WebMcpToolDescriptor {
  const readOnly = Boolean(tool.annotations?.readOnlyHint);
  return {
    name: tool.name,
    title: tool.title,
    description: tool.description,
    inputSchema: tool.inputSchema,
    outputSchema: tool.outputSchema,
    // WebMCP has no destructiveHint; any state change is "consequential" for the user.
    annotations: { readOnlyHint: readOnly, consequentialHint: !readOnly },
    async execute(input, { signal }) {
      if (currentToken() !== token) throw new Error("The OpenSphere session changed; this tool belongs to a previous sign-in.");
      // MCP-shaped result ({content, structuredContent, isError}); WebMCP serializes it to JSON.
      return mcpRequest(token, "tools/call", { name: tool.name, arguments: input ?? {} }, signal);
    },
  };
}

/** Starts the session-following registration loop. Returns a stop function. No-op without WebMCP. */
export function startWebMcp(options: { pollMs?: number } = {}): () => void {
  const POLL_MS = options.pollMs ?? DEFAULT_POLL_MS;
  const mc = modelContext();
  if (!mc) return () => {};
  let registeredFor: string | null = null;
  let registration: AbortController | null = null;
  let syncing = false;

  let stopped = false;

  const sync = async () => {
    if (syncing || stopped) return;
    const token = currentToken();
    if (token === registeredFor) return;
    syncing = true;
    // Drop the previous session's tools first; hold the new controller before any await so every
    // exit path (error, session change, stop) can unregister whatever was already registered.
    registration?.abort();
    registration = null;
    registeredFor = token;
    const controller = token ? new AbortController() : null;
    registration = controller;
    try {
      if (!token || !controller) return;
      const listed = await mcpRequest(token, "tools/list", {});
      const tools = (listed.tools as McpTool[] | undefined) ?? [];
      for (const tool of tools) {
        if (controller.signal.aborted || currentToken() !== token) throw new Error("session changed during registration");
        await mc.registerTool(toWebMcp(tool, token), { signal: controller.signal });
      }
    } catch (err) {
      controller?.abort();
      if (registration === controller) registration = null;
      registeredFor = null;
      if (!stopped) console.warn("[opensphere] WebMCP tool registration failed", err);
    } finally {
      syncing = false;
    }
  };

  const onSessionChange = () => void sync();
  const onVisibility = () => {
    if (typeof document === "undefined" || document.visibilityState !== "hidden") void sync();
  };
  if (typeof window.addEventListener === "function") {
    window.addEventListener("opensphere:session", onSessionChange);
  }
  if (typeof document !== "undefined" && typeof document.addEventListener === "function") {
    document.addEventListener("visibilitychange", onVisibility);
  }
  void sync();
  const timer = window.setInterval(() => {
    if (typeof document !== "undefined" && document.visibilityState === "hidden") return;
    void sync();
  }, POLL_MS);
  return () => {
    stopped = true;
    window.clearInterval(timer);
    if (typeof window.removeEventListener === "function") {
      window.removeEventListener("opensphere:session", onSessionChange);
    }
    if (typeof document !== "undefined" && typeof document.removeEventListener === "function") {
      document.removeEventListener("visibilitychange", onVisibility);
    }
    registration?.abort();
    registration = null;
  };
}
