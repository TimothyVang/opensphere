/**
 * Lightweight, zero-dependency AG-UI (`POST /api/v1/ai/agui`) SSE stream client.
 * Speaks the standard AG-UI `RunAgentInput` + `text/event-stream` wire contract without pulling
 * `@ag-ui/proto`, `@bufbuild/protobuf`, `zod`, or `rxjs` (~560 KB) into the browser bundle.
 */

export interface AguiMessageInput {
  id: string;
  role: "user" | "assistant";
  content: string;
}

export interface AguiToolDef {
  name: string;
  description: string;
  parameters?: unknown;
}

export interface AguiStreamHandlers {
  onTextDelta?: (fullText: string, delta: string) => void;
  onToolCallStart?: (id: string, name: string) => void;
  onToolCallEnd?: (id: string, name: string, args: Record<string, unknown>) => void;
  onToolCallResult?: (id: string, content: string) => void;
  onRunError?: (message: string) => void;
}

interface SseEventPayload {
  type?: string;
  delta?: string;
  message?: string;
  content?: string;
  toolCallId?: string;
  toolCallName?: string;
}

const randId = () => `run_${Math.random().toString(36).slice(2, 12)}`;

export async function streamAguiRun(
  params: {
    url: string;
    token: string;
    threadId: string;
    messages: AguiMessageInput[];
    tools: AguiToolDef[];
    context: Array<{ description: string; value: string }>;
    forwardedProps: Record<string, unknown>;
    signal?: AbortSignal;
  },
  handlers: AguiStreamHandlers,
): Promise<void> {
  const res = await fetch(params.url, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${params.token}`,
      "Content-Type": "application/json",
      Accept: "text/event-stream",
    },
    body: JSON.stringify({
      threadId: params.threadId,
      runId: randId(),
      state: {},
      messages: params.messages,
      tools: params.tools,
      context: params.context,
      forwardedProps: params.forwardedProps,
    }),
    signal: params.signal,
  });

  if (!res.ok) {
    const detail = await res.text().catch(() => "");
    throw new Error(detail.slice(0, 240) || `Assistant request failed (HTTP ${res.status})`);
  }
  if (!res.body) return;

  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let sseBuffer = "";
  let textBuffer = "";
  const toolMeta = new Map<string, { name: string; argBuf: string }>();

  const processEventLine = (rawData: string) => {
    if (!rawData || rawData === "[DONE]") return;
    let ev: SseEventPayload;
    try {
      ev = JSON.parse(rawData) as SseEventPayload;
    } catch {
      return;
    }
    switch (ev.type) {
      case "TEXT_MESSAGE_START": {
        if (textBuffer.length > 0) textBuffer += "\n\n";
        break;
      }
      case "TEXT_MESSAGE_CONTENT": {
        const delta = typeof ev.delta === "string" ? ev.delta : "";
        if (delta) {
          textBuffer += delta;
          handlers.onTextDelta?.(textBuffer, delta);
        }
        break;
      }
      case "TOOL_CALL_START": {
        const id = String(ev.toolCallId ?? "");
        const name = String(ev.toolCallName ?? "");
        if (id) {
          toolMeta.set(id, { name, argBuf: "" });
          handlers.onToolCallStart?.(id, name);
        }
        break;
      }
      case "TOOL_CALL_ARGS": {
        const id = String(ev.toolCallId ?? "");
        const entry = toolMeta.get(id);
        if (entry && typeof ev.delta === "string") {
          entry.argBuf += ev.delta;
        }
        break;
      }
      case "TOOL_CALL_END": {
        const id = String(ev.toolCallId ?? "");
        const entry = toolMeta.get(id);
        if (entry) {
          let parsedArgs: Record<string, unknown> = {};
          try {
            parsedArgs = entry.argBuf ? (JSON.parse(entry.argBuf) as Record<string, unknown>) : {};
          } catch {
            parsedArgs = {};
          }
          handlers.onToolCallEnd?.(id, entry.name, parsedArgs);
        }
        break;
      }
      case "TOOL_CALL_RESULT": {
        const id = String(ev.toolCallId ?? "");
        if (id) handlers.onToolCallResult?.(id, String(ev.content ?? ""));
        break;
      }
      case "RUN_ERROR": {
        handlers.onRunError?.(String(ev.message ?? "Assistant run failed"));
        break;
      }
      default:
        break;
    }
  };

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      sseBuffer += decoder.decode(value, { stream: true });
      let idx = sseBuffer.indexOf("\n");
      while (idx !== -1) {
        const line = sseBuffer.slice(0, idx).replace(/\r$/, "");
        sseBuffer = sseBuffer.slice(idx + 1);
        if (line.startsWith("data:")) {
          processEventLine(line.slice(5).trim());
        }
        idx = sseBuffer.indexOf("\n");
      }
    }
    const tail = (sseBuffer + decoder.decode()).trim();
    if (tail.startsWith("data:")) {
      processEventLine(tail.slice(5).trim());
    }
  } finally {
    reader.releaseLock();
  }
}
