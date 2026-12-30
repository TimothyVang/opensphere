/**
 * AG-UI (Agent-User Interaction protocol, https://docs.ag-ui.com) endpoint for the OpenSphere assistant.
 *
 * POST /api/v1/ai/agui takes an AG-UI RunAgentInput and answers with an AG-UI event stream (SSE): RUN_STARTED,
 * TOOL_CALL_* for every tool (OpenSphere MCP tools get TOOL_CALL_RESULT; UI tools from `input.tools` are frontend tools
 * the page executes), TEXT_MESSAGE_* for the answer, then RUN_FINISHED (or RUN_ERROR).
 * forwardedProps: { provider, model?, allow_changes? }.
 */
import type { ServerResponse } from "node:http";
import crypto from "node:crypto";
import { EventType } from "@ag-ui/core";
import { RunAgentInputSchema } from "@ag-ui/core/schemas";
import { EventEncoder } from "@ag-ui/encoder";
import type { AiAssistant } from "./assistant.js";
import type { AuthPrincipal } from "../sso/oidc.js";

export async function handleAguiRun(ai: AiAssistant, principal: AuthPrincipal, body: unknown, accept: string | undefined, res: ServerResponse) {
  const input = RunAgentInputSchema.parse(body);
  const props = (input.forwardedProps ?? {}) as { provider?: string; model?: string; allow_changes?: boolean };
  const encoder = new EventEncoder({ accept });
  res.writeHead(200, { "Content-Type": encoder.getContentType(), "Cache-Control": "no-store", Connection: "keep-alive", "X-Accel-Buffering": "no" });
  const abort = new AbortController();
  res.on("close", () => {
    if (!res.writableEnded) abort.abort();
  });
  const send = (event: Record<string, unknown>) => {
    if (!res.writableEnded && !abort.signal.aborted) {
      res.write(encoder.encode({ timestamp: Date.now(), ...event } as never));
    }
  };
  const { threadId, runId } = input;
  send({ type: EventType.RUN_STARTED, threadId, runId });
  let activeMessageId: string | null = null;
  let streamedChars = 0;
  const closeActiveMessage = () => {
    if (activeMessageId) {
      send({ type: EventType.TEXT_MESSAGE_END, messageId: activeMessageId });
      activeMessageId = null;
    }
  };
  try {
    const messages = input.messages
      .filter((m) => (m.role === "user" || m.role === "assistant") && typeof m.content === "string" && m.content.trim())
      .map((m) => ({ role: m.role as "user" | "assistant", content: String(m.content) }));
    const result = await ai.run(
      principal,
      {
        provider: String(props.provider ?? ""),
        model: props.model,
        allow_changes: props.allow_changes === true,
        messages,
        uiTools: input.tools.map((t) => ({ name: t.name, description: t.description, parameters: t.parameters })),
        context: input.context,
      },
      {
        signal: abort.signal,
        onToolStart(id, name, args) {
          closeActiveMessage();
          send({ type: EventType.TOOL_CALL_START, toolCallId: id, toolCallName: name });
          send({ type: EventType.TOOL_CALL_ARGS, toolCallId: id, delta: JSON.stringify(args) });
          send({ type: EventType.TOOL_CALL_END, toolCallId: id });
        },
        onToolResult(id, _name, _ok, content) {
          send({ type: EventType.TOOL_CALL_RESULT, messageId: `msg_${crypto.randomUUID().slice(0, 12)}`, toolCallId: id, content: content.slice(0, 4000), role: "tool" });
        },
        onTextDelta(delta) {
          if (!delta) return;
          if (!activeMessageId) {
            activeMessageId = `msg_${crypto.randomUUID().slice(0, 12)}`;
            send({ type: EventType.TEXT_MESSAGE_START, messageId: activeMessageId, role: "assistant" });
          }
          streamedChars += delta.length;
          send({ type: EventType.TEXT_MESSAGE_CONTENT, messageId: activeMessageId, delta });
        },
      },
    );
    if (streamedChars === 0) {
      const messageId = `msg_${crypto.randomUUID().slice(0, 12)}`;
      send({ type: EventType.TEXT_MESSAGE_START, messageId, role: "assistant" });
      const text = result.reply || "(no answer)";
      for (let i = 0; i < text.length; i += 48) send({ type: EventType.TEXT_MESSAGE_CONTENT, messageId, delta: text.slice(i, i + 48) });
      send({ type: EventType.TEXT_MESSAGE_END, messageId });
    } else {
      closeActiveMessage();
    }
    send({ type: EventType.RUN_FINISHED, threadId, runId, result: { provider: result.provider, model: result.model, changes_allowed: result.changes_allowed } });
  } catch (err) {
    closeActiveMessage();
    if (!abort.signal.aborted) {
      send({ type: EventType.RUN_ERROR, message: err instanceof Error ? err.message : String(err) });
    }
  }
  if (!res.writableEnded) res.end();
}
