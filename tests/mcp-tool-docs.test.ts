import assert from "node:assert/strict";
import test from "node:test";
import { MCP_TOOLS } from "../apps/server/src/mcp/mcp-server.js";
import { COMMON_PARAMS, TOOL_PARAMS } from "../apps/server/src/mcp/param-docs.js";

const schemasOf = (tool: (typeof MCP_TOOLS)[number]) => Object.entries(tool.inputSchema.properties ?? {});
const names = new Set(MCP_TOOLS.map((tool) => tool.name));

test("every tool parameter tells an agent what it means", () => {
  const missing = MCP_TOOLS.flatMap((tool) => schemasOf(tool).filter(([, schema]) => !schema.description).map(([param]) => `${tool.name}.${param}`));
  assert.deepEqual(missing, []);
});

test("parameter docs only name tools and parameters that exist", () => {
  const params = new Map(MCP_TOOLS.map((tool) => [tool.name, new Set(schemasOf(tool).map(([param]) => param))]));
  const stale = Object.entries(TOOL_PARAMS).flatMap(([tool, docs]) => Object.keys(docs).filter((param) => !params.get(tool)?.has(param)).map((param) => `${tool}.${param}`));
  assert.deepEqual(stale, []);
  const used = new Set([...params.values()].flatMap((set) => [...set]));
  assert.deepEqual(Object.keys(COMMON_PARAMS).filter((param) => !used.has(param)), []);
});

test("descriptions never send an agent to a tool that does not exist", () => {
  const text = MCP_TOOLS.map((tool) => JSON.stringify([tool.description, tool.inputSchema])).join("\n");
  const notTools = new Set(["opensphere_dfw", ...MCP_TOOLS.flatMap((tool) => schemasOf(tool).map(([param]) => param))]);
  const unknown = [...new Set(text.match(/\bopensphere_[a-z0-9_]+/g))].filter((name) => !names.has(name) && !notTools.has(name));
  assert.deepEqual(unknown, []);
});
