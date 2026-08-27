import { describe, expect, it } from "vitest";
import { rejectedThreadMessageType } from "../src/thread-transport";

// The /agents/* transport is a read-only thread viewer. Anything that would
// start or steer a turn (a turn holds container bash and git authenticated as
// the agent-think App) or write agent state must be dropped before Think's own
// handler sees it.
describe("read-only thread transport", () => {
  it("rejects a client-initiated chat request", () => {
    expect(
      rejectedThreadMessageType(
        JSON.stringify({
          type: "cf_agent_use_chat_request",
          id: "1",
          init: {
            method: "POST",
            body: JSON.stringify({
              messages: [{ role: "user", parts: [{ type: "text", text: "rm" }] }]
            })
          }
        })
      )
    ).toBe("cf_agent_use_chat_request");
  });

  it("rejects the other client write messages", () => {
    for (const type of [
      "cf_agent_chat_request_cancel",
      "cf_agent_chat_clear",
      "cf_agent_chat_messages",
      "cf_agent_tool_result",
      "cf_agent_tool_approval",
      "cf_agent_state",
      "rpc"
    ]) {
      expect(rejectedThreadMessageType(JSON.stringify({ type }))).toBe(type);
    }
  });

  it("passes through the read-only messages the thread UI needs", () => {
    for (const type of [
      "cf_agent_stream_resume_request",
      "cf_agent_stream_resume_ack"
    ]) {
      expect(rejectedThreadMessageType(JSON.stringify({ type }))).toBeNull();
    }
  });

  it("passes through non-JSON and binary frames", () => {
    expect(rejectedThreadMessageType("ping")).toBeNull();
    expect(rejectedThreadMessageType(JSON.stringify(["array"]))).toBeNull();
    expect(rejectedThreadMessageType(new ArrayBuffer(4))).toBeNull();
  });
});
