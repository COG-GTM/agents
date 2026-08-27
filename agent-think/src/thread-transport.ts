/**
 * The `/agents/*` WebSocket transport is a READ-ONLY thread viewer.
 *
 * Think wires client-initiated `chat-request` handling into its `onMessage`
 * unconditionally: an inbound `cf_agent_use_chat_request` persists the
 * client-supplied `messages` and runs a model turn. On this deployment a turn
 * carries container bash plus git/`gh` authenticated as the agent-think GitHub
 * App, so accepting a client turn would hand every viewer of a thread the
 * capabilities gh-app's member gate exists to restrict.
 *
 * Turns only ever start server-side, from `dispatch()` (gh-app) or an operator
 * continuation. So the transport drops every client message that would mutate
 * agent state or start/steer a turn, and passes through the read-only ones the
 * thread UI needs (stream resume probes, connection keepalives).
 */

import { CHAT_MESSAGE_TYPES } from "agents/chat";
import { MessageType } from "agents";

/**
 * Client message types the read-only thread transport refuses. Everything that
 * writes: turn ingress (`use_chat_request`), turn steering (cancel, tool
 * result/approval), transcript writes (messages, clear), agent state sync, and
 * client RPC into the DO.
 */
const REJECTED_CLIENT_MESSAGE_TYPES: ReadonlySet<string> = new Set<string>([
  CHAT_MESSAGE_TYPES.USE_CHAT_REQUEST,
  CHAT_MESSAGE_TYPES.CHAT_REQUEST_CANCEL,
  CHAT_MESSAGE_TYPES.CHAT_CLEAR,
  CHAT_MESSAGE_TYPES.CHAT_MESSAGES,
  CHAT_MESSAGE_TYPES.TOOL_RESULT,
  CHAT_MESSAGE_TYPES.TOOL_APPROVAL,
  MessageType.CF_AGENT_STATE,
  MessageType.RPC
]);

/**
 * The wire type of a client message the thread transport must drop, or null
 * when the message is safe to forward to the agent's own handler.
 *
 * Non-string frames (binary) and non-JSON text carry no protocol type, so they
 * are forwarded — Think/Agent already ignore what they don't recognize.
 */
export function rejectedThreadMessageType(
  message: string | ArrayBuffer | ArrayBufferView
): string | null {
  if (typeof message !== "string") return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(message);
  } catch {
    return null;
  }
  if (typeof parsed !== "object" || parsed === null) return null;
  const type = (parsed as { type?: unknown }).type;
  if (typeof type !== "string") return null;
  return REJECTED_CLIENT_MESSAGE_TYPES.has(type) ? type : null;
}
