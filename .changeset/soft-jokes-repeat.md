---
"agents": patch
---

Fix `onBeforeSubAgent` authorization bypass on WebSocket connects

The internal `x-cf-agents-subagent-url` header is client-suppliable, so a
WebSocket connect straight to a parent agent could reach an arbitrary child
facet without `onBeforeSubAgent` ever running. The header value is now signed
per instance: only the outer URL that the agent's own `/sub/...` routing
produced (after the hook ran) skips the gate, any other value is authorized at
connect time, and the header is stripped before it crosses a facet boundary.
