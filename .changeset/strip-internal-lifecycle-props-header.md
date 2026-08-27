---
"agents": patch
---

Stop trusting a client-supplied `x-agents-lifecycle-props` header

`routeAgentRequest` and `routeSubAgentRequest` now always strip the internal
`x-agents-lifecycle-props` control header from inbound requests before
forwarding them to a Durable Object, so an external caller can no longer
forge the server-supplied `props` an agent starts with. The header is only
set by the routing layer when `options.props` is provided. The Lifecycle
`fetch` handler also bounds and shape-checks the encoded props before
installing them.
