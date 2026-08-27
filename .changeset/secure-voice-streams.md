---
"@cloudflare/voice-plivo": minor
"@cloudflare/voice-twilio": minor
---

Secure Plivo and Twilio stream upgrades with closed-by-default authentication
and namespaced call instance IDs. Integrators must configure a stream secret
or `authorize` callback and append the secret as `?token=<secret>` to stream
URLs (or explicitly opt into `allowUnauthenticated` for local demos). Await
`handleRequest`, which is now asynchronous.
