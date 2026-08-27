---
"@cloudflare/voice-twilio": minor
---

Authenticate Twilio Media Streams connections in `TwilioAdapter.handleRequest`. Incoming WebSocket upgrades are now verified against Twilio's `X-Twilio-Signature` header using `options.authToken` or `env.TWILIO_AUTH_TOKEN`, and rejected with 403 otherwise (including when no token is configured). A custom `options.validateRequest` hook can replace the built-in verification. The `dtmf` handler now forwards only the DTMF digit instead of the raw client message, so callers can no longer inject voice-protocol control messages (e.g. `text_message`) into the agent.
