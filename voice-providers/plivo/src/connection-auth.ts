/**
 * Connection authentication for the inbound Plivo audio streaming WebSocket.
 *
 * Plivo does not sign the stream WebSocket upgrade, so the adapter is closed by
 * default: the integrator supplies a shared secret (sent by Plivo as a `token`
 * query parameter on the stream URL, or as an `Authorization: Bearer` header)
 * or an `authorize` callback. Only explicit `allowUnauthenticated: true` opens
 * the endpoint to anonymous callers, and that is for local demos only.
 */

export interface PlivoConnectionAuthOptions {
  /**
   * Shared secret that inbound stream connections must present, either as a
   * `?token=` query parameter on the stream URL or as an
   * `Authorization: Bearer <secret>` header. Defaults to the
   * `PLIVO_STREAM_SECRET` binding on `env`.
   */
  streamSecret?: string;
  /**
   * Authorize the upgrade request before the WebSocket is accepted. Use this
   * to check your own signed token, session, or IP allow list. Takes
   * precedence over `streamSecret`.
   */
  authorize?: (request: Request) => boolean | Promise<boolean>;
  /**
   * Explicit opt-in for unauthenticated stream connections. Only use for local
   * demos — it lets any anonymous caller drive a VoiceAgent instance.
   * @default false
   */
  allowUnauthenticated?: boolean;
}

/** Env binding read when `streamSecret` is not passed explicitly. */
export const STREAM_SECRET_BINDING = "PLIVO_STREAM_SECRET";

/**
 * Plivo call IDs are UUID-like. Restricting the character set keeps the value
 * safe to embed in the agent URL path and prevents traversal into unrelated
 * agent routes.
 */
const CALL_ID_PATTERN = /^[A-Za-z0-9_-]{1,128}$/;

/**
 * Prefix applied to every telephony-derived Durable Object instance name, so a
 * call can only ever address the Plivo call namespace and never an arbitrary
 * agent instance (for example one named after a user id).
 */
const CALL_INSTANCE_PREFIX = "plivo-call-";

function constantTimeEquals(a: string, b: string): boolean {
  const encoder = new TextEncoder();
  const left = encoder.encode(a);
  const right = encoder.encode(b);
  if (left.length !== right.length) return false;
  let diff = 0;
  for (let i = 0; i < left.length; i++) {
    diff |= left[i] ^ right[i];
  }
  return diff === 0;
}

function presentedSecret(request: Request): string | null {
  const authorization = request.headers.get("Authorization");
  const bearer = authorization?.match(/^Bearer\s+(.+)$/i);
  if (bearer) return bearer[1];

  try {
    return new URL(request.url).searchParams.get("token");
  } catch {
    return null;
  }
}

function configuredSecret(
  env: unknown,
  options?: PlivoConnectionAuthOptions
): string | undefined {
  if (options?.streamSecret) return options.streamSecret;
  const binding = (env as Record<string, unknown> | null | undefined)?.[
    STREAM_SECRET_BINDING
  ];
  return typeof binding === "string" && binding.length > 0
    ? binding
    : undefined;
}

/**
 * Authenticate an inbound stream upgrade request.
 *
 * @returns `null` when the connection is authorized, otherwise the rejection
 * Response to return without ever accepting the WebSocket.
 */
export async function authenticatePlivoConnection(
  request: Request,
  env: unknown,
  options?: PlivoConnectionAuthOptions
): Promise<Response | null> {
  if (options?.authorize) {
    const allowed = await options.authorize(request);
    return allowed ? null : new Response("Unauthorized", { status: 401 });
  }

  const expected = configuredSecret(env, options);
  if (expected) {
    const presented = presentedSecret(request);
    return presented !== null && constantTimeEquals(presented, expected)
      ? null
      : new Response("Unauthorized", { status: 401 });
  }

  if (options?.allowUnauthenticated) return null;

  return new Response(
    "Plivo stream connections are not authenticated. Set the " +
      `${STREAM_SECRET_BINDING} secret (and append ?token=<secret> to the ` +
      "stream URL), pass an authorize callback, or set " +
      "allowUnauthenticated: true for local demos.",
    { status: 401 }
  );
}

/**
 * Resolve the VoiceAgent Durable Object instance name for a call.
 *
 * The caller-supplied call ID is validated and namespaced rather than used
 * verbatim, so it can only address the Plivo call namespace.
 *
 * @returns the instance name, or `null` when the call ID is malformed.
 */
export function callInstanceName(callId: string | undefined): string | null {
  if (!callId || !CALL_ID_PATTERN.test(callId)) return null;
  return `${CALL_INSTANCE_PREFIX}${callId}`;
}
