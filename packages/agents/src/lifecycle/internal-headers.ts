/**
 * Internal control headers used by the Lifecycle transport.
 *
 * These headers are part of the trusted server-side channel between the
 * routing layer (a Worker) and a Durable Object. They must never be
 * accepted from an external client, so every request ingress strips them
 * before the request is forwarded to a Durable Object.
 */

/** Header carrying server-supplied lifecycle startup props. */
export const LIFECYCLE_PROPS_HEADER = "x-agents-lifecycle-props";

const INTERNAL_LIFECYCLE_HEADERS = [LIFECYCLE_PROPS_HEADER];

/**
 * Remove every internal lifecycle control header from a header set.
 *
 * @param headers - Headers of a request about to be forwarded to a
 * Durable Object.
 */
export function stripInternalLifecycleHeaders(headers: Headers): void {
  for (const header of INTERNAL_LIFECYCLE_HEADERS) {
    headers.delete(header);
  }
}
