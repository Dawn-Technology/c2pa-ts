# Plan: restrict OCSP responder destinations and redirects

Status: not implemented.

## Problem

A server-side validator fetches AIA URLs taken from certificates. An attacker can supply a responder URL in an accepted certificate, or redirect from a responder, to reach loopback, private networks or cloud metadata endpoints (for example `169.254.169.254`). A destination and redirect policy must apply to both POST and GET, with explicit configuration for permitted internal responders.

## Current state

- Redirects are already refused: both `fetch` calls in `src/cose/OcspRevocation.ts` use `redirect: 'error'`.
- `Ocsp.httpUrl()` only checks the scheme (http/https).
- Destinations are not restricted. The `responderUrl` JSDoc in `src/manifest/ValidationOptions.ts` states that private network addresses are not blocked.
- The library is platform independent, so `node:dns` and `node:net` are not available. The policy can only inspect the URL host, not resolved addresses.
- A custom `transport` bypasses the default transport and stays the caller's responsibility. Existing tests that combine a custom `transport` with localhost URLs are unaffected.
- c2pa-rs has `allowed_network_hosts` and a redirect policy for comparison.

## Changes

1. **Options** in `OcspOptions` (`OcspStaplingOptions` inherits them through `Omit`):
   - `allowedInternalHosts?: string[]`: explicitly permitted internal responders. Hostnames or IP literals, optionally with `:port`.
   - `maxRedirects?: number`: default 0, so redirects stay refused.
   - Update the `responderUrl` JSDoc.

2. **Destination policy**, a new `OcspDestinationPolicy` helper in `src/cose/`:
   - Inspect `URL.hostname` from the WHATWG parser, which already normalizes decimal, hex and octal IPv4 forms and IPv6 literals.
   - Blocked IPv4: `0/8`, `10/8`, `100.64/10`, `127/8`, `169.254/16`, `172.16/12`, `192.0.0/24`, `192.168/16`, `198.18/15`, `224/4`, `240/4`.
   - Blocked IPv6: `::`, `::1`, `fc00::/7` (includes `fd00:ec2::254`), `fe80::/10`, `ff00::/8`.
   - Unwrap IPv4-mapped (`::ffff:a.b.c.d`) and NAT64 (`64:ff9b::/96`) addresses and classify them as IPv4.
   - Blocked hostnames: `localhost`, `*.localhost`, `*.local`, `*.internal`, with or without trailing dot.
   - Reject URLs with credentials.
   - Hosts in `allowedInternalHosts` pass.

3. **Single choke point** in `OcspRevocation.ts`: `guardedFetch(url, init, policy)` replaces the direct `fetch` calls.
   - `getOcspRequest`, `postOcspRequest` and the GET-to-POST fallback all use it.
   - `defaultTransport(options)` returns a closure carrying the policy. It is used by `evaluateRevocationStatus` and `fetchStapledResponse`, so stapling is covered too.
   - With `maxRedirects > 0`: `redirect: 'manual'`, re-apply the destination policy on every hop, follow only 301/302/303/307/308 with a `Location` header resolved against the current URL. Otherwise keep `redirect: 'error'`.
   - A violation throws. Validation maps it to `SigningCredentialOCSPInaccessible`, stapling surfaces the error.

4. **Documentation**: state the limitation. A public hostname that resolves to a private address, or DNS rebinding, cannot be detected with `fetch`. Use an egress proxy or a custom `transport` that pins the resolved IP.

## Tests

In `tests/ocsp-robustness.test.ts`, next to the default HTTP transport block, each for GET and POST:

- Table-driven classification: `127.0.0.1`, `169.254.169.254`, `[::1]`, `[::ffff:127.0.0.1]`, `2130706433`, `0x7f.1`, `localhost.`, `10.0.0.1`, plus public addresses that must pass.
- An AIA-supplied loopback URL is blocked and the local server records no hit.
- The same URL is allowed once listed in `allowedInternalHosts`.
- A permitted responder answering 302 to `127.0.0.1` or `169.254.169.254` is not followed and the target gets no hit.
- With `maxRedirects > 0`: a redirect to a public host is followed, a redirect to a blocked host is refused, the limit is enforced.
- `fetchStapledResponse` applies the same policy.

## Open decisions

1. **Explicit `responderUrl` override**: recommended to permit its host implicitly, since it is operator configuration rather than certificate content. The policy then covers AIA URLs and all redirects, and existing tests using `127.0.0.1` keep working. Alternative: apply the policy uniformly and update those tests to set `allowedInternalHosts`.
2. **Redirect following**: either keep only the refuse-all default and omit `maxRedirects` (smaller), or add opt-in following with per-hop validation. In browsers `redirect: 'manual'` returns an opaque response, so following only works in server runtimes.

## Delivery

Small separate commits: policy plus classification tests, then `guardedFetch` and the options, then redirects and documentation.
