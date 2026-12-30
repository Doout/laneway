# Management API v1

This document is the operator and client-developer guide to the current
administrator HTTP surface. The normative machine-readable contract is
[`api/openapi/management-v1.yaml`](../api/openapi/management-v1.yaml), with
shared definitions in [`api/openapi/components.yaml`](../api/openapi/components.yaml).
Both files use OpenAPI 3.1.

The API is mounted at `/v1/admin`. JSON request and response objects are strict:
unknown properties are rejected. Identifiers, integer bounds, UTF-8 byte limits,
conditional fields, and other DTO rules are defined in the OpenAPI schemas and
enforced again at the browser boundary.

## Authentication and browser-origin rules

The credential and request classes are intentionally distinct:

| Request class | Required authentication | Origin and CSRF rules |
| --- | --- | --- |
| Authentication state | None | `GET /auth/state` ignores supplied credentials and is direct-peer rate limited. |
| Public account lifecycle | None | Login, bootstrap, and recovery require an HTTPS same-origin `Origin`. They reject every supplied bearer; login also rejects an active administrator session but may replace a stale or expired session cookie. No CSRF header is required before a session exists. |
| Current session read | Administrator session cookie and CSRF cookie | `GET /auth/session` requires both cookies but does not require `Origin` or `X-Laneway-CSRF`. |
| Safe protected resource read | Administrator session cookie, root bearer, **or scoped service access token** | No CSRF header is required. Ordinary authorization, explicit operation grants, expiry, revocation, and network scoping still apply. |
| Session lifecycle mutation | Administrator session cookie, CSRF cookie, and `X-Laneway-CSRF` | Rotate and logout are same-origin, session-only operations. |
| Protected resource mutation | Administrator session cookie, CSRF cookie, and `X-Laneway-CSRF`, **or** a root/scoped automation bearer | Cookie-authenticated mutations must be same-origin. Automation bearers do not use CSRF and are rejected in browser contexts. |
| Root-only automation | Root bearer | Any `Origin` or `Sec-Fetch-*` header causes authentication failure. |

The session and CSRF cookies are `Secure`, `HttpOnly`, `SameSite=Strict`, and
use the `__Host-` prefix. Browser JavaScript receives the CSRF token in the
authenticated session view and sends it as `X-Laneway-CSRF`; it never reads a
cookie. The root bearer is a local file-based automation credential, not a
console credential.

The root-only operations are the root credential probe, bootstrap-grant issue,
both root-token rotation journal operations, and administrator recovery-grant
issue. The exact `username` filter on `GET /administrators` is also root-only
and cannot be combined with `limit`.

Service access tokens use the versioned `lnw_spat_v1.<token-id>.<secret>`
format. The controller returns a bearer only once, persists a purpose-separated
SHA-256 digest, and reloads the token, principal, explicit operation grant,
network grant, expiry, and revocation state inside every protected Store
transaction. Service principals cannot receive administrator, session,
service-principal, recovery, or root-token management permissions. Restoring a
database revokes every live service access token so a pre-restore bearer cannot
replay against the restored control plane.

The controller admits at most 100 enabled service principals and 100 unrevoked
tokens per principal. Enabled principals and live tokens sort before inactive
history, so the default 100-record inventory always contains every authority
that can still authorize a request. Disabling a principal is irreversible in
v1 and atomically revokes all of its tokens.

## Route inventory

The [OpenAPI contract](../api/openapi/management-v1.yaml) is the route index
for the generated client. It covers administrator and session lifecycle,
service principals, network and node inventory, enrollment, routes, relays,
policies, certificates, audit, and application registration and consent.

The controller also serves the following feature endpoints. They are outside
the generated management client contract. Network-scoped endpoints apply the
controller's normal network authorization. Twingate has the session-only
authorization described below.

| Path | Methods | Purpose |
| --- | --- | --- |
| `/v1/admin/integrations/twingate` | GET, PUT, DELETE | Read, save, or disconnect the provider connection. |
| `/v1/admin/integrations/twingate/gateway` | GET, PUT, DELETE | Inspect, configure, or remove a gateway. |
| `/v1/admin/integrations/twingate/resources` | GET | List provider resources. |
| `/v1/admin/integrations/twingate/test` | POST | Check the saved provider connection. |
| `/v1/admin/networks/{network_id}/alerts` | GET | List operational alerts. |
| `/v1/admin/networks/{network_id}/alerts/{alert_id}/acknowledge` | POST | Acknowledge an alert. |
| `/v1/admin/networks/{network_id}/diagnostics` | POST | Check a proposed network connection. |
| `/v1/admin/networks/{network_id}/fleet-updates` | GET, POST | Inspect or create an update rollout. |
| `/v1/admin/networks/{network_id}/fleet-updates/{update_id}/cancel` | POST | Cancel a rollout. |
| `/v1/admin/networks/{network_id}/fleet-updates/{update_id}/promote` | POST | Advance a rollout. |
| `/v1/admin/networks/{network_id}/policy-history` | GET | List policy revisions. |
| `/v1/admin/networks/{network_id}/policy-history/{revision}/restore` | POST | Restore a policy revision. |
| `/v1/admin/networks/{network_id}/policy-preview` | POST | Preview a change without applying it. |
| `/v1/admin/networks/{network_id}/private-dns` | GET | Inspect network-scoped private DNS records. |
| `/v1/admin/networks/{network_id}/topology` | GET | Read bounded node topology observations. |
| `/v1/admin/nodes/{node_id}/credential-recovery-grants` | POST | Issue a one-use node credential recovery grant. |

## Twingate console endpoints

The controller serves these console endpoints under
`/v1/admin/integrations/twingate`. Every operation requires a tenant owner
session cookie. Writes also require the CSRF cookie, a matching
`X-Laneway-CSRF` header, and the controller's HTTPS origin.

| Method | Suffix | Operation |
| --- | --- | --- |
| `GET` | | Read the saved connection's tenant and verification time. |
| `PUT` | | Verify and save a JSON object with `tenant` and `api_token`. |
| `DELETE` | | Disconnect a saved connection after disabling its gateway. |
| `POST` | `/test` | Recheck the saved connection. |
| `GET` | `/resources` | List a page of resources. Pass the previous `next_cursor` as `after` to continue. |
| `GET` | `/gateway` | Read the current gateway configuration and runtime status. |
| `PUT` | `/gateway` | Enable or retry an SSH gateway using `network_id`, `client_node_id`, `resource_id`, and integer `tcp_port`. |
| `DELETE` | `/gateway` | Disable the gateway and remove its provider access. |

Gateway replies expose `state`, `gateway_id`, `network_id`, `client_node_id`,
`resource_id`, `destination`, `tcp_port`, `runtime_available`, and `detail`.
The identifiers, destination, port, and detail can be null. The states are
`disabled`, `provisioning`, `ready`, `degraded`, and `removing`. Repeating
the same `PUT` configuration retries provisioning. To switch the permitted
client, send the new `client_node_id` with a quoted
`If-Match: "<gateway_id>:<previous_client_node_id>"` header. To disable a
configured gateway, pass the quoted gateway ID alone in `If-Match`. Disabling
an unconfigured gateway returns the disabled status. The saved connection can
rotate its token for the same Twingate network while a gateway is configured.
Disable the gateway before disconnecting or switching Twingate networks.

## Collection pages and mutation semantics

List operations return a bounded snapshot with one collection property and no
pagination metadata:

| Resource | Response shape |
| --- | --- |
| Administrators | `{ "administrators": [...] }` |
| Administrator sessions | `{ "sessions": [...] }` |
| Service principals | `{ "service_principals": [...] }` |
| Service access tokens | `{ "tokens": [...] }` |
| Networks | `{ "networks": [...] }` |
| Nodes | `{ "nodes": [...] }` |
| Endpoint status | `{ "endpoint_statuses": [...] }` |
| Relays | `{ "relays": [...] }` |
| ACL rules | `{ "acl_rules": [...] }` |
| Certificates | `{ "certificates": [...] }` |
| Routes | `{ "routes": [...] }` |
| Audit events | `{ "events": [...] }` |
| Audit cursor pages | `{ "events": [...], "next_cursor": "..." }` |

When supported, `limit` is between 1 and 1000; omission or an empty value uses
100. Most collection operations, including the existing global and network
`/audit` routes, remain bounded snapshots with no cursor, total count, or
snapshot revision. Their exact `{ "events": [...] }` response stays unchanged
for strict v1 clients. Clients must not infer that a short response is a
durable end-of-list marker for those resources.

The explicit global and network `/audit/page` operations are cursor-paginated
in authoritative `created_at DESC, event_id DESC` order. A response includes
`next_cursor` only when the controller proved that older rows remain. Clients
continue by sending that opaque value as `cursor` with the same global or
network scope and the same `limit` semantics. Audit cursors are versioned
implementation details: clients must not decode, alter, or transfer them
between scopes. Invalid, empty, repeated, or out-of-scope cursors fail as
malformed requests rather than silently restarting pagination.

## Configuration changes and enrollment

For writes that list `expected_configuration_epoch` in OpenAPI, pass the
network's last observed `configuration_epoch` as that query parameter. The
controller checks it after authorization in the same transaction as the
write. HTTP 409 means you need to read the network again and review the
conflict. Where the parameter is optional, omitting it preserves existing
clients' unconditional writes. Gateway operations use their own `If-Match` contract.

`POST /users/{user_id}/offboard` requires `expected_configuration_epoch`
in the JSON body. It requires `acl.manage`, `node.manage` and
`enrollment.issue` in the user's network. The controller disables the
user, revokes their enrolled nodes and certificates, releases addresses,
withdraws routes, cancels pending invitations and removes memberships
and direct grants. The audit log records each revoked node and a summary
of the other changes. The controller rejects credential reuse on commit.
Peers with cached policy can keep forwarding until they receive the change
or their configuration lease expires. Administrator accounts are separate.

`GET /networks/{network_id}/enrollment-tokens` requires `node.read`.
It returns metadata in descending token ID order. Consumed invitations on
schema 20 include the enrolled `node_id` when recorded. Pass `next_after` as
`after` to continue. Each page reflects current state. New invitations may
appear before the cursor, so refresh from the beginning to see them.
`POST /enrollment-tokens/{token_id}/revoke` requires `enrollment.issue`.
It removes a pending token and records the revocation. A consumed token
requires revoking the enrolled device instead.

On schema 20, pass `"start_restricted": true` to `POST /enrollment-tokens`
with an enabled `user_id` and no routing capabilities. The response confirms
the flag. Redemption creates the device and its empty selection in the same
transaction. Omitting the flag preserves owner inheritance.

`GET /networks/{network_id}/access-subjects` includes `device_limits` when
supported. Each record holds `network_id`, `node_id` and `grant_ids`. A device
without a record follows its owner.

`PUT /nodes/{node_id}/access?expected_configuration_epoch=N` replaces the
selection for an active user-owned device. It requires `acl.manage`,
`acl.read` and `node.read` in its network. Both body fields are required.

| Request body | Effect |
| --- | --- |
| `{"inherit":false,"grant_ids":[]}` | Keep the device enrolled with no selected grants. |
| `{"inherit":false,"grant_ids":["<grant_id>"]}` | Allow only selected owner or team grants, up to 256 distinct IDs. |
| `{"inherit":true,"grant_ids":[]}` | Remove the limit and follow current and future owner grants. |

The controller checks eligibility on write and evaluates the selection
against current memberships and grants when building policy. An inactive
selection can apply again if the same grant becomes eligible. A newly
created grant has a different ID. A change increments the configuration
epoch and records `node.access.set` in the audit log. Repeating an unchanged
selection with the current epoch leaves the epoch unchanged.

`POST /routes/{route_id}/reject` requires `route.manage`. Only a current
advertisement can be rejected. A rejected advertisement cannot be approved
or withdrawn. Administrative route assignment still takes effect immediately.

There is no general idempotency key. Retrying a root-token rotation journal
step is idempotent. Route assignment may return an existing exact active
route. Check the current state before retrying other mutations.

Enrollment-token expiry must be strictly in the future and no more than 30
days after the controller's current time. Bootstrap-bundle expiry must be
strictly in the future and no more than 10 minutes after the controller's
current time.

## Access manifests

`POST /networks/{network_id}/access-plan` requires `acl.read`. It returns
the differences between the network and a v1 manifest, without changing
the network. Browser requests require CSRF protection for both operations.
`POST /networks/{network_id}/access-apply` also requires `acl.manage`
and the `expected_configuration_epoch` query parameter. A stale epoch
returns 409. Both operations use a single database transaction.

Each list accepts up to 128 distinct relationships. A membership identifies
a team and user. A grant identifies a user or team, a resource and a service.
`present` sets the desired state. Omitted relationships stay unchanged.
The response lists only changes, in input order within each list. Apply
records the actor for each change. Any failure rolls back the entire batch.
Reapplying at the current epoch returns `changed: false` and leaves the
epoch unchanged if the listed relationships already match.

The [CLI](../docs/operations.md#review-and-apply-team-access) adds a
SHA-256 digest of the input file to the response and checks that digest
locally before applying. The server does not require a signed plan or
enforce a separate reviewer.

## Responses, correlation, and session renewal

The v1 response contract includes a server-generated
`X-Laneway-Request-ID` on every response. It is an opaque value of exactly 32
lowercase hexadecimal characters; client-supplied request identifiers are
ignored.

The stable JSON error envelope is:

```json
{
  "request_id": "0123456789abcdef0123456789abcdef",
  "code": "ERROR_CODE_MALFORMED",
  "detail": "request body is invalid",
  "retryable": false
}
```

`request_id` is the required body-level correlation field and matches the
server-generated `X-Laneway-Request-ID` response header. `Retry-After`, when
present on a rate-limited error, is a whole number
of seconds. Consumers should branch on `code` and `retryable`, not on the human
readable `detail`.

Successful login, session read, and session rotation responses require:

- `X-Laneway-Session-ID`
- `X-Laneway-Session-Idle-Expires-At`
- `X-Laneway-Session-Absolute-Expires-At`

Protected successes authenticated by a browser session carry the same renewal
headers when a live session remains. Automation-bearer responses omit them, and
a self-revoking operation may omit them after invalidating the caller's session.
Expiry values are Unix seconds encoded as JSON-safe integers.

## Generated browser SDK boundary

The browser artifact under `web/src/generated/management-v1` is deliberately
narrower than the full automation contract. It uses relative `/v1/admin/...`
paths, same-origin credentials, and `redirect: error`. It provides no configurable
API origin or base URL, root-bearer or `Authorization` input, cookie input, raw
header override, or root-only operation. The root-only administrator username
lookup is likewise unavailable through its public types. Runtime guards reject
root-only paths and browser-context credential/header escape attempts even if a
caller circumvents TypeScript.

Integration code may supply a CSRF-token callback and a custom `fetch`
implementation when constructing the operation-bound API; neither can be
replaced per call. The public factory returns generated operations only, not a
generic HTTP client, so callers cannot provide raw URLs, headers, bodies,
serializers, or validator hooks.
The transport adds `X-Laneway-CSRF` to protected mutations and does not expose
the session cookie. Generated Zod v4 request and response validators are strict, including safe-integer,
UTF-8-byte, omission/default, and cross-field constraints. The browser SDK is
therefore suitable for the same-origin management console; non-browser root
automation must use a separate client.

Traffic-selector requests use a canonical safe subset of protobuf JSON:
snake_case field names, named protocol enums, padded standard base64, and
uint32 JSON integers or quoted ASCII decimal digits. Quoted integers are
normalized before transmission, and every canonical selector returned by the
controller round-trips losslessly. The controller's raw HTTP parser accepts
lowerCamel aliases and other protobuf JSON spellings. The browser SDK does
not accept those forms. Relay input uses the canonical ASCII DNS and numeric
IP subset in the browser. It
accepts non-mapped IPv6 with an embedded dotted IPv4 tail, rejects IPv4-mapped
IPv6 and zones, and lets the controller normalize additional non-ASCII DNS
spellings outside that subset. Canonical responses still round-trip.

Generation is pinned to `@hey-api/openapi-ts` 0.99.0 and `@redocly/cli` 2.46.1.
From `web/`, the contract gates are:

```sh
corepack pnpm api:lint
corepack pnpm api:routes
corepack pnpm api:generate
corepack pnpm api:check
```

`api:lint` applies strict OpenAPI linting. `api:routes` rejects duplicate YAML
mapping keys and verifies parity with all 66 registered management operations.
Generation is deterministic: CI regenerates the SDK and fails on a diff. The
repository-level equivalent is `make management-api-check`; CI installs the
pinned lockfile and runs the same gate.
