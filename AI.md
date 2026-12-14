# NODUS — external integration

## Connect / authenticate
Default base URL: `http://127.0.0.1:3000` (host/port configurable). REST prefix `/api/v1`. Send JSON with `Content-Type: application/json`; protected REST requests require `Authorization: Bearer <token-or-key>`.

Create account: `POST /api/v1/auth/register` body `{"username":"3-64 chars","password":"12+ chars","displayName":"optional"}`. Login: `POST /api/v1/auth/login` body `{"username":"...","password":"..."}`; use `data.token` as Bearer (24h session; logout revokes it). Registration currently grants `admin`; keep default localhost bind unless access is secured. Admin session can create a user key: `POST /api/v1/users/me/api-keys` body `{"name":"...","permissions":["..."],"expiresAt":"optional"}`. Copy `data.key` at creation; it is shown once. User keys are scoped to their permission list (default `[]`), even for an admin owner; revoke with `DELETE /api/v1/users/me/api-keys/:keyId`. Agent keys use their agent's permissions/expiry; create/revoke via `/api/v1/ai/agents/:agentId/keys[/:keyId]`. Only admin sessions are unrestricted for REST. Limits: register 10/min, login 5/min.

## Discover capabilities
`GET /api/v1/ai/context` (`system:read`) returns `data.system`, `processCount`, `permissions` (`null` for sessions; list for keys/agents). `GET /api/v1/ai/services` (`services:read`) lists native services and IDs. Public `GET /api/v1/ai/health` returns `{status,database,platform}`. These are status/data, not a feature registry: use the route table below; a listed route may still require permission. Treat undocumented or explicitly **NOT IMPLEMENTED** features as unavailable.

## REST
All successes: `{"success":true,"data":...,"timestamp":"ISO-8601"}`. Errors: `{"success":false,"error":{"code":"REQUEST_FAILED|INTERNAL_ERROR","message":"..."},"timestamp":"ISO-8601"}` (`INTERNAL_ERROR` for 500; message hidden); typical statuses: 400 invalid input, 401 auth, 403 permission, 404 missing resource, 409 duplicate user, 429 rate limit.

| Endpoint | Method | Permission | Body / result |
|---|---|---|---|
| `/auth/register`, `/auth/login` | POST | public | See above; register `201`, login returns token/user/expiry |
| `/auth/logout`, `/auth/me` | POST, GET | authenticated | Logout revokes session (not API keys); me returns principal |
| `/users/me` | GET, PATCH | `system:read` | PATCH `{"displayName":"string"}` (max 128 chars) |
| `/users/me/api-keys` | GET, POST | `system:read` | POST `name` required; `permissions` optional (default `[]`); optional `expiresAt`; key shown only on create |
| `/users/me/api-keys/:keyId` | DELETE | `system:read` | Revoke owned key |
| `/ai/agents` | GET, POST | `system:read` | POST `name` required; optional `description`, `permissions` (default `[]`), `expiresAt` |
| `/ai/agents/:agentId` | GET, PATCH, DELETE | `system:read` | PATCH accepts `name`, `description`, `active`, `expiresAt`, `permissions` |
| `/ai/agents/:agentId/keys`, `/ai/agents/:agentId/keys/:keyId` | POST, DELETE | `system:read` | POST optional `{"name":"..."}`; create/revoke key; shown only on create |
| `/processes`, `/processes/:pid` | GET | `processes:read` | List/detail; `pid` integer |
| `/processes/:pid/terminate` | POST | `processes:terminate` | `pid` positive integer; returns completed `operationId` and result |
| `/services`, `/services/:id` | GET | `services:read` | List/detail; use adapter-provided `id` |
| `/services/:id/{start,stop,restart}` | POST | `services:start|stop|restart` | No body required; returns completed operation |
| `/custom-services` | GET, POST | `services:read` / `services:start` | POST requires `name`, `executable`; optional `description`, string-array `arguments`, `workingDirectory`, `environment`, `restartPolicy` (`never|always|on-failure`), `startConfiguration` |
| `/custom-services/:id/{start,stop}` | POST | `services:start` / `services:stop` | Start/stop configured child process |
| `/system/{overview,cpu,memory,ports}`, `/monitor/snapshot` | GET | `system:read` | System data/snapshot |
| `/events?limit=N`, `/operations`, `/logs` | GET | `events:read`, `operations:execute`, `logs:read` | Events default 100/max 500; operations latest 200; logs latest 500 |
| `/ai/context`, `/ai/services`, `/ai/health` | GET | `system:read`, `services:read`, public | Context/services; health returns status/database/platform |
| `/ai/execute` | POST | `operations:execute` | `{"action":"process.terminate","targetId":"<pid>"}` or `{"action":"service.start","targetType":"service","targetId":"<id>"}` (`service.stop`/`service.restart` also supported) |

Valid key/agent permissions: `processes:read`, `processes:terminate`, `services:read`, `services:start`, `services:stop`, `services:restart`, `system:read`, `logs:read`, `events:read`, `operations:execute`. `system:read` also gates profile/credential/agent management; grant it only to trusted credentials. HTTP 401: missing/invalid/expired/revoked credential; obtain a new session or key. HTTP 403: credential lacks route permission; request only needed permissions from an admin. Never expose credentials.

## Operation lifecycle
Native process-terminate/service-action POSTs wait for the adapter: `operation.started` precedes work; success returns HTTP `data:{operationId,status:"completed",result}`. Failures return HTTP 500, mark `failed`, and emit `operation.failed`. “Completed” means the adapter returned, not necessarily verified target state; Linux terminate only requests SIGTERM. `GET /api/v1/operations` (`operations:execute`) lists latest 200 records; no single-ID lookup. `POST /ai/execute` also waits; success updates its record but emits no completion event, while errors can leave it `pending` with no failure event. `operation.started` is not completion. Custom start immediately returns `{id,pid,state:"running"}` (not readiness/survival); if running, stop sends SIGTERM and returns without waiting. Later `service.updated`/`service.stopped` report spawn failure/exit. Custom services are not operation records; stdout/stderr are ignored.

## WebSocket
Channels: `/ws/v1/events`, `/ws/v1/monitor`, `/ws/v1/ai`; default URL `ws://127.0.0.1:3000` (same configured host/port). Set handshake `Authorization: Bearer <token-or-key>`; query-string token auth unavailable. Success sends `{"type":"connected","connectionId":"...","channel":"...","timestamp":"..."}`. Auth/permission failures close `4401`/`4403`. `events` checks `events:read`; `monitor` checks `system:read`; both also allow admin-role credentials (including scoped keys for admin users). `ai` only authenticates (permission gate **NOT IMPLEMENTED**).

Supported client messages: `{"type":"ping"}` → `{"type":"pong","timestamp":"..."}`; `{"type":"subscribe","categories":["..."]}` → `{"type":"subscribed","categories":[...]}`. Subscription filtering **NOT IMPLEMENTED**; every channel receives every event. Server sends `{"type":"heartbeat","timestamp":"..."}` every 30s. Invalid JSON returns `{"type":"error","error":{"code":"INVALID_MESSAGE","message":"Invalid JSON"}}`; unknown message types are ignored. No `request_id` correlation support (**NOT IMPLEMENTED**).

Event envelope: `{"type":"<event>","payload":{...},"timestamp":"..."}`. Types/payloads: `user.registered {userId,username}`; `user.connected {userId}`; `operation.started {operationId,action,targetType,targetId}`; `operation.completed {operationId,result}`; `operation.failed {operationId,error}`; native `service.started|service.stopped {operationId,service}`; custom `service.started {serviceId,pid}`, `service.stopped {serviceId,exitCode?}`, `service.updated {serviceId,state,error?}`; `system.cpu {cpuCount,cpuIdlePercent}`; `system.memory {totalBytes,availableBytes,usedBytes}` on Linux or `{totalBytes,freeBytes,usedBytes}` on Windows. CPU/memory events are emitted every 5s by default.

No automatic reconnect, event replay, or resume protocol is implemented. On disconnect, reconnect and authenticate again; reconcile state with REST.

## Commands / capabilities
Manages processes (discover/terminate), native/custom services, system CPU/memory/ports, snapshots, event/operation/log history, and CPU/memory monitoring events. Generic command WebSocket (`/ws/v1/commands`), `command.execute`, stdout/stderr streaming, stdin, command termination, execution IDs/final exit status, and request acknowledgments are **NOT IMPLEMENTED**. Custom services are configured child processes, not a generic command protocol.

Platform limits: Linux uses `/proc`, `systemctl`, `ss`; Windows uses PowerShell CIM/Services, `netstat`, `taskkill` (Linux termination sends SIGTERM; Windows uses `taskkill /T`). NODUS does not elevate privileges; OS permissions/tools govern access and actions may fail without sufficient rights. Process CPU/start/uptime/ports and service/port details may be unavailable.

## Integration rules
Use only documented routes/messages; respect key permissions; handle HTTP errors and WS close/disconnect; reauthenticate/reconcile after reconnect; do not assume action success before its final REST response; never expose or log credentials.
