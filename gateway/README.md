# How the Security Gateway works

## What this is

A proxy that sits between an agent and the real MCP tool server. The agent
never talks to the real tools directly — every request goes through this
gateway first, which decides what the agent is allowed to see and do.

```
Agent  <---- MCP ---->  gateway.py  <---- MCP ---->  mcp_server.py
                      (this file)              (the real tools)
```

The gateway wears two hats at once: it's an MCP **server** to the agent
(answers `tools/list`, `tools/call`), and an MCP **client** to the real
backend (it's the one asking the real questions on the agent's behalf).
It never has any tools of its own — every real answer comes from the
backend; the gateway's job is deciding whether to ask at all.

## What it enforces

1. **Least-privilege scoping** — an agent only ever sees the tools its role
   is allowed to use. A `viewer` doesn't just get denied when it tries
   `block_ip` — it never learns that tool exists in the first place.
2. **Authorization** — every tool call is checked against `policy.yaml`
   before anything happens, even if the agent calls a tool directly
   without ever having seen it listed.
3. **Schema validation** — call arguments are checked against the tool's
   own declared shape before being forwarded, so malformed requests never
   reach the real backend.

## The moving parts

- **`GatewayContext`** — the state for one active session: the live
  connection to the real backend, the loaded policy, and which role this
  session is. Created fresh per connection, discarded when it ends.
- **`SecurityGateway`** — the gateway itself. Owns the policy and the
  underlying MCP server, and registers two handlers with it.
- **`Policy` / `policy.yaml`** — the rulebook only (role → allowed tool
  names). Deny-by-default for unknown roles. No MCP knowledge inside it.
- **`mcp_connection.connect_to_mcp_server`** — how the gateway opens the
  backend over stdio (no LangChain).

## How a request actually flows

Two things happen at different times, and mixing them up is the easiest
way to get confused reading this code:

**At startup**, `SecurityGateway.__init__` loads the policy and *hands its
own methods to the SDK* — it doesn't call them. Think of it as registering
a doorbell, not ringing it.

**Later, per request**, the SDK is the one that actually calls those
methods — once per new connection for the setup step, and once per
request after that:

```
new connection arrives
  → SDK calls _lifespan()
      → connects to the real backend
      → creates a GatewayContext, hands it to the SDK to hold onto

agent asks "what can I do?"
  → SDK calls _handle_list_tools()
      → reads the GatewayContext from the connection above
      → filters the backend's tool list down to this role's allowed set

agent calls a specific tool
  → SDK calls _handle_call_tool(name, arguments)
      → does the tool exist?        no  → reject
      → is this role authorized?    no  → reject
      → do the arguments match?     no  → reject
      → all three passed            → forward to the real backend, return its answer
```

Authorization is checked **before** schema validation, deliberately — an
unauthorized caller shouldn't be able to learn anything about a tool's
expected arguments just by being told its malformed request was invalid.

## How to run this flow

Do **not** start the gateway or `mcp_server` by hand for the normal demo.
`main.py --mcp` starts all three processes and wires them over stdio:

```
main.py (agent / MCP client)
   └─ spawns → gateway.gateway   (role from --role or GATEWAY_ROLE)
         └─ spawns → mcp_server  (real tools)
```

### Local — three role services

```bash
cd /path/to/secure-agent-mcp-gateway
source .venv/bin/activate
cp .env.example .env   # set LLM_API_KEY; .env is gitignored

# 1) Viewer
python main.py --mcp --role viewer --alert sample_alert.json

# 2) Operator
python main.py --mcp --role operator --alert sample_alert.json

# 3) Admin
python main.py --mcp --role admin --alert sample_alert.json
```

### Docker — three Compose services

```bash
cp .env.example .env   # set LLM_API_KEY
docker compose build

docker compose run --rm triage-viewer
docker compose run --rm triage-operator
docker compose run --rm triage-admin
```

See the root [README.md](../README.md) for plain `docker run` variants.

**What you should see in logs**

1. `open_mcp_session: spawning gateway.gateway role=…`
2. `connect_to_mcp_server: spawning mcp_server`
3. `gateway.list_tools: role=… visible=[…]` (scoped list)
4. `gateway.call_tool: … → allow` or `AUTHZ_DENIED: …`

**Standalone pieces (optional)**

| Command | Purpose |
|---------|---------|
| `python -m gateway.policy` | Prove the rulebook alone (no MCP) |
| `GATEWAY_ROLE=viewer python -m gateway.gateway` | Gateway over stdio only — looks “stuck” until an MCP client connects |
| `python main.py --alert sample_alert.json` | Deterministic path — **no** gateway (in-process `AlertTools`) |

Rulebook self-check:

```bash
python -m gateway.policy
```

## What makes it unique

1. **MCP-to-MCP proxy, not app-level `if role` checks** — enforcement lives
   on the protocol boundary (`tools/list` / `tools/call`), so every client
   that speaks MCP to the gateway gets the same controls.
2. **Hide, don’t just deny** — least privilege is applied at *discovery*
   time. A viewer never learns `block_ip` exists; authorization is a second
   line if something calls a tool by name anyway.
3. **Policy is separate from enforcement** — `policy.yaml` + `Policy` are a
   dumb allow-list. `gateway.py` is the machinery. You can change who can
   do what without rewriting the proxy.
4. **Role is injected by the orchestrator, not the agent** —
   `GATEWAY_ROLE` / `--role` is fixed when the gateway process starts. The
   agent cannot pick `"admin"` via a tool argument.
5. **Authz before schema** — unauthorized callers don’t get free lessons
   about argument shapes via `SCHEMA_INVALID` messages.
6. **One shared backend session per gateway connection** — tool state
   (`alerts`, `blocked_ips`, …) stays coherent for the run, unlike opening
   a fresh MCP process per tool call.
7. **Labeled denials** — `AUTHZ_DENIED:` / `SCHEMA_INVALID:` in the
   `CallToolResult` text, because MCP 1.x doesn’t give clean error codes
   through the call-tool decorator path.

## What this does *not* guarantee

The real backend (`mcp_server.py`) has no concept of the gateway. It just
answers whoever connects to it. The security here comes from there being
exactly one legitimate way to reach it in this codebase — through the
gateway (`mcp_client.open_mcp_session` → `gateway.gateway` →
`mcp_connection` → `mcp_server`).

If new code elsewhere ever connects to the backend directly, that code
bypasses every check above. The gateway is necessary but not
self-enforcing; keeping it the *only* path in is a discipline the
codebase has to maintain, not something the gateway does automatically.

Also: the optional **local findings summary** in `main.py` (LLM prose after
tool results) is *not* the MCP `summarize_alert` tool and is not
role-gated — it only narrates what the gateway already allowed.
