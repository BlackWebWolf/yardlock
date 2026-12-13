# AI coding agents (MCP)

Coding agents add and upgrade dependencies all the time. Behind Yardlock, an unapproved version fails like a missing
package, and an agent without context will try another version or work around it. `yardlock mcp` gives the agent
the context: it can ask whether a version is approved before installing it, pick a version that already is, and
file a request with a reason when it needs a new one.

<p align="center"><img alt="A coding agent is asked to add coloured output; it calls check_version for chalk 5.3.0 (not approved in prod), list_approved_versions (none) and request_versions, then gives the user the request link. Tool calls and results are real; the agent's narration is illustrative." src="../images/agent-mcp.gif" width="860"></p>

```
agent ──MCP (stdio)──► yardlock mcp ──HTTPS + your token──► Yardlock API
```

`yardlock mcp` is a [Model Context Protocol](https://modelcontextprotocol.io) server over stdin/stdout, built into
the `yardlock` CLI. It uses the same `YARDLOCK_URL` and `YARDLOCK_TOKEN` as the CLI, so the agent acts as you:
requests show you as the requester, and everything is in the audit log.

## Tools

| Tool | What it does | Writes |
|---|---|---|
| `search_packages` | Packages in the catalog of every format by name: npm, Terraform providers, OCI images, raw tools | no |
| `where_used` | Which CI projects and tokens pulled a package, by version and feed, with first and last pull. For questions such as "which projects use lodash below 4.17.21" | no |
| `check_version` | Whether a version may be installed from a feed: `state` (approved, pending with the request link, requestable, unknown, rejected, expired or revoked), `installable`, `decided` (false only while pending) and `next_action` (`install`, `wait_for_decision`, `request` or `pick_another_version`) | no |
| `list_approved_versions` | Versions of a package installable from a feed now | no |
| `check_lockfile` | Every entry of a lockfile or manifest (`package-lock.json`, `.terraform.lock.hcl`, Dockerfile, Kubernetes YAML) as approved, pending or missing | no |
| `get_request` | Status of a request, per item, with the reasons | no |
| `request_versions` | Files one request (up to 500 versions, one or more feeds) with a reason | yes |

All four formats work the same way. A version no client has fetched yet can still be checked and requested:
Yardlock confirms it exists upstream (npm packument, Terraform registry, OCI manifest, raw publisher checksum)
and only then files it. Raw tools are the one limit: only the tools the operator configured can be requested,
and `search_packages` with format `raw` lists them.

There is no tool to approve, reject, promote or revoke, and there will not be one: agents are requesters.
A person, or the policy, decides. Even an agent running with an approver's token could not approve its own
request, because the requester can never decide their own request. `--read-only` removes `request_versions`, for
agents that should only look.

The server also sends the agent short instructions: check before installing, request with a concrete reason, give
the user the link, and do not work around a refusal (another registry, vendoring, an unapproved version).

## Set up

1. Install the `yardlock` CLI: [download a release](../cli.md#install), or `go install github.com/BlackWebWolf/yardlock/cmd/yardlock@latest`.
2. Create a personal API token (`ylk_...`, [getting a token](../cli.md#getting-a-token)) and keep it in your environment or a secret manager, never in the repo.
3. Register the server with your agent.

**Claude Code**, for yourself:

```sh
claude mcp add yardlock --env YARDLOCK_URL=https://yardlock.example.com -- yardlock mcp --feed prod
```

(`YARDLOCK_TOKEN` comes from your shell environment.) For the whole team, commit `.mcp.json` at the repository
root. Claude Code expands `${VAR}` from each developer's environment, so the file holds no secret:

```json
{
  "mcpServers": {
    "yardlock": {
      "command": "yardlock",
      "args": ["mcp", "--feed", "prod"],
      "env": {
        "YARDLOCK_URL": "https://yardlock.example.com",
        "YARDLOCK_TOKEN": "${YARDLOCK_TOKEN}"
      }
    }
  }
}
```

Other MCP clients (Cursor, VS Code, Codex and others) take the same command, arguments and environment in their
own configuration format.

**Repository instructions.** One line in `CLAUDE.md` or `AGENTS.md` makes the agent use the tools without being
asked:

```markdown
Dependencies come through Yardlock. Before adding or upgrading one, check it with the yardlock MCP tools; if it is
not approved, request it with a reason and give me the link. Never work around a refusal.
```

## Feeds

`--feed` (or `YARDLOCK_FEED`) is the default feed when a tool call names none. Use the feed your builds install
from. Most teams use `prod` for application repositories and `sandbox` for experiments. A tool call can always name
another feed.

## Try it locally

In the local stack (`make try`) the CLI is already in the clients container. To see the protocol by hand:

```sh
make try-shell
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"me","version":"0"}}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"check_version","arguments":{"format":"npm","name":"chalk","version":"5.3.0"}}}' \
  | yardlock mcp --feed sandbox
```
