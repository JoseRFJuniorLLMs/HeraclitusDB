# HeraclitusDB — Native MCP Server

A [Model Context Protocol](https://modelcontextprotocol.io) server (stdio) that
exposes HeraclitusDB to any MCP client (Claude Code, Claude Desktop, …) as agent
memory. It talks to the running gRPC service (`127.0.0.1:7474`) via the bundled
Python SDK — so an agent gets append-only memory, semantic recall, the full GQL
surface (graph / temporal / fusion / causal / decision) and provenance, with no
custom glue.

> *Panta rhei* — the intelligence lives in the agent; this is the doorway to the river.

## Tools

| Tool | Read/Write | What it does |
|------|-----------|--------------|
| `remember(text, kind, project, tags, parents)` | write | Append a memory (never overwrites) **and embed it** (bge-small) so it's searchable by meaning. Returns `{lsn, id, embedded}`. |
| `recall(query, limit)` | read | **Semantic recall by meaning, not just keywords** — fuses the vector channel (manifold ANN over embedded memories) with the lexical/activation channel (covers older, non-embedded memories). |
| `query(gql)` | read/write | Run any GQL: `MATCH … AS OF`, `NEIGHBORS`, `TRAVERSE`, `FUSE`, `RESOLVE`, `HYPOTHESES`, `WHY`, `COMMUNITY`, `METRICS`, `DECIDE`, `SIMULATE … THEN …`, `ADAPT`, `REQUIRE LSN >= n`, `EXPLAIN`. Returns JSON. |
| `why(event_id, max_depth)` | read | Minimal causal chain over the provenance DAG. |
| `provenance(event_id)` | read | Direct causal parents of an event. |
| `stats()` | read | Server health / view counts / head LSN. |

## Before you start

The semantic part (`recall`, `NEIGHBORS`, `FUSE`…) needs the full edition of HeraclitusDB with
`modules = ["search", "graph"]`. With the core edition, `remember`, `query`, `why`, `provenance` and
`stats` work, and `recall` answers with the name of the module that is missing.

```bash
pip install mcp grpcio fastembed numpy
```

Without `fastembed` the server falls back to text-only recall.

## Run

```bash
export HERACLITUS_TOKEN_FILE=/path/to/writer.token   # a writer credential
python mcp/heraclitus_mcp.py                         # stdio
python mcp/test_mcp.py                               # smoke test, read-only: "ALL OK"
```

| Variable | Default |
|---|---|
| `HERACLITUS_ADDR` | `127.0.0.1:7474` |
| `HERACLITUS_TOKEN_FILE` or `HERACLITUS_TOKEN` | none: only for a server without credentials |
| `HERACLITUS_EMBED_MODEL` | `BAAI/bge-small-en-v1.5` |

## Wire into a client

**Claude Code**, from the repository folder:

```bash
claude mcp add heraclitusdb -e HERACLITUS_TOKEN_FILE=/path/to/writer.token -- python "$PWD/mcp/heraclitus_mcp.py"
```

**Claude Desktop**, in `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "heraclitusdb": {
      "command": "python",
      "args": ["/path/to/HeraclitusDB/mcp/heraclitus_mcp.py"],
      "env": { "HERACLITUS_TOKEN_FILE": "/path/to/writer.token" }
    }
  }
}
```

Then the agent can: *"remember that X, then later recall it"*, *"why did fact Y
get derived?"*, *"find the fraud community around node Z"* — all backed by the
auditable, append-only log.
