# A limited MCP catalog over FUSE

Give a batch job a mount with just the resources and tools it needs. In this example the job can read a document and a skill, inspect the `lookup` tool, and run `do_stuff` once.

Run from the repository root.

```sh
./examples/fuse-policy/run.sh
```

- **Linux** uses the [build prerequisites](../../README.md#build), Python 3, Bash, `mountpoint`, `fusermount3`, and access to `/dev/fuse`.
- **macOS** uses Docker Desktop. Start Docker Desktop before running the script. It builds and mounts inside a disposable Linux container with access to `/dev/fuse` and mount capability. The container reads the checkout through a read-only bind mount and downloads its build dependencies.

The [script](run.sh) starts the bundled stdio server in a temporary mount and cleans up on exit. It makes no network requests to an MCP server.

| Policy | What you see | When it helps |
| --- | --- | --- |
| `--allow-resource foo://a/b`, `--allow-resource skill://org/demo`, `--deny-resource skill://org/demo/ref` | The document at `foo://a/b/c` and the `demo` skill are visible. The skill's `ref/` subtree is absent. | Give a job the references it needs from a shared catalog. |
| `--allow-tool do_stuff`, `--allow-tool lookup` | The mounted `tools/` directory contains those two tools. | Expose a short tool list to a workflow. |
| `--no-exec-tool lookup` | `bash PATH --help` displays the tool's arguments. An invocation returns `EACCES`. | Review a tool's interface before enabling execution. |
| `--max-tool-calls do_stuff=1` | The first call prints `{"foo":7}`. `user.mcp.remaining_calls` drops from `1` to `0`, and the second call returns `EACCES`. | Limit the job to one dispatched call, even if it retries. |

All callers on the mount share the budget for a tool. Remounting starts a fresh budget. These policies govern operations through mcpfs. Server-side authorization governs direct connections and what an allowed tool can do or return.
