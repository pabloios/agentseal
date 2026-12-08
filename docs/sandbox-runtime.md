# Sandbox runtime detection

`@agentseal/sandbox` detects a container runtime before AgentSeal starts a
behavioral sandbox run. Detection is fail-closed and does not execute the hook
or MCP server.

Supported modes:

- `auto`: try Docker first, then Podman.
- `docker`: require Docker; do not fall back.
- `podman`: require Podman; do not fall back.
- `none`: disable the sandbox and return no runtime.

Minimum versions:

| Runtime | Minimum |
|---|---|
| Docker | 20.10.0 |
| Podman | 4.0.0 |

Detection reports the runtime, installed version and immutable image reference.
The image reference includes an OCI digest; tagged image names are not sufficient
as the sandbox image contract.

```ts
import { detectSandboxRuntime } from '@agentseal/sandbox';

const runtime = await detectSandboxRuntime('auto');
if (!runtime.available) {
  throw new Error('sandbox runtime disabled');
}
```

Errors use stable codes:

- `SANDBOX_RUNTIME_UNAVAILABLE`
- `SANDBOX_RUNTIME_VERSION_UNSUPPORTED`

The sandbox image currently reserves the release-family image reference. The
published immutable digest must replace the development pin before end-to-end
sandbox runs; the run-argument builder rejects the all-zero development digest.

## Container run restrictions

The `createSandboxRunCommand` builder prepares Docker- and Podman-compatible
`run` arguments. It uses no shell and does not forward the host environment.
The command drops all capabilities, disables networking, mounts the root
filesystem read-only, limits PIDs/memory/CPU, enables `no-new-privileges`,
uses UID/GID `1000:1000`, and provides a noexec/nosuid `/tmp`.

The input snapshot is mounted read-only at `/work`. An empty, separate output
directory is mounted writable at `/out`; these paths cannot overlap, be
symlinks, contain commas, or name filesystem roots. Image pulling is disabled:
the pinned image must already exist locally. The builder only prepares argv;
it does not start containers or run repository code.

## Traced workload runner

`engine/sandbox.py` is the container-side runner. It accepts a command as an
argument vector and invokes only `/usr/bin/strace` with file, network, process,
and signal tracing enabled, including `-ttt` timestamps. The workload runs
with an empty environment from `/work`; its trace is written to `/out/raw`.
Shell parsing is not used.

The runner refuses to start unless the image contains
`/etc/agentseal-sandbox`, a root-owned, non-writable regular file containing
`agentseal-sandbox-v1`. The image must provide this marker before the runner is
packaged for use. The module is intended to be the container's PID 1: after a
maximum 30-second timeout it sends `SIGTERM`, escalates to `SIGKILL` for the
traced process group, and exits so the container runtime can clean up remaining
processes in the container.

`engine/mcp_probe.py` launches MCP stdio servers under the same tracer, relays
newline-delimited JSON-RPC over pipes, and writes the bounded transcript to
`/out`. It requires the same image marker and uses only a fixed sandbox `PATH`,
never the host environment. `safe-call` remains opt-in because it invokes tool
code, even though its dummy arguments and process are sandboxed.

This runner does not start Docker or Podman on the host. End-to-end execution
remains blocked until the immutable sandbox image is published and pinned.
