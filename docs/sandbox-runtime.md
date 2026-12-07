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
published immutable digest must replace the development pin before T3.3-T3.4
start containers.
