import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

export type SandboxRuntime = 'auto' | 'docker' | 'podman' | 'none';
export type DetectedRuntime = 'docker' | 'podman' | 'none';

export interface SandboxRuntimeResult {
  readonly available: boolean;
  readonly runtime: DetectedRuntime;
  readonly version: string | null;
  readonly image: string;
}

export type RuntimeProbe = (binary: 'docker' | 'podman') => Promise<string>;

export class SandboxRuntimeError extends Error {
  readonly code:
    | 'SANDBOX_RUNTIME_UNAVAILABLE'
    | 'SANDBOX_RUNTIME_VERSION_UNSUPPORTED';

  constructor(
    code:
      | 'SANDBOX_RUNTIME_UNAVAILABLE'
      | 'SANDBOX_RUNTIME_VERSION_UNSUPPORTED',
    message: string,
  ) {
    super(message);
    this.name = 'SandboxRuntimeError';
    this.code = code;
  }
}

export const SANDBOX_IMAGE_REFERENCE = 'ghcr.io/pabloios/agentseal-sandbox:0.1.0-alpha.0';
export const SANDBOX_IMAGE_DIGEST =
  'sha256:0000000000000000000000000000000000000000000000000000000000000000';

const MINIMUM_VERSIONS: Readonly<Record<'docker' | 'podman', readonly number[]>> = {
  docker: [20, 10, 0],
  podman: [4, 0, 0],
};

const execFileAsync = promisify(execFile);

export async function detectSandboxRuntime(
  configured: SandboxRuntime,
  probe: RuntimeProbe = probeRuntimeBinary,
): Promise<SandboxRuntimeResult> {
  const image = `${SANDBOX_IMAGE_REFERENCE}@${SANDBOX_IMAGE_DIGEST}`;
  if (configured === 'none') {
    return { available: false, runtime: 'none', version: null, image };
  }

  const candidates: readonly ('docker' | 'podman')[] =
    configured === 'auto' ? ['docker', 'podman'] : [configured];

  for (const runtime of candidates) {
    try {
      const output = await probe(runtime);
      const version = parseRuntimeVersion(output, runtime);
      if (version === null) {
        throw new SandboxRuntimeError(
          'SANDBOX_RUNTIME_VERSION_UNSUPPORTED',
          `${runtime} returned an invalid version`,
        );
      }
      if (!meetsMinimumVersion(runtime, version)) {
        throw new SandboxRuntimeError(
          'SANDBOX_RUNTIME_VERSION_UNSUPPORTED',
          `${runtime} ${version} is unsupported; minimum is ${formatMinimum(runtime)}`,
        );
      }
      return { available: true, runtime, version, image };
    } catch (error) {
      if (error instanceof SandboxRuntimeError) throw error;
    }
  }

  throw new SandboxRuntimeError(
    'SANDBOX_RUNTIME_UNAVAILABLE',
    'no supported container runtime was found; install Docker 20.10+ or Podman 4.0+',
  );
}

async function probeRuntimeBinary(binary: 'docker' | 'podman'): Promise<string> {
  if (binary === 'docker') {
    const { stdout } = await execFileAsync(binary, [
      'version',
      '--format',
      '{{.Client.Version}}',
    ]);
    return stdout.trim();
  }
  const { stdout } = await execFileAsync(binary, ['version', '--format', 'json']);
  return stdout.trim();
}

export function parseRuntimeVersion(
  output: string,
  runtime: 'docker' | 'podman',
): string | null {
  if (runtime === 'podman') {
    try {
      const parsed = JSON.parse(output) as { Client?: { Version?: string }; Version?: string };
      const version = parsed.Client?.Version ?? parsed.Version;
      if (typeof version === 'string') return firstVersion(version);
    } catch {
      // Fall through to text parsing for Podman-compatible wrappers.
    }
  }
  return firstVersion(output);
}

function firstVersion(output: string): string | null {
  const match = /\b(\d+\.\d+(?:\.\d+)*)\b/.exec(output);
  return match?.[1] ?? null;
}

function meetsMinimumVersion(
  runtime: 'docker' | 'podman',
  version: string,
): boolean {
  const parts = version.split('.').map((part) => Number.parseInt(part, 10));
  const minimum = MINIMUM_VERSIONS[runtime];
  for (let index = 0; index < minimum.length; index += 1) {
    const actual = parts[index] ?? 0;
    if (actual !== minimum[index]) return actual > (minimum[index] ?? 0);
  }
  return true;
}

function formatMinimum(runtime: 'docker' | 'podman'): string {
  return MINIMUM_VERSIONS[runtime].join('.');
}
