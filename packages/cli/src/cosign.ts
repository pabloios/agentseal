import { execFile } from 'node:child_process';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { EnvironmentError } from '@agentseal/core';

const COSIGN_COMMAND = 'cosign';
const COSIGN_TIMEOUT_MS = 30_000;
const COSIGN_MAX_OUTPUT_BYTES = 64 * 1024;
const MIN_COSIGN_VERSION = [3, 1, 6] as const;

export interface SigstoreBlobInput {
  readonly blob: Uint8Array;
  readonly bundle: Uint8Array;
  readonly trustedRoot: Uint8Array;
  readonly certificateIdentity: string;
  readonly oidcIssuer: string;
}

export interface CosignExecutionOptions {
  readonly cwd: string;
  readonly timeout: number;
  readonly maxBuffer: number;
  readonly shell: false;
  readonly windowsHide: true;
}

export type CosignExecutor = (
  file: string,
  args: readonly string[],
  options: CosignExecutionOptions,
) => Promise<string>;

export async function verifySigstoreBlob(
  input: SigstoreBlobInput,
  executor: CosignExecutor = executeCosign,
): Promise<boolean> {
  const directory = await mkdtemp(join(tmpdir(), 'agentseal-cosign-'));
  try {
    const blobPath = join(directory, 'pack.blob');
    const bundlePath = join(directory, 'bundle.json');
    const trustedRootPath = join(directory, 'trusted-root.json');
    await writeFile(blobPath, input.blob, { flag: 'wx', mode: 0o600 });
    await writeFile(bundlePath, input.bundle, { flag: 'wx', mode: 0o600 });
    await writeFile(trustedRootPath, input.trustedRoot, { flag: 'wx', mode: 0o600 });

    const options: CosignExecutionOptions = {
      cwd: directory,
      timeout: COSIGN_TIMEOUT_MS,
      maxBuffer: COSIGN_MAX_OUTPUT_BYTES,
      shell: false,
      windowsHide: true,
    };
    const version = await executeAndClassify(
      executor,
      ['version'],
      options,
      'COSIGN_UNAVAILABLE',
    );
    if (!isSupportedVersion(version)) {
      throw new EnvironmentError(
        'COSIGN_UNSUPPORTED_VERSION',
        'offline Sigstore verification requires Cosign v3.1.6 or newer in major version 3',
      );
    }

    const args = [
      'verify-blob',
      blobPath,
      '--bundle',
      bundlePath,
      '--trusted-root',
      trustedRootPath,
      '--new-bundle-format',
      '--offline',
      '--certificate-identity',
      input.certificateIdentity,
      '--certificate-oidc-issuer',
      input.oidcIssuer,
    ];
    try {
      await executor(COSIGN_COMMAND, args, options);
      return true;
    } catch (error) {
      if (isVerificationRejection(error)) return false;
      throw environmentFailure(error);
    }
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}

async function executeAndClassify(
  executor: CosignExecutor,
  args: readonly string[],
  options: CosignExecutionOptions,
  code: string,
): Promise<string> {
  try {
    return await executor(COSIGN_COMMAND, args, options);
  } catch (error) {
    throw environmentFailure(error, code);
  }
}

function executeCosign(
  file: string,
  args: readonly string[],
  options: CosignExecutionOptions,
): Promise<string> {
  return new Promise((resolve, reject) => {
    execFile(file, [...args], options, (error, stdout) => {
      if (error !== null) {
        reject(error);
      } else {
        resolve(stdout);
      }
    });
  });
}

function isSupportedVersion(output: string): boolean {
  const match = /(?:^|\n)GitVersion:\s*v?(\d+)\.(\d+)\.(\d+)(?:\s|$)/.exec(output);
  if (match === null) return false;
  const version = match.slice(1).map(Number);
  const [major, minor, patch] = version;
  if (major !== 3 || minor === undefined || patch === undefined) return false;
  if (minor > MIN_COSIGN_VERSION[1]) return true;
  return minor === MIN_COSIGN_VERSION[1] && patch >= MIN_COSIGN_VERSION[2];
}

function isVerificationRejection(error: unknown): boolean {
  const details = processError(error);
  return details?.code === 1 && details.signal === null && !details.killed;
}

function environmentFailure(error: unknown, code = 'COSIGN_VERIFY_FAILED'): EnvironmentError {
  const details = processError(error);
  if (details?.code === 'ENOENT') {
    return new EnvironmentError('COSIGN_UNAVAILABLE', 'Cosign is required for Sigstore packs');
  }
  if (details?.code === 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER') {
    return new EnvironmentError('COSIGN_OUTPUT_LIMIT', 'Cosign exceeded its output limit');
  }
  if (details !== undefined && (details.killed || details.signal !== null)) {
    return new EnvironmentError('COSIGN_TIMEOUT', 'Cosign timed out or was terminated');
  }
  if (details?.code === 1 && details.signal === null && !details.killed) {
    return new EnvironmentError(
      'COSIGN_UNSUPPORTED_VERSION',
      'Cosign rejected the required offline verification options',
    );
  }
  return new EnvironmentError(code, 'Cosign could not complete offline verification');
}

function processError(
  error: unknown,
): { readonly code: number | string | null; readonly signal: string | null; readonly killed: boolean } | undefined {
  if (typeof error !== 'object' || error === null) return undefined;
  const code = 'code' in error ? error.code : undefined;
  const signal = 'signal' in error ? error.signal : undefined;
  const killed = 'killed' in error ? error.killed : undefined;
  if (
    (typeof code !== 'number' && typeof code !== 'string' && code !== null) ||
    (typeof signal !== 'string' && signal !== null && signal !== undefined) ||
    (typeof killed !== 'boolean' && killed !== undefined)
  ) {
    return undefined;
  }
  return {
    code: code ?? null,
    signal: signal ?? null,
    killed: killed ?? false,
  };
}
