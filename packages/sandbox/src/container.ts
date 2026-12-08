import { lstat, realpath, readdir } from 'node:fs/promises';
import { isAbsolute, parse, relative, resolve, sep } from 'node:path';
import { SANDBOX_IMAGE_REFERENCE } from './runtime.js';

export interface SandboxRunConfig {
  readonly image: string;
  readonly snapshotDirectory: string;
  readonly outputDirectory: string;
  readonly command: readonly string[];
  readonly egress?: { readonly mode: 'none' } | {
    readonly mode: 'proxy';
    readonly socketPath: string;
  };
}

export interface SandboxRunCommand {
  readonly executable: 'docker' | 'podman';
  readonly args: readonly string[];
}

export class SandboxContainerConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SandboxContainerConfigError';
  }
}

export async function createSandboxRunCommand(
  runtime: 'docker' | 'podman',
  config: SandboxRunConfig,
): Promise<SandboxRunCommand> {
  validateImage(config.image);
  validateCommand(config.command);

  const snapshot = await validateDirectory(config.snapshotDirectory, 'snapshot');
  const output = await validateDirectory(config.outputDirectory, 'output');
  const proxySocket = config.egress?.mode === 'proxy'
    ? await validateProxySocket(config.egress.socketPath)
    : undefined;
  if (pathsOverlap(snapshot, output)) {
    throw new SandboxContainerConfigError(
      'snapshot and output directories must not overlap',
    );
  }
  if ((await readdir(output)).length > 0) {
    throw new SandboxContainerConfigError(
      'output directory must be empty before mounting it writable',
    );
  }
  if (
    proxySocket !== undefined &&
    (pathsOverlap(snapshot, proxySocket) || pathsOverlap(output, proxySocket))
  ) {
    throw new SandboxContainerConfigError(
      'egress proxy socket must not overlap snapshot or output directories',
    );
  }

  return {
    executable: runtime,
    args: [
      'run',
      '--rm',
      '--pull=never',
      '--network=none',
      '--read-only',
      '--cap-drop=ALL',
      '--security-opt=no-new-privileges',
      '--pids-limit=128',
      '--memory=512m',
      '--cpus=1',
      '--user=1000:1000',
      '--tmpfs=/tmp:rw,noexec,nosuid,size=64m',
      `--mount=type=bind,source=${snapshot},target=/work,readonly`,
      `--mount=type=bind,source=${output},target=/out`,
      ...(proxySocket === undefined
        ? []
        : [
            `--mount=type=bind,source=${proxySocket},target=/run/agentseal-egress.sock`,
          ]),
      '--workdir=/work',
      config.image,
      ...config.command,
    ],
  };
}

async function validateProxySocket(path: string): Promise<string> {
  if (!isAbsolute(path) || path.includes('\0') || path.includes(',')) {
    throw new SandboxContainerConfigError(
      'egress proxy socket must be an absolute path without commas or NUL bytes',
    );
  }

  const absolute = resolve(path);
  if (absolute === parse(absolute).root) {
    throw new SandboxContainerConfigError(
      'egress proxy socket must not be a filesystem root',
    );
  }

  let metadata;
  try {
    metadata = await lstat(absolute);
  } catch (error) {
    if (isErrorCode(error, 'ENOENT')) {
      throw new SandboxContainerConfigError('egress proxy socket does not exist');
    }
    throw error;
  }
  if (metadata.isSymbolicLink() || !metadata.isSocket()) {
    throw new SandboxContainerConfigError(
      'egress proxy path must be a Unix socket, not a symlink',
    );
  }
  return realpath(absolute);
}

async function validateDirectory(path: string, label: string): Promise<string> {
  if (!isAbsolute(path) || path.includes('\0') || path.includes(',')) {
    throw new SandboxContainerConfigError(
      `${label} directory must be an absolute path without commas or NUL bytes`,
    );
  }

  const absolute = resolve(path);
  if (absolute === parse(absolute).root) {
    throw new SandboxContainerConfigError(
      `${label} directory must not be a filesystem root`,
    );
  }

  let metadata;
  try {
    metadata = await lstat(absolute);
  } catch (error) {
    if (isErrorCode(error, 'ENOENT')) {
      throw new SandboxContainerConfigError(`${label} directory does not exist`);
    }
    throw error;
  }
  if (metadata.isSymbolicLink()) {
    throw new SandboxContainerConfigError(
      `${label} directory must not be a symlink`,
    );
  }
  if (!metadata.isDirectory()) {
    throw new SandboxContainerConfigError(
      `${label} mount source must be a directory`,
    );
  }
  return realpath(absolute);
}

function validateImage(image: string): void {
  const prefix = `${SANDBOX_IMAGE_REFERENCE}@sha256:`;
  if (!image.startsWith(prefix)) {
    throw new SandboxContainerConfigError(
      'sandbox image must use the AgentSeal image repository and an immutable sha256 digest',
    );
  }
  const digest = image.slice(prefix.length);
  if (!/^[a-f0-9]{64}$/.test(digest) || /^0{64}$/.test(digest)) {
    throw new SandboxContainerConfigError(
      'sandbox image digest must be a non-placeholder sha256 digest',
    );
  }
}

function validateCommand(command: readonly string[]): void {
  if (
    command.length === 0 ||
    command.some((argument) => argument.length === 0 || argument.includes('\0'))
  ) {
    throw new SandboxContainerConfigError(
      'container command must contain non-empty arguments without NUL bytes',
    );
  }
}

function pathsOverlap(first: string, second: string): boolean {
  return isWithin(first, second) || isWithin(second, first);
}

function isWithin(parent: string, child: string): boolean {
  const path = relative(parent, child);
  return path === '' || (path !== '..' && !path.startsWith(`..${sep}`) && !isAbsolute(path));
}

function isErrorCode(error: unknown, code: string): boolean {
  return (
    typeof error === 'object' &&
    error !== null &&
    'code' in error &&
    error.code === code
  );
}
