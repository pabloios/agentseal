import { mkdtemp, mkdir, realpath, rm, symlink, writeFile } from 'node:fs/promises';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { createSandboxRunCommand, SandboxContainerConfigError } from '../src/container.js';
import { SANDBOX_IMAGE_REFERENCE } from '../src/runtime.js';

let root: string | undefined;

afterEach(async () => {
  if (root !== undefined) await rm(root, { recursive: true, force: true });
  root = undefined;
});

async function createDirectories(): Promise<{ snapshot: string; output: string }> {
  root = await mkdtemp(join(tmpdir(), 'agentseal-container-'));
  const snapshot = join(root, 'snapshot');
  const output = join(root, 'output');
  await mkdir(snapshot);
  await mkdir(output);
  return { snapshot, output };
}

describe('createSandboxRunCommand', () => {
  it('builds a hardened runtime command with isolated mounts and no host environment flags', async () => {
    const { snapshot, output } = await createDirectories();
    const image = `${SANDBOX_IMAGE_REFERENCE}@sha256:${'a'.repeat(64)}`;
    const resolvedSnapshot = await realpath(snapshot);
    const resolvedOutput = await realpath(output);

    const { executable, args } = await createSandboxRunCommand('docker', {
      image,
      snapshotDirectory: snapshot,
      outputDirectory: output,
      command: ['strace', '-f', 'hook.sh'],
    });

    expect(executable).toBe('docker');
    expect(args).toContain('--network=none');
    expect(args).toContain('--read-only');
    expect(args).toContain('--cap-drop=ALL');
    expect(args).toContain('--security-opt=no-new-privileges');
    expect(args).toContain('--pids-limit=128');
    expect(args).toContain('--memory=512m');
    expect(args).toContain('--cpus=1');
    expect(args).toContain('--user=1000:1000');
    expect(args).toContain('--tmpfs=/tmp:rw,noexec,nosuid,size=64m');
    expect(args).toContain(`--mount=type=bind,source=${resolvedSnapshot},target=/work,readonly`);
    expect(args).toContain(`--mount=type=bind,source=${resolvedOutput},target=/out`);
    expect(args).toContain('--pull=never');
    expect(args).not.toContain('--env');
    expect(args).not.toContain('--env-file');
    expect(args.slice(-4)).toEqual([image, 'strace', '-f', 'hook.sh']);
  });

  it('rejects mutable or placeholder image references', async () => {
    const { snapshot, output } = await createDirectories();

    await expect(
      createSandboxRunCommand('docker', {
        image: `${SANDBOX_IMAGE_REFERENCE}@sha256:${'0'.repeat(64)}`,
        snapshotDirectory: snapshot,
        outputDirectory: output,
        command: ['hook.sh'],
      }),
    ).rejects.toBeInstanceOf(SandboxContainerConfigError);
    await expect(
      createSandboxRunCommand('docker', {
        image: SANDBOX_IMAGE_REFERENCE,
        snapshotDirectory: snapshot,
        outputDirectory: output,
        command: ['hook.sh'],
      }),
    ).rejects.toThrow('immutable sha256 digest');
  });

  it('rejects output directories that already contain host data', async () => {
    const { snapshot, output } = await createDirectories();
    await writeFile(join(output, 'existing.txt'), 'do not expose');

    await expect(
      createSandboxRunCommand('docker', {
        image: `${SANDBOX_IMAGE_REFERENCE}@sha256:${'a'.repeat(64)}`,
        snapshotDirectory: snapshot,
        outputDirectory: output,
        command: ['hook.sh'],
      }),
    ).rejects.toThrow('must be empty');
  });

  it('rejects output mounts nested inside the read-only snapshot', async () => {
    const { snapshot } = await createDirectories();
    const nestedOutput = join(snapshot, 'output');
    await mkdir(nestedOutput);

    await expect(
      createSandboxRunCommand('docker', {
        image: `${SANDBOX_IMAGE_REFERENCE}@sha256:${'a'.repeat(64)}`,
        snapshotDirectory: snapshot,
        outputDirectory: nestedOutput,
        command: ['hook.sh'],
      }),
    ).rejects.toThrow('must not overlap');
  });

  it('rejects symlinked mount roots and unsafe comma-containing paths', async () => {
    const { snapshot, output } = await createDirectories();
    const linkPath = join(root ?? '', 'snapshot-link');
    await symlink(snapshot, linkPath);
    const image = `${SANDBOX_IMAGE_REFERENCE}@sha256:${'a'.repeat(64)}`;

    await expect(
      createSandboxRunCommand('docker', {
        image,
        snapshotDirectory: linkPath,
        outputDirectory: output,
        command: ['hook.sh'],
      }),
    ).rejects.toThrow('must not be a symlink');

    const commaRoot = join(root ?? '', 'comma,path');
    await mkdir(commaRoot);
    await expect(
      createSandboxRunCommand('podman', {
        image,
        snapshotDirectory: commaRoot,
        outputDirectory: output,
        command: ['hook.sh'],
      }),
    ).rejects.toThrow('without commas');
  });

  it('mounts the optional Unix proxy socket while retaining network isolation', async () => {
    const { snapshot, output } = await createDirectories();
    const socketPath = join(root ?? '', 'egress.sock');
    const server = createServer();
    await new Promise<void>((resolve, reject) => {
      server.once('error', reject);
      server.listen(socketPath, resolve);
    });

    try {
      const { args } = await createSandboxRunCommand('podman', {
        image: `${SANDBOX_IMAGE_REFERENCE}@sha256:${'a'.repeat(64)}`,
        snapshotDirectory: snapshot,
        outputDirectory: output,
        command: ['python3', '-m', 'engine.sandbox'],
        egress: { mode: 'proxy', socketPath },
      });

      expect(args).toContain('--network=none');
      expect(args).toContain(
        `--mount=type=bind,source=${await realpath(socketPath)},target=/run/agentseal-egress.sock`,
      );
    } finally {
      await new Promise<void>((resolve, reject) => {
        server.close((error) => (error ? reject(error) : resolve()));
      });
    }
  });

  it('rejects a regular file masquerading as the egress proxy socket', async () => {
    const { snapshot, output } = await createDirectories();
    const socketPath = join(root ?? '', 'not-a-socket');
    await writeFile(socketPath, 'not a socket');

    await expect(
      createSandboxRunCommand('docker', {
        image: `${SANDBOX_IMAGE_REFERENCE}@sha256:${'a'.repeat(64)}`,
        snapshotDirectory: snapshot,
        outputDirectory: output,
        command: ['python3', '-m', 'engine.sandbox'],
        egress: { mode: 'proxy', socketPath },
      }),
    ).rejects.toThrow('must be a Unix socket');
  });
});
