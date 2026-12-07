import {
  chmod,
  lstat,
  mkdtemp,
  mkdir,
  readFile,
  rm,
  symlink,
  writeFile,
} from 'node:fs/promises';
import { execFileSync, spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { installPostCheckoutHook } from '../src/hooks.js';

let temporaryRoot: string | undefined;

afterEach(async () => {
  if (temporaryRoot !== undefined) await rm(temporaryRoot, { recursive: true, force: true });
  temporaryRoot = undefined;
});

async function createRepository(): Promise<string> {
  temporaryRoot = await mkdtemp(join(tmpdir(), "agentseal hook '"));
  const repository = join(temporaryRoot, 'repository');
  await mkdir(repository);
  execFileSync('git', ['init', '-q', repository]);
  execFileSync('git', ['-C', repository, 'config', 'user.name', 'AgentSeal Test']);
  execFileSync('git', ['-C', repository, 'config', 'user.email', 'agentseal@example.test']);
  await writeFile(join(repository, 'tracked.txt'), 'tracked\n');
  execFileSync('git', ['-C', repository, 'add', 'tracked.txt']);
  execFileSync('git', ['-C', repository, 'commit', '-q', '-m', 'initial']);
  return repository;
}

async function createFailingCli(): Promise<{ cliPath: string; logPath: string }> {
  if (temporaryRoot === undefined) throw new Error('test repository is not initialized');
  const cliPath = join(temporaryRoot, 'fake cli.mjs');
  const logPath = join(temporaryRoot, 'invocations.jsonl');
  await writeFile(
    cliPath,
    [
      "import { appendFileSync } from 'node:fs';",
      `appendFileSync(${JSON.stringify(logPath)}, JSON.stringify(process.argv.slice(2)) + ${JSON.stringify('\n')});`,
      "process.stdout.write('simulated verification failure\\n');",
      'process.exitCode = 1;',
    ].join('\n'),
  );
  return { cliPath, logPath };
}

function runBranchCheckout(repository: string) {
  return spawnSync('git', ['-C', repository, 'switch', '-c', 'agentseal-test'], {
    encoding: 'utf8',
  });
}

describe('installPostCheckoutHook', () => {
  it('warns on verification failure without blocking branch checkout', async () => {
    const repository = await createRepository();
    const { cliPath, logPath } = await createFailingCli();
    await writeFile(join(repository, 'agent-lock.json'), '{}\n');

    const installed = await installPostCheckoutHook(repository, process.execPath, cliPath);
    const checkout = runBranchCheckout(repository);

    expect(installed.changed).toBe(true);
    expect(checkout.status).toBe(0);
    expect(checkout.stderr).toContain('AgentSeal: verification failed');
    expect(checkout.stdout).not.toContain('simulated verification failure');
    expect(await readFile(logPath, 'utf8')).toBe('["verify","."]\n');
    if (process.platform !== 'win32') {
      expect((await lstat(installed.path)).mode & 0o111).not.toBe(0);
    }
  });

  it('skips file checkouts and repositories without a lockfile', async () => {
    const repository = await createRepository();
    const { cliPath, logPath } = await createFailingCli();
    await installPostCheckoutHook(repository, process.execPath, cliPath);

    expect(runBranchCheckout(repository).status).toBe(0);
    await writeFile(join(repository, 'agent-lock.json'), '{}\n');
    await writeFile(join(repository, 'tracked.txt'), 'changed\n');
    execFileSync('git', ['-C', repository, 'checkout', '--', 'tracked.txt']);

    await expect(readFile(logPath, 'utf8')).rejects.toMatchObject({ code: 'ENOENT' });
  });

  it('preserves existing shell hooks, runs before early exits, and is idempotent', async () => {
    const repository = await createRepository();
    const { cliPath, logPath } = await createFailingCli();
    await writeFile(join(repository, 'agent-lock.json'), '{}\n');
    const hookPath = join(repository, '.git', 'hooks', 'post-checkout');
    const existingHook = '#!/bin/sh\nprintf done > existing-hook-ran\nexit 0\n';
    await writeFile(hookPath, existingHook);
    await chmod(hookPath, 0o755);

    const first = await installPostCheckoutHook(repository, process.execPath, cliPath);
    const installedContent = await readFile(hookPath, 'utf8');
    await chmod(hookPath, 0o644);
    const second = await installPostCheckoutHook(repository, process.execPath, cliPath);
    const third = await installPostCheckoutHook(repository, process.execPath, cliPath);
    const checkout = runBranchCheckout(repository);

    expect(first.changed).toBe(true);
    expect(second.changed).toBe(process.platform !== 'win32');
    expect(third.changed).toBe(false);
    expect(await readFile(hookPath, 'utf8')).toBe(installedContent);
    if (process.platform !== 'win32') {
      expect((await lstat(hookPath)).mode & 0o100).not.toBe(0);
    }
    expect(installedContent).toContain('printf done > existing-hook-ran\nexit 0\n');
    expect(checkout.status).toBe(0);
    expect(await readFile(logPath, 'utf8')).toBe('["verify","."]\n');
    expect(await readFile(join(repository, 'existing-hook-ran'), 'utf8')).toBe('done');
  });

  it('installs under the configured core.hooksPath', async () => {
    const repository = await createRepository();
    const { cliPath, logPath } = await createFailingCli();
    await writeFile(join(repository, 'agent-lock.json'), '{}\n');
    execFileSync('git', ['-C', repository, 'config', 'core.hooksPath', 'custom hooks']);

    const installed = await installPostCheckoutHook(repository, process.execPath, cliPath);
    const repositoryRoot = execFileSync('git', ['-C', repository, 'rev-parse', '--show-toplevel'], {
      encoding: 'utf8',
    }).trim();
    expect(installed.path).toBe(join(repositoryRoot, 'custom hooks', 'post-checkout'));
    expect(runBranchCheckout(repository).status).toBe(0);
    expect(await readFile(logPath, 'utf8')).toBe('["verify","."]\n');
  });

  it('refuses to modify an existing non-shell hook', async () => {
    const repository = await createRepository();
    const { cliPath } = await createFailingCli();
    const hookPath = join(repository, '.git', 'hooks', 'post-checkout');
    const existingHook = '#!/usr/bin/env python\nprint("not a shell hook")\n';
    await writeFile(hookPath, existingHook);

    await expect(
      installPostCheckoutHook(repository, process.execPath, cliPath),
    ).rejects.toThrow('shell');
    expect(await readFile(hookPath, 'utf8')).toBe(existingHook);
  });

  it.skipIf(process.platform === 'win32')('refuses to follow an existing hook symlink', async () => {
    const repository = await createRepository();
    const { cliPath } = await createFailingCli();
    const hooksDirectory = join(repository, '.git', 'hooks');
    const targetPath = join(hooksDirectory, 'shared-hook');
    const hookPath = join(hooksDirectory, 'post-checkout');
    const existingHook = '#!/bin/sh\nexit 0\n';
    await writeFile(targetPath, existingHook);
    await symlink(targetPath, hookPath);

    await expect(
      installPostCheckoutHook(repository, process.execPath, cliPath),
    ).rejects.toThrow('symlink');
    expect(await readFile(targetPath, 'utf8')).toBe(existingHook);
  });
});
