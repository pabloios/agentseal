import { execFileSync } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { loadLockfile, UsageError } from '@agentseal/core';
import { afterEach, describe, expect, it } from 'vitest';
import { createLock } from '../src/lock.js';
import { trustLock } from '../src/trust.js';

let root: string | undefined;

afterEach(async () => {
  if (root !== undefined) await rm(root, { recursive: true, force: true });
  root = undefined;
});

async function setup(
  paths: readonly string[] = ['CLAUDE.md'],
  reviewer: string | null = 'Trust Reviewer',
): Promise<string> {
  root = await mkdtemp(join(tmpdir(), 'agentseal-trust-'));
  execFileSync('git', ['init', '--quiet'], { cwd: root, stdio: 'ignore' });
  if (reviewer !== null) {
    execFileSync('git', ['config', 'user.name', reviewer], { cwd: root, stdio: 'ignore' });
  }
  for (const path of paths) await writeFile(join(root, path), `content for ${path}\n`);
  await createLock(root, new Date('2026-11-28T12:00:00.000Z'));
  return root;
}

describe('trustLock', () => {
  it('marks one unsigned entry with the configured reviewer and UTC timestamp', async () => {
    const projectRoot = await setup();
    const before = await loadLockfile(join(projectRoot, 'agent-lock.json'));
    const result = await trustLock(
      projectRoot,
      { kind: 'path', path: 'CLAUDE.md' },
      new Date('2026-11-29T13:14:15.000Z'),
    );
    const after = await loadLockfile(join(projectRoot, 'agent-lock.json'));
    const beforeEntry = before.entries.find((entry) => entry.path === 'CLAUDE.md');
    const afterEntry = after.entries.find((entry) => entry.path === 'CLAUDE.md');

    expect(result).toEqual({
      paths: ['CLAUDE.md'],
      reviewedBy: 'Trust Reviewer',
      reviewedAt: '2026-11-29T13:14:15.000Z',
    });
    expect(afterEntry).toMatchObject({
      trust: 'reviewed',
      reviewedBy: 'Trust Reviewer',
      reviewedAt: '2026-11-29T13:14:15.000Z',
      sha256: beforeEntry?.sha256,
      sha256Normalized: beforeEntry?.sha256Normalized,
    });
    expect(after.generatedAt).toBe(before.generatedAt);
    expect(after.tool).toBe(before.tool);
  });

  it('trusts only unsigned entries in bulk and preserves stronger states', async () => {
    const projectRoot = await setup(['CLAUDE.md', 'AGENTS.md', '.cursorrules']);
    const lockPath = join(projectRoot, 'agent-lock.json');
    const before = await loadLockfile(lockPath);
    await writeFile(
      lockPath,
      JSON.stringify({
        ...before,
        entries: before.entries.map((entry) => {
          if (entry.path === 'AGENTS.md') {
            return {
              ...entry,
              trust: 'reviewed',
              reviewedBy: 'Previous Reviewer',
              reviewedAt: '2026-11-28T12:30:00.000Z',
            };
          }
          if (entry.path === '.cursorrules') return { ...entry, trust: 'pinned-upstream' };
          return entry;
        }),
      }),
    );

    const result = await trustLock(
      projectRoot,
      { kind: 'all', confirmed: true },
      new Date('2026-11-29T13:14:15.000Z'),
    );
    const after = await loadLockfile(lockPath);
    const reviewed = after.entries.find((entry) => entry.path === 'CLAUDE.md');
    const previous = after.entries.find((entry) => entry.path === 'AGENTS.md');
    const pinned = after.entries.find((entry) => entry.path === '.cursorrules');

    expect(result.paths).toEqual(['CLAUDE.md']);
    expect(reviewed?.trust).toBe('reviewed');
    expect(previous).toMatchObject({
      trust: 'reviewed',
      reviewedBy: 'Previous Reviewer',
      reviewedAt: '2026-11-28T12:30:00.000Z',
    });
    expect(pinned?.trust).toBe('pinned-upstream');
    expect(after.generatedAt).toBe(before.generatedAt);
  });

  it('rejects unknown paths and invalid single-entry transitions without writing', async () => {
    const projectRoot = await setup();
    const lockPath = join(projectRoot, 'agent-lock.json');
    const initialBytes = await readFile(lockPath);

    await expect(
      trustLock(projectRoot, { kind: 'path', path: '../CLAUDE.md' }),
    ).rejects.toThrow(UsageError);
    expect(await readFile(lockPath)).toEqual(initialBytes);

    const lockfile = await loadLockfile(lockPath);
    await writeFile(
      lockPath,
      JSON.stringify({
        ...lockfile,
        entries: lockfile.entries.map((entry) => ({
          ...entry,
          trust: 'reviewed',
          reviewedBy: 'Existing Reviewer',
          reviewedAt: '2026-11-28T12:30:00.000Z',
        })),
      }),
    );
    const reviewedBytes = await readFile(lockPath);

    await expect(
      trustLock(projectRoot, { kind: 'path', path: 'CLAUDE.md' }),
    ).rejects.toThrow(UsageError);
    expect(await readFile(lockPath)).toEqual(reviewedBytes);
  });

  it('requires a valid git user.name and leaves the lockfile unchanged when missing', async () => {
    const projectRoot = await setup(['CLAUDE.md'], null);
    const lockPath = join(projectRoot, 'agent-lock.json');
    const initialBytes = await readFile(lockPath);
    const previousGlobalConfig = process.env['GIT_CONFIG_GLOBAL'];
    const previousNoSystemConfig = process.env['GIT_CONFIG_NOSYSTEM'];
    const emptyGlobalConfig = join(projectRoot, 'empty-gitconfig');
    await writeFile(emptyGlobalConfig, '');
    process.env['GIT_CONFIG_GLOBAL'] = emptyGlobalConfig;
    process.env['GIT_CONFIG_NOSYSTEM'] = '1';

    try {
      await expect(
        trustLock(projectRoot, { kind: 'path', path: 'CLAUDE.md' }),
      ).rejects.toThrow(UsageError);
      expect(await readFile(lockPath)).toEqual(initialBytes);
    } finally {
      if (previousGlobalConfig === undefined) delete process.env['GIT_CONFIG_GLOBAL'];
      else process.env['GIT_CONFIG_GLOBAL'] = previousGlobalConfig;
      if (previousNoSystemConfig === undefined) delete process.env['GIT_CONFIG_NOSYSTEM'];
      else process.env['GIT_CONFIG_NOSYSTEM'] = previousNoSystemConfig;
    }
  });

  it('rejects control characters in git user.name without changing the lockfile', async () => {
    const projectRoot = await setup(['CLAUDE.md'], 'Reviewer\nInjected');
    const lockPath = join(projectRoot, 'agent-lock.json');
    const initialBytes = await readFile(lockPath);

    await expect(
      trustLock(projectRoot, { kind: 'path', path: 'CLAUDE.md' }),
    ).rejects.toThrow(UsageError);
    expect(await readFile(lockPath)).toEqual(initialBytes);
  });
});
