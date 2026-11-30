import { mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DEFAULT_CONFIG, EnvironmentError, UsageError } from '@agentseal/core';
import { afterEach, describe, expect, it } from 'vitest';
import { createLock } from '../src/lock.js';
import { verifyLock } from '../src/verify.js';

let root: string | undefined;

afterEach(async () => {
  if (root !== undefined) await rm(root, { recursive: true, force: true });
  root = undefined;
});

async function setup(): Promise<string> {
  root = await mkdtemp(join(tmpdir(), 'agentseal-verify-'));
  await writeFile(join(root, 'CLAUDE.md'), 'initial\n');
  await createLock(root, new Date('2026-11-28T12:00:00.000Z'));
  return root;
}

describe('verifyLock', () => {
  it('accepts an unchanged inventory regardless of generatedAt', async () => {
    const projectRoot = await setup();

    const result = await verifyLock(projectRoot);

    expect(result).toMatchObject({ path: 'agent-lock.json', ok: true, changes: [] });
    expect(result.entriesChecked).toBe(1);
  });

  it('reports current lines and escaped invisibles for modified artifacts', async () => {
    const projectRoot = await setup();
    await writeFile(
      join(projectRoot, 'CLAUDE.md'),
      'initial\nupdated\u200b\u001b[31m\nliteral \\u{200B}\n',
    );

    const result = await verifyLock(projectRoot);

    expect(result.ok).toBe(false);
    expect(result.changes).toHaveLength(1);
    const change = result.changes[0];
    expect(change).toMatchObject({
      type: 'modified',
      path: 'CLAUDE.md',
      before: expect.stringMatching(/^[a-f0-9]{64}$/),
      after: expect.stringMatching(/^[a-f0-9]{64}$/),
    });
    if (change?.type === 'modified') {
      expect(change.diff).toContain('Previous content is not stored');
      expect(change.diff).toContain('+2: updated·U+200B··U+001B·[31m');
      expect(change.diff).toContain('+3: literal \\u{200B}');
      expect(change.diff).not.toContain('+4:');
    }
  });

  it('reports additions and removals separately', async () => {
    const projectRoot = await setup();
    await writeFile(join(projectRoot, '.cursorrules'), 'new surface');
    await rm(join(projectRoot, 'CLAUDE.md'));

    const result = await verifyLock(projectRoot);

    expect(result.changes).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ type: 'added', path: '.cursorrules' }),
        expect.objectContaining({ type: 'removed', path: 'CLAUDE.md' }),
      ]),
    );
  });

  it('rejects a malformed lockfile instead of treating it as clean', async () => {
    const projectRoot = await setup();
    await writeFile(join(projectRoot, 'agent-lock.json'), JSON.stringify({ lockfileVersion: 1 }));

    await expect(verifyLock(projectRoot)).rejects.toThrow(UsageError);
  });

  it('rejects a missing lockfile', async () => {
    const projectRoot = await setup();
    await rm(join(projectRoot, 'agent-lock.json'));

    await expect(verifyLock(projectRoot)).rejects.toThrow(UsageError);
  });

  it('rejects a symlinked lockfile', async () => {
    const projectRoot = await setup();
    const lockPath = join(projectRoot, 'agent-lock.json');
    const targetPath = join(projectRoot, 'saved-lock.json');
    await rm(lockPath);
    await writeFile(targetPath, '{}');
    await symlink('saved-lock.json', lockPath, 'file');

    await expect(verifyLock(projectRoot)).rejects.toThrow(UsageError);
  });

  it('rejects lockfile entries with paths outside the project root', async () => {
    const projectRoot = await setup();
    const lockPath = join(projectRoot, 'agent-lock.json');
    const lockfile = JSON.parse(await readFile(lockPath, 'utf8')) as {
      entries: { path: string }[];
    };
    const [entry] = lockfile.entries;
    if (entry === undefined) throw new Error('test setup did not create a lock entry');
    entry.path = '../../outside';
    await writeFile(lockPath, JSON.stringify(lockfile));

    await expect(verifyLock(projectRoot)).rejects.toThrow(UsageError);
  });

  it('rejects invalid UTF-8 in the lockfile', async () => {
    const projectRoot = await setup();
    await writeFile(join(projectRoot, 'agent-lock.json'), Buffer.from([0xff, 0xfe, 0xfd]));

    await expect(verifyLock(projectRoot)).rejects.toThrow(UsageError);
  });

  it('refuses to report clean when inventory is truncated', async () => {
    const projectRoot = await setup();
    await writeFile(
      join(projectRoot, 'agentseal.config.json'),
      JSON.stringify({
        ...DEFAULT_CONFIG,
        artifacts: { ...DEFAULT_CONFIG.artifacts, maxFiles: 1 },
      }),
    );

    await expect(verifyLock(projectRoot)).rejects.toThrow(EnvironmentError);
  });

  it('refuses to call locked artifacts removed when they exceed the read limit', async () => {
    const projectRoot = await setup();
    await writeFile(join(projectRoot, 'CLAUDE.md'), 'content now exceeds its configured read limit');
    await writeFile(
      join(projectRoot, 'agentseal.config.json'),
      JSON.stringify({
        ...DEFAULT_CONFIG,
        artifacts: { ...DEFAULT_CONFIG.artifacts, maxFileBytes: 16 },
      }),
    );

    await expect(verifyLock(projectRoot)).rejects.toThrow(EnvironmentError);
  });

  it('refuses to report an incomplete inventory when a new artifact exceeds the read limit', async () => {
    const projectRoot = await setup();
    await writeFile(join(projectRoot, 'CLAUDE.local.md'), 'x'.repeat(2049));
    await writeFile(
      join(projectRoot, 'agentseal.config.json'),
      JSON.stringify({
        ...DEFAULT_CONFIG,
        artifacts: { ...DEFAULT_CONFIG.artifacts, maxFileBytes: 2048 },
      }),
    );

    await expect(verifyLock(projectRoot)).rejects.toThrow(EnvironmentError);
  });

  it('refuses to report clean for packs it cannot verify yet', async () => {
    const projectRoot = await setup();
    const lockPath = join(projectRoot, 'agent-lock.json');
    const lockfile = JSON.parse(await readFile(lockPath, 'utf8')) as {
      packs: unknown[];
    };
    lockfile.packs = [{ name: 'third-party', sha256: 'a'.repeat(64) }];
    await writeFile(lockPath, JSON.stringify(lockfile));

    await expect(verifyLock(projectRoot)).rejects.toThrow(EnvironmentError);
  });
});
