import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DEFAULT_CONFIG, type Lockfile } from '@agentseal/core';
import { afterEach, describe, expect, it } from 'vitest';
import { createLock } from '../src/lock.js';

let root: string | undefined;

afterEach(async () => {
  if (root !== undefined) await rm(root, { recursive: true, force: true });
  root = undefined;
});

describe('createLock', () => {
  it('writes and refreshes the lockfile without including itself', async () => {
    root = await mkdtemp(join(tmpdir(), 'agentseal-lock-'));
    await writeFile(join(root, 'CLAUDE.md'), 'rules');
    await writeFile(
      join(root, 'agentseal.config.json'),
      JSON.stringify({
        ...DEFAULT_CONFIG,
        artifacts: { ...DEFAULT_CONFIG.artifacts, include: ['**/*'] },
      }),
    );

    const first = await createLock(root, new Date('2026-11-28T12:00:00.000Z'));
    const firstOnDisk = JSON.parse(await readFile(join(root, 'agent-lock.json'), 'utf8')) as Lockfile;
    const second = await createLock(root, new Date('2026-11-28T12:01:00.000Z'));
    const secondOnDisk = JSON.parse(
      await readFile(join(root, 'agent-lock.json'), 'utf8'),
    ) as Lockfile;

    expect(firstOnDisk).toEqual(first);
    expect(secondOnDisk).toEqual(second);
    expect(second.entries.map((entry) => entry.path)).toEqual(['CLAUDE.md', 'agentseal.config.json']);
    expect(first.generatedAt).not.toBe(second.generatedAt);
    expect(second.entries).toEqual(first.entries);
  });
});
