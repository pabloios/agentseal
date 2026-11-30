import { afterEach, describe, expect, it } from 'vitest';
import {
  buildLockfile,
  diffLockfiles,
  discover,
  loadLockfile,
  sha256Hex,
  UsageError,
  type Lockfile,
} from '../src/index.js';
import { put, tempProject, type TempProject } from './helpers.js';

let project: TempProject | undefined;

afterEach(async () => {
  await project?.cleanup();
  project = undefined;
});

describe('buildLockfile', () => {
  it('creates sorted unsigned entries from raw inventory metadata', async () => {
    project = await tempProject();
    const rawContext = Buffer.from('\uFEFFrules\r\n');
    await put(project.root, 'CLAUDE.md', rawContext);
    await put(project.root, '.claude/settings.json', '{"hooks":{}}');
    const inventory = await discover({ root: project.root });

    const lockfile = buildLockfile(
      { ...inventory, artifacts: [...inventory.artifacts].reverse() },
      {
        tool: 'agentseal/0.1.0-test',
        generatedAt: '2026-11-28T12:00:00.000Z',
      },
    );

    expect(lockfile).toMatchObject({
      lockfileVersion: 1,
      tool: 'agentseal/0.1.0-test',
      generatedAt: '2026-11-28T12:00:00.000Z',
      packs: [],
    });
    expect(lockfile.entries.map((entry) => entry.path)).toEqual([
      '.claude/settings.json',
      'CLAUDE.md',
    ]);
    expect(lockfile.entries).toEqual([
      {
        path: '.claude/settings.json',
        kind: 'hook-config',
        provider: 'claude-code',
        sha256: sha256Hex(Buffer.from('{"hooks":{}}')),
        sha256Normalized: sha256Hex(Buffer.from('{"hooks":{}}')),
        size: 12,
        mode: '100644',
        trust: 'unsigned',
        signature: null,
      },
      {
        path: 'CLAUDE.md',
        kind: 'context',
        provider: 'claude-code',
        sha256: sha256Hex(rawContext),
        sha256Normalized: sha256Hex(Buffer.from('rules\n')),
        size: 10,
        mode: '100644',
        trust: 'unsigned',
        signature: null,
      },
    ]);
  });

  it('keeps lock contents semantically stable when only generatedAt changes', async () => {
    project = await tempProject();
    await put(project.root, 'CLAUDE.md', 'rules');
    const inventory = await discover({ root: project.root });

    const first = buildLockfile(inventory, {
      tool: 'agentseal/0.1.0-test',
      generatedAt: '2026-11-28T12:00:00.000Z',
    });
    const second = buildLockfile(inventory, {
      tool: 'agentseal/0.1.0-test',
      generatedAt: '2026-11-28T12:01:00.000Z',
    });
    const { generatedAt: _firstGeneratedAt, ...firstContent } = first;
    const { generatedAt: _secondGeneratedAt, ...secondContent } = second;

    expect(firstContent).toEqual(secondContent);
  });
});

describe('diffLockfiles', () => {
  const entry = (path: string, sha256: string) => ({
    path,
    kind: 'context' as const,
    provider: 'claude-code' as const,
    sha256,
    sha256Normalized: sha256,
    size: 1,
    mode: '100644',
    trust: 'unsigned' as const,
    signature: null,
  });

  const lockfile = (overrides: Partial<Lockfile> = {}): Lockfile => ({
    lockfileVersion: 1,
    tool: 'agentseal/0.1.0-test',
    generatedAt: '2026-11-28T12:00:00.000Z',
    entries: [entry('CLAUDE.md', 'a'.repeat(64))],
    packs: [],
    ...overrides,
  });

  it('ignores generatedAt and signature property order', () => {
    const first = {
      ...entry('CLAUDE.md', 'a'.repeat(64)),
      signature: { type: 'ed25519' as const, value: 'sig' },
    };
    const second = entry('AGENTS.md', 'b'.repeat(64));
    const before = lockfile({
      entries: [first, second],
      packs: [
        { name: 'first', sha256: 'c'.repeat(64) },
        { name: 'second', sha256: 'd'.repeat(64) },
      ],
    });
    const reorderedSignature = {
      ...first,
      signature: { value: 'sig', type: 'ed25519' as const },
    };
    const after = lockfile({
      generatedAt: '2026-11-29T12:00:00.000Z',
      entries: [reorderedSignature, second],
      packs: before.packs,
    });

    expect(diffLockfiles(before, after)).toEqual({ same: true, changes: [] });
  });

  it('reports entry and pack reordering', () => {
    const before = lockfile({
      entries: [entry('CLAUDE.md', 'a'.repeat(64)), entry('AGENTS.md', 'b'.repeat(64))],
      packs: [
        { name: 'first', sha256: 'c'.repeat(64) },
        { name: 'second', sha256: 'd'.repeat(64) },
      ],
    });
    const after = lockfile({
      entries: [...before.entries].reverse(),
      packs: [...before.packs].reverse(),
    });

    expect(diffLockfiles(before, after)).toEqual({
      same: false,
      changes: [
        {
          type: 'entries-reordered',
          before: ['CLAUDE.md', 'AGENTS.md'],
          after: ['AGENTS.md', 'CLAUDE.md'],
        },
        {
          type: 'packs-reordered',
          before: ['first', 'second'],
          after: ['second', 'first'],
        },
      ],
    });
  });

  it('reports entry additions, removals, and changed semantic fields in path order', () => {
    const previous = entry('CLAUDE.md', 'a'.repeat(64));
    const result = diffLockfiles(
      lockfile({ entries: [previous, entry('AGENTS.md', 'b'.repeat(64))] }),
      lockfile({
        entries: [
          {
            ...previous,
            sha256: 'c'.repeat(64),
            trust: 'reviewed',
            signature: { type: 'ed25519', value: 'new-signature' },
          },
          entry('.cursorrules', 'd'.repeat(64)),
        ],
      }),
    );

    expect(result.same).toBe(false);
    expect(result.changes).toEqual([
      expect.objectContaining({ type: 'entry-added', path: '.cursorrules' }),
      expect.objectContaining({ type: 'entry-removed', path: 'AGENTS.md' }),
      {
        type: 'entry-modified',
        path: 'CLAUDE.md',
        fields: [
          { field: 'sha256', before: 'a'.repeat(64), after: 'c'.repeat(64) },
          { field: 'trust', before: 'unsigned', after: 'reviewed' },
          {
            field: 'signature',
            before: null,
            after: { type: 'ed25519', value: 'new-signature' },
          },
        ],
      },
    ]);
  });

  it('reports tool and pack changes but ignores neither pack metadata nor attestations', () => {
    const previousPack = { name: 'rules', sha256: 'a'.repeat(64), attestation: 'old' };
    const removedPack = { name: 'obsolete', sha256: 'd'.repeat(64) };
    const result = diffLockfiles(
      lockfile({ packs: [previousPack, removedPack] }),
      lockfile({
        tool: 'agentseal/0.2.0',
        packs: [
          { name: 'rules', sha256: 'b'.repeat(64), attestation: 'new' },
          { name: 'additional', sha256: 'c'.repeat(64) },
        ],
      }),
    );

    expect(result.changes).toEqual([
      {
        type: 'tool-modified',
        before: 'agentseal/0.1.0-test',
        after: 'agentseal/0.2.0',
      },
      expect.objectContaining({ type: 'pack-added', name: 'additional' }),
      expect.objectContaining({ type: 'pack-removed', name: 'obsolete' }),
      {
        type: 'pack-modified',
        name: 'rules',
        fields: [
          { field: 'sha256', before: 'a'.repeat(64), after: 'b'.repeat(64) },
          { field: 'attestation', before: 'old', after: 'new' },
        ],
      },
    ]);
  });
});

describe('loadLockfile', () => {
  it('rejects duplicate pack names so signatures map unambiguously', async () => {
    project = await tempProject();
    const lockPath = await put(
      project.root,
      'agent-lock.json',
      JSON.stringify({
        lockfileVersion: 1,
        tool: 'agentseal/0.1.0-test',
        generatedAt: '2026-11-28T12:00:00.000Z',
        entries: [],
        packs: [
          { name: 'vendor/one', sha256: 'a'.repeat(64) },
          { name: 'vendor/one', sha256: 'b'.repeat(64) },
        ],
      }),
    );

    await expect(loadLockfile(lockPath)).rejects.toThrow(UsageError);
  });
});
