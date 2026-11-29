import { afterEach, describe, expect, it } from 'vitest';
import { buildLockfile, discover, sha256Hex } from '../src/index.js';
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
