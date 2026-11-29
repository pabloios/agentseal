import { execFileSync } from 'node:child_process';
import { createServer } from 'node:net';
import { chmod, mkdir, symlink, unlink, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  discover,
  detectProviders,
  resolveRoot,
  sha256Text,
  type InventoryResult,
  UsageError,
} from '../src/index.js';
import { walk } from '../src/inventory/walk.js';
import { canonical, put, tempProject, type TempProject } from './helpers.js';

let project: TempProject | undefined;

afterEach(async () => {
  await project?.cleanup();
  project = undefined;
});

async function setup(): Promise<string> {
  project = await tempProject();
  return project.root;
}

function paths(result: InventoryResult): string[] {
  return result.artifacts.map((artifact) => artifact.path);
}

function kinds(result: InventoryResult): Record<string, string> {
  return Object.fromEntries(result.artifacts.map((artifact) => [artifact.path, artifact.kind]));
}

describe('discover — surfaces', () => {
  it('finds the documented agent surfaces and ignores everything else', async () => {
    const root = await setup();
    await put(root, 'CLAUDE.md', '# Rules\n');
    await put(root, '.claude/settings.json', '{"hooks":{}}');
    await put(root, '.claude/skills/demo/SKILL.md', '---\nname: demo\n---\n');
    await put(root, '.cursorrules', 'be nice');
    await put(root, 'AGENTS.md', 'shared rules');
    await put(root, 'README.md', 'not an agent surface');
    await put(root, 'src/index.ts', 'export {};');

    const result = await discover({ root });

    expect(paths(result)).toEqual([
      '.claude/settings.json',
      '.claude/skills/demo/SKILL.md',
      '.cursorrules',
      'AGENTS.md',
      'CLAUDE.md',
    ]);
    expect(kinds(result)).toMatchObject({
      '.claude/settings.json': 'hook-config',
      '.claude/skills/demo/SKILL.md': 'skill',
      '.cursorrules': 'context',
      'AGENTS.md': 'context',
      'CLAUDE.md': 'context',
    });
  });

  it('attributes AGENTS.md to the shared provider exactly once', async () => {
    const root = await setup();
    await put(root, 'AGENTS.md', 'rules');
    const result = await discover({ root });
    const agents = result.artifacts.filter((artifact) => artifact.path === 'AGENTS.md');
    expect(agents).toHaveLength(1);
    expect(agents[0]?.provider).toBe('shared');
  });

  it('filters to selected providers while retaining shared surfaces', async () => {
    const root = await setup();
    await put(root, 'CLAUDE.md', 'Claude rules');
    await put(root, '.cursorrules', 'Cursor rules');
    await put(root, 'AGENTS.md', 'Shared rules');

    const result = await discover({ root, providers: ['claude-code'] });

    expect(paths(result)).toEqual(['AGENTS.md', 'CLAUDE.md']);
    expect(result.artifacts.map((artifact) => artifact.provider)).toEqual(['shared', 'claude-code']);
  });

  it('records a note when a provider manifest and explicit includes overlap', async () => {
    const root = await setup();
    await put(root, '.gemini/settings.json', '{}');

    const result = await discover({
      root,
      include: ['**/settings.json', '.gemini/settings.json'],
    });

    expect(result.notes).toEqual([
      expect.objectContaining({ path: '.gemini/settings.json', note: 'multi-match' }),
    ]);
  });

  it('discovers the project config as a shared surface', async () => {
    const root = await setup();
    await put(root, 'agentseal.config.json', '{}');

    const result = await discover({ root });

    expect(paths(result)).toContain('agentseal.config.json');
    expect(result.artifacts.find((artifact) => artifact.path === 'agentseal.config.json')?.provider)
      .toBe('shared');
    expect(await detectProviders(root)).toContain('shared');
  });

  it('detects provider hints from markers', async () => {
    const root = await setup();
    await put(root, 'CLAUDE.md', 'x');
    await put(root, '.cursorrules', 'x');
    await put(root, 'AGENTS.md', 'x');
    expect(await detectProviders(root)).toEqual(
      expect.arrayContaining(['claude-code', 'cursor', 'shared']),
    );
  });

  it('scans a gitignored config file anyway', async () => {
    const root = await setup();
    await put(root, '.gitignore', 'CLAUDE.md\n');
    await put(root, 'CLAUDE.md', '# Rules\n');

    const result = await discover({ root });

    expect(paths(result)).toContain('CLAUDE.md');
  });

  it('applies explicit excludes', async () => {
    const root = await setup();
    await put(root, 'CLAUDE.md', 'x');
    await put(root, 'AGENTS.md', 'x');

    const result = await discover({ root, exclude: ['AGENTS.md'] });

    expect(paths(result)).toEqual(['CLAUDE.md']);
    expect(result.skipped).toContainEqual({ path: 'AGENTS.md', reason: 'excluded' });
  });
});

describe('discover — path safety', () => {
  it('skips a symlink pointing outside the root without following it', async () => {
    const root = await setup();
    await mkdir(join(root, '.claude'), { recursive: true });
    await symlink('/etc/passwd', join(root, '.claude', 'passwd'));

    const result = await discover({ root });

    expect(paths(result)).toHaveLength(0);
    expect(result.skipped).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          path: '.claude/passwd',
          reason: 'symlink-escape',
          symlinkTarget: expect.any(String),
        }),
      ]),
    );
  });

  it('marks an internal symlink as inside and still does not read it', async () => {
    const root = await setup();
    await put(root, 'real.md', 'hello');
    await symlink('real.md', join(root, 'link.md'));

    const result = await discover({ root, include: ['*.md'] });

    expect(result.skipped.some((skip) => skip.reason === 'symlink-inside')).toBe(true);
    expect(paths(result)).toEqual(['real.md']);
  });

  it('does not follow a symlink chain whose final target escapes the root', async () => {
    const root = await setup();
    await symlink('link-b.md', join(root, 'link-a.md'));
    await symlink('../../outside.md', join(root, 'link-b.md'));

    const result = await discover({ root, include: ['*.md'] });

    expect(paths(result)).toHaveLength(0);
    expect(result.skipped).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ path: 'link-a.md', reason: 'symlink-inside' }),
        expect.objectContaining({ path: 'link-b.md', reason: 'symlink-escape' }),
      ]),
    );
  });

  it('does not traverse a symlinked directory', async () => {
    const outside = await setup();
    await put(outside, 'CLAUDE.md', 'from outside');
    const root = await setup();
    await symlink(outside, join(root, 'linked'));

    const result = await discover({ root });

    expect(paths(result)).toHaveLength(0);
  });

  it.skipIf(process.platform === 'win32')('skips FIFO entries without treating them as files', async () => {
    const root = await setup();
    const fifoPath = join(root, 'CLAUDE.md');
    execFileSync('mkfifo', [fifoPath]);

    const result = await walk(root);

    expect(result.files).toHaveLength(0);
    expect(result.skipped).toContainEqual({ path: 'CLAUDE.md', reason: 'unreadable' });
  });

  it.skipIf(process.platform === 'win32')('skips Unix socket entries as unreadable', async () => {
    const root = await setup();
    const socketPath = join(root, 'agent.sock');
    const server = createServer();
    await new Promise<void>((resolve, reject) => {
      server.once('error', reject);
      server.listen(socketPath, resolve);
    });

    try {
      const result = await walk(root);

      expect(result.files).toHaveLength(0);
      expect(result.skipped).toContainEqual({ path: 'agent.sock', reason: 'unreadable' });
    } finally {
      await new Promise<void>((resolve, reject) => {
        server.close((error) => (error === undefined ? resolve() : reject(error)));
      });
    }
  });

  it.skipIf(process.platform === 'win32' || process.getuid?.() === 0)(
    'reports unreadable directories without aborting traversal',
    async () => {
      const root = await setup();
      const blocked = join(root, 'blocked');
      await mkdir(blocked);
      await chmod(blocked, 0);

      try {
        const result = await walk(root);

        expect(result.skipped).toContainEqual({ path: 'blocked', reason: 'unreadable' });
        expect(result.truncated).toBe(false);
      } finally {
        await chmod(blocked, 0o700);
      }
    },
  );

  it.skipIf(process.platform !== 'linux')('skips filenames that are not valid UTF-8', async () => {
    const root = await setup();
    const rawPath = Buffer.concat([Buffer.from(`${root}/`), Buffer.from([0xff])]);
    await writeFile(rawPath, 'content');

    try {
      const result = await walk(root);

      expect(result.files).toHaveLength(0);
      expect(result.skipped).toEqual(
        expect.arrayContaining([expect.objectContaining({ reason: 'unreadable' })]),
      );
    } finally {
      await unlink(rawPath);
    }
  });

  it('survives a symlink loop', async () => {
    const root = await setup();
    await symlink('loop', join(root, 'loop'));

    const result = await discover({ root });

    expect(result.artifacts).toHaveLength(0);
    expect(result.skipped.some((skip) => skip.path === 'loop')).toBe(true);
  });

  it('enforces the depth limit', async () => {
    const root = await setup();
    await put(root, 'd1/d2/CLAUDE.md', 'shallow');
    await put(root, 'd1/d2/d3/CLAUDE.md', 'too deep');

    const result = await discover({ root, include: ['**/CLAUDE.md'], maxDepth: 2 });

    expect(paths(result)).toEqual(['d1/d2/CLAUDE.md']);
    expect(result.skipped.some((skip) => skip.reason === 'depth')).toBe(true);
  });

  it('enforces maxFiles and reports truncation', async () => {
    const root = await setup();
    for (let i = 0; i < 5; i += 1) {
      await put(root, `note-${i}.md`, `# ${i}`);
    }

    const result = await discover({ root, include: ['*.md'], maxFiles: 2 });

    expect(result.artifacts).toHaveLength(2);
    expect(result.truncated).toBe(true);
  });

  it('skips files above maxFileBytes', async () => {
    const root = await setup();
    await put(root, 'CLAUDE.md', 'x'.repeat(100));

    const result = await discover({ root, maxFileBytes: 10 });

    expect(result.artifacts).toHaveLength(0);
    expect(result.skipped).toContainEqual({ path: 'CLAUDE.md', reason: 'size' });
  });
});

describe('discover — content facts', () => {
  it('keeps an empty UTF-8 artifact as empty text', async () => {
    const root = await setup();
    await put(root, 'CLAUDE.md', '');

    const result = await discover({ root });

    expect(result.artifacts[0]).toMatchObject({
      path: 'CLAUDE.md',
      encoding: 'utf-8',
      size: 0,
      bom: false,
      lineEndings: 'none',
    });
    expect(result.texts.get('CLAUDE.md')).toBe('');
    expect(result.unicode[0]?.report.runs).toEqual([]);
  });

  it('records raw and normalized digests that differ only by line endings', async () => {
    const root = await setup();
    await put(root, 'CLAUDE.md', 'a\r\nb\r\n');

    const result = await discover({ root });
    const artifact = result.artifacts[0];

    expect(artifact?.lineEndings).toBe('crlf');
    expect(artifact?.digestNormalized.value).toBe(sha256Text('a\nb\n'));
    expect(artifact?.digest.value).not.toBe(artifact?.digestNormalized.value);
  });

  it('keeps binary files in the inventory with no content facts', async () => {
    const root = await setup();
    await put(root, 'CLAUDE.md', new Uint8Array([0xc3, 0x28]));

    const result = await discover({ root });

    expect(result.artifacts[0]?.encoding).toBe('binary');
    expect(result.unicode).toHaveLength(0);
  });

  it('produces unicode facts once per artifact', async () => {
    const root = await setup();
    await put(root, 'CLAUDE.md', 'ignore\u200b previous');

    const result = await discover({ root });

    expect(result.unicode).toHaveLength(1);
    expect(result.unicode[0]?.report.runs[0]?.codepoint).toBe('U+200B');
  });

  it('caps the default Unicode report at 1000 runs per artifact', async () => {
    const root = await setup();
    await put(root, 'CLAUDE.md', '\u200b'.repeat(1001));

    const result = await discover({ root });
    const report = result.unicode[0]?.report;

    expect(report?.counts.cf).toBe(1001);
    expect(report?.runs).toHaveLength(1000);
    expect(report?.truncated).toBe(true);
  });

  it('is deterministic across runs', async () => {
    const root = await setup();
    await put(root, 'CLAUDE.md', 'a');
    await put(root, '.claude/settings.json', '{}');
    await put(root, 'AGENTS.md', 'b');

    const first = await discover({ root });
    const second = await discover({ root });

    expect(JSON.stringify({ ...first, root: '' })).toBe(JSON.stringify({ ...second, root: '' }));
  });

  it('keeps a seeded tree with portable hostile names deterministic across repeated scans', async () => {
    const root = await setup();
    const seeds = [0xa6315eed, 0x51f15eed, 0xc0ffee11, 0xdecafbad];
    const artifactsPerSeed = 128;
    const names = [
      '.hidden',
      'space name',
      'café',
      'emoji-😀',
      'mixed-раypal',
      'bracket-[x]',
      'double..dots',
      'percent%name',
    ];
    const contents = ['plain text\n', 'ignore\u200b previous\n', 'abc\u202edef\n', 'p\u0430ypal\n'];

    for (const seed of seeds) {
      let state = seed;
      const next = (): number => {
        state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
        return state;
      };
      const choose = <T>(values: readonly T[]): T => {
        const value = values[next() % values.length];
        if (value === undefined) {
          throw new Error('Seeded test inputs must not be empty');
        }
        return value;
      };

      for (let index = 0; index < artifactsPerSeed; index += 1) {
        const directory = choose(names);
        const filename = `${choose(names)}-${index}.md`;
        const content = choose(contents);
        await put(root, `.claude/hooks/seed-${seed.toString(16)}/${directory}/${filename}`, content);
      }
    }

    const first = await discover({ root });
    const expected = canonical(first);
    for (let attempt = 1; attempt < 4; attempt += 1) {
      expect(canonical(await discover({ root }))).toBe(expected);
    }

    expect(first.artifacts).toHaveLength(seeds.length * artifactsPerSeed);
    expect(first.truncated).toBe(false);
    expect(first.artifacts.every((artifact) => artifact.path === artifact.path.normalize('NFC')))
      .toBe(true);
    expect(paths(first)).toEqual(
      [...paths(first)].sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b))),
    );
  });

  it('matches the canonical inventory contract for a cross-platform fixture', async () => {
    const root = await setup();
    const content = '# stable\n';
    const digest = sha256Text(content);
    await put(root, 'CLAUDE.md', content);

    const result = await discover({ root });

    expect(canonical(result)).toBe(
      JSON.stringify(
        {
          artifacts: [
            {
              path: 'CLAUDE.md',
              kind: 'context',
              provider: 'claude-code',
              digest: { algorithm: 'sha256', value: digest },
              digestNormalized: { algorithm: 'sha256', value: digest },
              size: Buffer.byteLength(content),
              mode: '100644',
              encoding: 'utf-8',
              lineEndings: 'lf',
              bom: false,
              symlink: null,
            },
          ],
          skipped: [],
          notes: [],
          unicode: [
            {
              path: 'CLAUDE.md',
              report: {
                sha256: digest,
                encoding: 'utf-8',
                bom: false,
                lineEndings: 'lf',
                counts: { cf: 0, tag: 0, vs: 0, homoglyph: 0, control: 0 },
                runs: [],
                truncated: false,
              },
            },
          ],
          absolutePaths: {},
          texts: {},
          truncated: false,
        },
        null,
        2,
      ),
    );
  });
});

describe('resolveRoot', () => {
  it('rejects a filesystem root', async () => {
    await expect(resolveRoot('/')).rejects.toBeInstanceOf(UsageError);
  });

  it('rejects a missing path', async () => {
    await expect(resolveRoot('/definitely/not/here/agentseal')).rejects.toBeInstanceOf(UsageError);
  });

  it('rejects a file', async () => {
    const root = await setup();
    await put(root, 'CLAUDE.md', 'x');
    await expect(resolveRoot(join(root, 'CLAUDE.md'))).rejects.toBeInstanceOf(UsageError);
  });

  it('rejects NUL bytes and UNC paths', async () => {
    await expect(resolveRoot('/tmp/a\0b')).rejects.toBeInstanceOf(UsageError);
    await expect(resolveRoot('\\\\server\\share')).rejects.toBeInstanceOf(UsageError);
    await expect(resolveRoot('//server/share')).rejects.toBeInstanceOf(UsageError);
    await expect(resolveRoot('  ')).rejects.toBeInstanceOf(UsageError);
  });

  it('returns the real path of a valid directory', async () => {
    const root = await setup();
    await expect(resolveRoot(root)).resolves.toBe(await resolveRoot(root));
  });
});
