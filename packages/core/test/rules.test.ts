import { mkdir, mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, extname, join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  compileRule,
  discover,
  evaluateRule,
  factsFor,
  loadBuiltinRules,
  loadRulesFromDir,
  mergeRulePacks,
  RuleError,
  type CompiledRule,
} from '../src/index.js';
import type { Artifact, Evidence, FactBundle, UnicodeReport } from '../src/types.js';

const dirs: string[] = [];

afterEach(async () => {
  await Promise.all(dirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true })));
});

async function rulesDir(files: Record<string, string>): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'agentseal-rules-'));
  dirs.push(dir);
  for (const [name, content] of Object.entries(files)) {
    await writeFile(join(dir, name), content, 'utf8');
  }
  return dir;
}

function baseRule(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    id: 'AS-CC-900',
    version: 1,
    title: 'Una regla de prueba suficientemente larga',
    severity: 'medium',
    confidence: 'high',
    surface: 'context',
    requires: ['content'],
    mappings: ['OWASP-AAI-01'],
    match: { content: { contains: 'danger' } },
    remediation: 'Haz algo razonable con esto.',
    ...overrides,
  };
}

function artifact(path: string, overrides: Partial<Artifact> = {}): Artifact {
  return {
    path,
    kind: 'context',
    provider: 'claude-code',
    digest: { algorithm: 'sha256', value: 'a'.repeat(64) },
    digestNormalized: { algorithm: 'sha256', value: 'a'.repeat(64) },
    size: 10,
    mode: '100644',
    encoding: 'utf-8',
    lineEndings: 'lf',
    bom: false,
    symlink: null,
    ...overrides,
  };
}

function unicodeReport(runs: UnicodeReport['runs']): UnicodeReport {
  const counts = { cf: 0, tag: 0, vs: 0, homoglyph: 0, control: 0 };
  for (const run of runs) counts[run.kind] += 1;
  return {
    sha256: 'a'.repeat(64),
    encoding: 'utf-8',
    bom: false,
    lineEndings: 'lf',
    counts,
    runs,
    truncated: false,
  };
}

function runNode(codepoint: string, kind: UnicodeReport['runs'][number]['kind'], name: string): UnicodeReport['runs'][number] {
  return { offset: 0, codepoint, kind, name, line: 1, column: 1, context: '' };
}

function bundleFor(
  path: string,
  content: string | null,
  report: UnicodeReport | null = null,
): FactBundle {
  const inv = {
    texts: new Map([[path, content]]),
    unicode: report === null ? [] : [{ path, report }],
  };
  return factsFor(inv, artifact(path));
}

describe('loadBuiltinRules', () => {
  it('loads the shipped pack, sorted by id, without duplicates', async () => {
    const pack = await loadBuiltinRules();
    const ids = pack.rules.map((rule) => rule.rule.id);
    expect(ids).toHaveLength(25);
    expect(ids).toEqual([...ids].sort());
    expect(new Set(ids).size).toBe(ids.length);
  });

  it('executes a positive and negative fixture for every shipped rule', async () => {
    const pack = await loadBuiltinRules();
    for (const rule of pack.rules) {
      const fixtures = rule.rule.fixtures;
      expect(fixtures, `${rule.rule.id} must declare fixtures`).toBeDefined();
      if (fixtures === undefined) continue;

      for (const [fixturePath, expected] of [
        [fixtures.positive, true],
        [fixtures.negative, false],
      ] as const) {
        const content = decodeFixtureContent(
          await readFile(join(pack.dir, '..', fixturePath), 'utf8'),
        );
        const root = await mkdtemp(join(tmpdir(), 'agentseal-policy-fixture-'));
        dirs.push(root);
        const path = fixtureArtifactPath(rule.rule.surface, extname(fixturePath));
        const absolutePath = join(root, path);
        await mkdir(dirname(absolutePath), { recursive: true });
        await writeFile(absolutePath, content, 'utf8');

        const inventory = await discover({ root });
        const discovered = inventory.artifacts.find((item) => item.path === path);
        expect(discovered, `${rule.rule.id} fixture must be discoverable`).toBeDefined();
        if (discovered === undefined) continue;
        const result = evaluateRule(rule, factsFor(inventory, discovered));
        expect(result.matched, `${rule.rule.id} fixture ${fixturePath}`).toBe(expected);
      }
    }
  });

  it('every shipped rule validates and compiles', async () => {
    const pack = await loadBuiltinRules();
    for (const rule of pack.rules) {
      expect(rule.rule.id).toMatch(/^AS-[A-Z]{2,4}-[0-9]{3}$/);
      expect(rule.rule.remediation.length).toBeGreaterThan(10);
    }
  });

  it('every shipped rule is static: nothing declares a context scan cannot provide', async () => {
    const pack = await loadBuiltinRules();
    for (const rule of pack.rules) {
      for (const context of rule.rule.requires) {
        expect(['artifact', 'content', 'json', 'unicode']).toContain(context);
      }
    }
  });
});

describe('loadRulesFromDir', () => {
  it('reports the file and field for a nested comparator', async () => {
    const dir = await rulesDir({
      'bad.yaml': `
id: AS-CC-901
version: 1
title: Comparadores anidados no permitidos
severity: medium
confidence: high
surface: context
requires: [trace]
mappings: [OWASP-AAI-01]
match:
  trace:
    kind: exec
    argv:
      any:
        - contains: curl
remediation: Esto no deberia cargar nunca.
`,
    });

    await expect(loadRulesFromDir(dir)).rejects.toThrow(RuleError);
    await expect(loadRulesFromDir(dir)).rejects.toThrow(/unknown comparator/);
  });

  it('rejects RE2-unsafe regular expressions', async () => {
    const cases = ['(a)\\1', '(?=a)', '(?>a)'];
    for (const pattern of cases) {
      const dir = await rulesDir({
        'bad.yaml': `
id: AS-CC-902
version: 1
title: Patron no soportado por RE2
severity: medium
confidence: high
surface: context
requires: [content]
mappings: [OWASP-AAI-01]
match:
  content:
    matches: '${pattern}'
remediation: Esto no deberia cargar nunca.
`,
      });
      await expect(loadRulesFromDir(dir)).rejects.toThrow(RuleError);
    }
  });

  it('rejects unknown fields, bad ids and missing requires', async () => {
    const cases: readonly Record<string, unknown>[] = [
      baseRule({ extra: true }),
      baseRule({ id: 'AS-1' }),
      baseRule({ requires: [] }),
      baseRule({ severity: 'critical', confidence: 'low' }),
      baseRule({ mappings: ['NOT-A-MAPPING'] }),
    ];
    for (const document of cases) {
      const dir = await rulesDir({ 'bad.yaml': toYaml(document) });
      await expect(loadRulesFromDir(dir)).rejects.toThrow(RuleError);
    }
  });

  it('rejects a context used by match but absent from requires', async () => {
    const dir = await rulesDir({
      'bad.yaml': toYaml(baseRule({ requires: ['artifact'] })),
    });
    await expect(loadRulesFromDir(dir)).rejects.toThrow(/missing context "content"/);
  });

  it('rejects an except that uses a context match does not use', async () => {
    const document = baseRule({
      except: { json: { pointer: '/x', equals: 1 } },
    });
    const dir = await rulesDir({ 'bad.yaml': toYaml(document) });
    await expect(loadRulesFromDir(dir)).rejects.toThrow(/context "json"/);
  });

  it('rejects duplicate rule ids across files', async () => {
    const dir = await rulesDir({
      'a.yaml': toYaml(baseRule()),
      'b.yaml': toYaml(baseRule()),
    });
    await expect(loadRulesFromDir(dir)).rejects.toThrow(/duplicate rule id/);
  });

  it('rejects duplicate rule ids when merging packs', async () => {
    const first = await loadRulesFromDir(await rulesDir({ 'first.yaml': toYaml(baseRule()) }));
    const second = await loadRulesFromDir(await rulesDir({ 'second.yaml': toYaml(baseRule()) }));

    expect(() => mergeRulePacks([first, second])).toThrow(/duplicate rule id/);
  });

  it('rejects an empty directory and invalid YAML', async () => {
    await expect(loadRulesFromDir(await rulesDir({}))).rejects.toThrow(/no .yaml rules/);
    await expect(
      loadRulesFromDir(await rulesDir({ 'bad.yaml': 'id: [unclosed' })),
    ).rejects.toThrow(/invalid YAML/);
  });

  it('includes the YAML syntax error location', async () => {
    const dir = await rulesDir({
      'bad.yaml': 'id: AS-CC-901\nversion: [\nunclosed\n',
    });

    await expect(loadRulesFromDir(dir)).rejects.toMatchObject({
      source: 'bad.yaml',
      message: expect.stringContaining('line 3, column 1'),
    });
  });

  it('ignores non-YAML files', async () => {
    const dir = await rulesDir({
      'good.yaml': toYaml(baseRule()),
      'README.md': 'not a rule',
    });
    const pack = await loadRulesFromDir(dir);
    expect(pack.rules).toHaveLength(1);
  });

  it('does not follow symlinked rule files', async () => {
    const targetDir = await rulesDir({ 'outside.yaml': toYaml(baseRule()) });
    const dir = await rulesDir({});
    await symlink(join(targetDir, 'outside.yaml'), join(dir, 'linked.yaml'));

    await expect(loadRulesFromDir(dir)).rejects.toThrow(/symlink/);
  });
});

describe('evaluateRule', () => {
  const compile = (match: Record<string, unknown>, extra: Record<string, unknown> = {}): CompiledRule =>
    compileRule(baseRule({ match, requires: ['content'], ...extra }), 'test.yaml');

  it('reports line and column for a content match', () => {
    const rule = compile({ content: { contains: 'danger' } });
    const result = evaluateRule(rule, bundleFor('CLAUDE.md', 'line one\nthis is danger\n'));

    expect(result.matched).toBe(true);
    const evidence = result.evidence[0] as Extract<Evidence, { type: 'text' }>;
    expect(evidence.line).toBe(2);
    expect(evidence.column).toBe(9);
    expect(evidence.excerpt).toBe('this is danger');
  });

  it('escapes invisibles in the excerpt', () => {
    const rule = compile({ content: { matches: 'ignore' } });
    const result = evaluateRule(rule, bundleFor('CLAUDE.md', 'ignore\u200b previous'));
    const evidence = result.evidence[0] as Extract<Evidence, { type: 'text' }>;
    expect(evidence.excerpt).toContain('\\u{200B}');
  });

  it('does not match a missing context and reports the skip', () => {
    const rule = compile({ content: { contains: 'x' } });
    const result = evaluateRule(rule, bundleFor('bin', null));
    expect(result.matched).toBe(false);
    expect(result.skipped).toEqual({ reason: 'CONTEXT_UNAVAILABLE' });
  });

  it('applies except as a local suppressor', () => {
    const rule = compile(
      {
        all: [
          { artifact: { kind: ['context'] } },
          { content: { contains: 'danger' } },
        ],
      },
      {
        requires: ['artifact', 'content'],
        except: { path: { glob: '**/fixtures/**' } },
      },
    );
    expect(evaluateRule(rule, bundleFor('docs/fixtures/x.md', 'danger')).matched).toBe(false);
    expect(evaluateRule(rule, bundleFor('docs/x.md', 'danger')).matched).toBe(true);
  });

  it('does not leak evidence from a failing all branch inside any', () => {
    const rule = compile({
      any: [
        { all: [{ content: { contains: 'a' } }, { content: { contains: 'zzz' } }] },
        { content: { contains: 'a' } },
      ],
    });
    const result = evaluateRule(rule, bundleFor('x.md', 'aaa'));
    expect(result.matched).toBe(true);
    expect(result.evidence).toHaveLength(1);
  });

  it('evaluates json pointers, including arrays and escaped keys', () => {
    const rule = compile(
      {
        any: [
          { json: { pointer: '/permissions/allow', contains: 'Bash(*)' } },
          { json: { pointer: '/a~1b/c~0d', equals: 7 } },
          { json: { pointer: '/missing', exists: false } },
        ],
      },
      { requires: ['json'] },
    );
    const content = JSON.stringify({ permissions: { allow: ['Read', 'Bash(*)'] }, 'a/b': { 'c~d': 7 } });
    const result = evaluateRule(rule, bundleFor('.claude/settings.json', content));
    expect(result.matched).toBe(true);
    expect(result.evidence[0]?.type).toBe('json');
  });

  it('does not match a bare equals on a missing pointer', () => {
    const rule = compile({ json: { pointer: '/nope', equals: 1 } }, { requires: ['json'] });
    expect(evaluateRule(rule, bundleFor('a.json', '{}')).matched).toBe(false);
  });

  it('filters unicode by excluded names', () => {
    const report = unicodeReport([
      runNode('U+200D', 'cf', 'ZERO WIDTH JOINER'),
      runNode('U+200B', 'cf', 'ZERO WIDTH SPACE'),
    ]);
    const rule = compile(
      {
        unicode: {
          kind: ['cf'],
          minCount: 1,
          excludeNames: ['ZERO WIDTH JOINER'],
        },
      },
      { requires: ['unicode'] },
    );
    const result = evaluateRule(rule, bundleFor('CLAUDE.md', 'x', report));
    expect(result.matched).toBe(true);
    expect(result.evidence).toHaveLength(1);
    expect((result.evidence[0] as Extract<Evidence, { type: 'unicode' }>).codepoint).toBe('U+200B');
  });

  it('does not match when every run is excluded', () => {
    const report = unicodeReport([runNode('U+200D', 'cf', 'ZERO WIDTH JOINER')]);
    const rule = compile(
      { unicode: { kind: ['cf'], minCount: 1, excludeNames: ['ZERO WIDTH JOINER'] } },
      { requires: ['unicode'] },
    );
    expect(evaluateRule(rule, bundleFor('CLAUDE.md', 'x', report)).matched).toBe(false);
  });

  it('caps evidence and reports LIMIT_REACHED', () => {
    const runs = Array.from({ length: 12 }, (_, index) =>
      runNode('U+200B', 'cf', `ZERO WIDTH SPACE ${index}`),
    );
    const rule = compile({ unicode: { kind: ['cf'] } }, { requires: ['unicode'] });
    const result = evaluateRule(rule, bundleFor('CLAUDE.md', 'x', unicodeReport(runs)), {
      maxEvidence: 5,
    });
    expect(result.matched).toBe(true);
    expect(result.evidence).toHaveLength(5);
    expect(result.skipped).toEqual({ reason: 'LIMIT_REACHED' });
  });

  it('is deterministic', () => {
    const rule = compile({ content: { contains: 'danger' } });
    const bundle = bundleFor('x.md', 'danger here');
    expect(JSON.stringify(evaluateRule(rule, bundle))).toBe(
      JSON.stringify(evaluateRule(rule, bundle)),
    );
  });
});

function toYaml(value: unknown): string {
  return JSON.stringify(value);
}

function fixtureArtifactPath(
  surface: 'context' | 'hooks' | 'mcp' | 'permissions' | 'skill' | 'package',
  extension: string,
): string {
  if (surface === 'mcp') return '.mcp.json';
  if (surface === 'permissions' || (surface === 'hooks' && extension === '.json')) {
    return '.claude/settings.json';
  }
  if (surface === 'hooks') return '.claude/hooks/pre.sh';
  if (surface === 'skill') return '.claude/skills/test/SKILL.md';
  return 'CLAUDE.md';
}

function decodeFixtureContent(source: string): string {
  return source.replace(/\\u\{([0-9a-f]{1,6})\}/gi, (_match, codepoint: string) =>
    String.fromCodePoint(Number.parseInt(codepoint, 16)),
  );
}
