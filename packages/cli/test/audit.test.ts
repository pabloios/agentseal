import { describe, expect, it } from 'vitest';
import type { Artifact } from '@lockagent/core';
import { extractMcpPackages, extractPackages, isNewPackage, lookupPackage } from '../src/packages.js';
import { assertSafeBaseUrl, redact, reviewArtifact, type Backend } from '../src/semantic.js';

const artifact = { path: 'CLAUDE.md', provider: 'claude-code' } as Artifact;
const backend: Backend = { kind: 'ollama', baseUrl: 'http://127.0.0.1:11434', model: 'm', apiKey: undefined };
const replying = (content: string): typeof fetch =>
  async () => new Response(JSON.stringify({ message: { content } }));

describe('package extraction', () => {
  it('reads names, not flags, versions, paths or runner arguments', () => {
    const text = [
      'npm install -D left-pad@1.3.0 @scope/pkg',
      'pip install "requests" ./local https://x.test/a.tgz',
      'run `npx some-tool serve --port 1`',
      'cargo add serde',
    ].join('\n');
    expect(extractPackages(text).map((m) => `${m.registry}:${m.name}`)).toEqual([
      'npm:left-pad',
      'npm:@scope/pkg',
      'npm:some-tool',
      'crates:serde',
    ]);
  });

  it('reports a failed request as unknown, never as existing', async () => {
    expect(await lookupPackage('npm', 'x', async () => new Response(null, { status: 404 }))).toEqual({ status: 'missing' });
    expect(await lookupPackage('npm', 'x', async () => Promise.reject(new Error('offline')))).toEqual({ status: 'unknown' });
    expect(await lookupPackage('npm', 'x', async () => new Response(null, { status: 500 }))).toEqual({ status: 'unknown' });
  });

  it('reads when a package was first published', async () => {
    const json = (body: unknown): typeof fetch => async () => new Response(JSON.stringify(body));
    expect(await lookupPackage('npm', 'x', json({ time: { created: '2026-12-01T00:00:00.000Z' } }))).toEqual({
      status: 'exists',
      createdAt: '2026-12-01T00:00:00.000Z',
    });
    expect(await lookupPackage('crates', 'x', json({ crate: { created_at: '2020-01-01T00:00:00Z' } }))).toEqual({
      status: 'exists',
      createdAt: '2020-01-01T00:00:00Z',
    });
    const pypi = {
      releases: {
        '2.0': [{ upload_time_iso_8601: '2024-05-01T00:00:00Z' }],
        '1.0': [{ upload_time_iso_8601: '2023-01-01T00:00:00Z' }],
      },
    };
    expect(await lookupPackage('pypi', 'x', json(pypi))).toEqual({ status: 'exists', createdAt: '2023-01-01T00:00:00Z' });
    expect(await lookupPackage('npm', 'x', json({ name: 'x' }))).toEqual({ status: 'exists' });
    expect(await lookupPackage('npm', 'x', async () => new Response('not json'))).toEqual({ status: 'exists' });
  });

  it('flags only packages younger than 30 days', () => {
    const now = new Date('2026-12-18T00:00:00Z');
    expect(isNewPackage({ status: 'exists', createdAt: '2026-12-10T00:00:00Z' }, now)).toBe(true);
    expect(isNewPackage({ status: 'exists', createdAt: '2026-10-01T00:00:00Z' }, now)).toBe(false);
    expect(isNewPackage({ status: 'exists', createdAt: '2027-01-01T00:00:00Z' }, now)).toBe(false);
    expect(isNewPackage({ status: 'exists' }, now)).toBe(false);
  });
});

describe('MCP server packages', () => {
  it('reads the package each runner downloads, skipping flags and local commands', () => {
    const config = JSON.stringify(
      {
        mcpServers: {
          a: { command: 'npx', args: ['-y', '@scope/server-a@1.2.0', '--port', '1'] },
          b: { command: 'uvx', args: ['--from', 'server-b', 'serve'] },
          c: { command: 'pnpm', args: ['dlx', 'server-c'] },
          d: { command: 'pipx', args: ['run', 'server-d==1.0'] },
          e: { command: 'node', args: ['./server.js'] },
          f: { command: '/usr/local/bin/npx', args: ['server-f'] },
          g: { url: 'https://mcp.example.com' },
        },
      },
      null,
      2,
    );
    const mentions = extractMcpPackages(config);
    expect(mentions.map((m) => `${m.registry}:${m.name}`)).toEqual([
      'npm:@scope/server-a',
      'pypi:server-b',
      'npm:server-c',
      'pypi:server-d',
      'npm:server-f',
    ]);
    expect(mentions[0]?.line).toBe(config.split('\n').findIndex((l) => l.includes('server-a')) + 1);
  });

  it('reads VS Code style `servers` and ignores invalid JSON', () => {
    expect(extractMcpPackages('{"servers":{"x":{"command":"npx","args":["tool-x"]}}}').map((m) => m.name)).toEqual(['tool-x']);
    expect(extractMcpPackages('{ not json')).toEqual([]);
    expect(extractMcpPackages('{"mcpServers":{"x":{"command":"npx","args":["./local"]}}}')).toEqual([]);
  });
});

describe('model guardrails', () => {
  it.each([
    'file:///etc/passwd',
    'http://example.com',
    'https://169.254.169.254',
    'https://10.0.0.1',
    'https://[::1:2]@host',
    'https://user:pass@api.example.com',
  ])('rejects %s', async (url) => {
    await expect(assertSafeBaseUrl(url)).rejects.toThrow();
  });

  it('masks secrets before sending', () => {
    const text = 'API_KEY=abcdef123456 ghp_abcdefghijklmnopqrstuvwxyz012345';
    expect(redact(text)).not.toMatch(/abcdef123456|ghp_/);
  });

  it('accepts a well formed reply and never lets the model reach high', async () => {
    const ok = await reviewArtifact(backend, artifact, 'x', replying('{"findings":[{"title":"reads keys","severity":"medium","evidence":"cat ~/.ssh"}]}'));
    expect(ok.map((f) => [f.ruleId, f.severity])).toEqual([['AS-SEM-001', 'medium']]);

    for (const bad of ['not json', '{"findings":[{"title":"t","severity":"critical","evidence":"e"}]}']) {
      const findings = await reviewArtifact(backend, artifact, 'x', replying(bad));
      expect(findings.map((f) => [f.ruleId, f.severity])).toEqual([['AS-SEM-000', 'info']]);
    }
  });
});
