import { symlink } from 'node:fs/promises';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { loadConfig } from '../src/config/load.js';
import { put, tempProject, type TempProject } from './helpers.js';

let project: TempProject | undefined;

afterEach(async () => {
  await project?.cleanup();
  project = undefined;
});

async function setup(): Promise<string> {
  project = await tempProject();
  return project.root;
}

describe('loadConfig', () => {
  it('uses conservative defaults when no config file exists', async () => {
    const root = await setup();

    await expect(loadConfig(root)).resolves.toMatchObject({
      schemaVersion: '1',
      failOn: 'high',
      ignore: [],
      artifacts: {
        include: [],
        exclude: [],
        maxFiles: 5000,
        maxFileBytes: 1048576,
      },
      sandbox: {
        runtime: 'auto',
        timeoutMs: 30000,
        egress: { mode: 'none' },
      },
      semantic: { backend: 'none', maxArtifacts: 10 },
      reporters: ['console'],
    });
  });

  it('loads the complete v1 configuration contract', async () => {
    const root = await setup();
    const config = {
      schemaVersion: '1',
      failOn: 'medium',
      ignore: [{ ruleId: 'AS-CC-001', paths: ['CLAUDE.md'], until: '2027-01-01', reason: 'known' }],
      artifacts: {
        include: ['**/AGENTS.md'],
        exclude: ['**/node_modules/**'],
        maxFiles: 123,
        maxFileBytes: 4567,
      },
      sandbox: {
        runtime: 'podman',
        timeoutMs: 2000,
        egress: { mode: 'proxy', allowDomains: ['example.com'] },
      },
      semantic: {
        backend: 'openai-compatible',
        baseUrl: 'http://localhost:8080',
        model: 'test-model',
        maxArtifacts: 4,
      },
      reporters: ['json'],
    };
    await put(root, 'agentseal.config.json', JSON.stringify(config));

    await expect(loadConfig(root)).resolves.toEqual(config);
  });

  it('rejects wildcard, IP-literal, and duplicate egress domains', async () => {
    const root = await setup();
    const baseConfig = {
      schemaVersion: '1',
      failOn: 'high',
      ignore: [],
      artifacts: {
        include: [],
        exclude: [],
        maxFiles: 5000,
        maxFileBytes: 1048576,
      },
      sandbox: {
        runtime: 'auto',
        timeoutMs: 30000,
        egress: { mode: 'proxy', allowDomains: [] as string[] },
      },
      semantic: { backend: 'none', maxArtifacts: 10 },
      reporters: ['console'],
    };

    for (const allowDomains of [
      ['*.example.com'],
      ['127.0.0.1'],
      ['example.com', 'EXAMPLE.COM'],
    ]) {
      baseConfig.sandbox.egress.allowDomains = allowDomains;
      await put(root, 'agentseal.config.json', JSON.stringify(baseConfig));
      await expect(loadConfig(root)).rejects.toThrow(/allowDomains/);
    }
  });

  it('rejects unknown fields and invalid ignore dates', async () => {
    const root = await setup();
    await put(
      root,
      'agentseal.config.json',
      JSON.stringify({
        schemaVersion: '1',
        unexpected: true,
      }),
    );

    await expect(loadConfig(root)).rejects.toThrow(/unknown field "unexpected"/);

    await put(
      root,
      'agentseal.config.json',
      JSON.stringify({
        schemaVersion: '1',
        failOn: 'high',
        ignore: [{ ruleId: 'AS-CC-001', until: '2025-02-30', reason: 'invalid date' }],
        artifacts: {
          include: [],
          exclude: [],
          maxFiles: 5000,
          maxFileBytes: 1048576,
        },
        sandbox: {
          runtime: 'auto',
          timeoutMs: 30000,
          egress: { mode: 'none' },
        },
        semantic: { backend: 'none', maxArtifacts: 10 },
        reporters: ['console'],
      }),
    );

    await expect(loadConfig(root)).rejects.toThrow(/ignore\[0\]\.until/);
  });

  it('does not follow a symlinked config file', async () => {
    const root = await setup();
    const target = await put(root, 'outside.json', '{}');
    await symlink(target, join(root, 'agentseal.config.json'));

    await expect(loadConfig(root)).rejects.toThrow(/must not be a symlink/);
  });
});
