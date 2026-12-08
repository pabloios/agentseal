import { describe, expect, it } from 'vitest';
import { EngineClient, EngineClientError } from '../src/index.js';

const fakeEngine = `
const readline = require('node:readline');
const input = readline.createInterface({ input: process.stdin });
const info = {
  protocolVersion: 1,
  engineVersion: '0.1.0-alpha.0',
  pythonVersion: '3.13.4',
  platform: 'darwin-arm64',
  limits: {
    maxLineBytes: 8388608,
    maxSessionBytes: 67108864,
    maxConcurrency: 3,
    maxQueue: 32,
    maxDeadlineMs: 300000
  },
  capabilities: {
    unicode: false,
    ast: [],
    snapshot: false,
    sandbox: {
      available: false,
      runtime: null,
      runtimeVersion: null,
      imageDigest: null
    },
    trace: false,
    mcpProbe: false,
    redact: false
  }
};
input.on('line', line => {
  const request = JSON.parse(line);
  const result = request.method === 'engine.info'
    ? info
    : request.method === 'fixture.echo'
      ? request.params
      : { shutdown: true };
  process.stdout.write(JSON.stringify({
    v: 1,
    id: request.id,
    ok: true,
    result,
    elapsedMs: 0
  }) + '\\n');
  if (request.method === 'engine.shutdown') process.exit(0);
});
`;

describe('EngineClient', () => {
  it('handshakes, correlates requests, and shuts the engine down', async () => {
    const client = await EngineClient.connect({
      executable: process.execPath,
      args: ['-e', fakeEngine],
      cwd: process.cwd(),
      env: {},
    });

    expect(client.info.engineVersion).toBe('0.1.0-alpha.0');
    await expect(client.request('fixture.echo', { value: 'ok' })).resolves.toEqual({
      value: 'ok',
    });
    await expect(client.close()).resolves.toBeUndefined();
  });

  it('reports a missing engine executable with a stable error code', async () => {
    await expect(
      EngineClient.connect({
        executable: '/missing/agentseal-engine',
        args: [],
        cwd: process.cwd(),
        env: {},
      }),
    ).rejects.toMatchObject<Partial<EngineClientError>>({
      code: 'ENGINE_MISSING',
    });
  });

  it('includes bounded stderr diagnostics when the engine crashes', async () => {
    await expect(
      EngineClient.connect({
        executable: process.execPath,
        args: ['-e', "process.stderr.write('fixture crash\\n'); process.exit(2)"],
        cwd: process.cwd(),
        env: {},
      }),
    ).rejects.toMatchObject({
      code: 'ENGINE_CRASH',
      message: expect.stringContaining('fixture crash'),
    });
  });

  it('connects to the Python engine process through the NDJSON protocol', async () => {
    const root = process.cwd();
    const client = await EngineClient.connect({
      executable: process.platform === 'win32' ? 'python' : 'python3',
      args: ['-m', 'engine.rpc'],
      cwd: root,
      env: {
        PATH: process.env['PATH'] ?? '',
        PYTHONIOENCODING: 'utf-8',
        PYTHONPATH: root,
      },
    });

    expect(client.info.protocolVersion).toBe(1);
    expect(client.info.capabilities.sandbox.available).toBe(false);
    await client.close();
  });
});
