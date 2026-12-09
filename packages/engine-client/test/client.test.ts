import { describe, expect, it } from 'vitest';
import { EngineClient, EngineClientError } from '../src/index.js';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';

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
    snapshot: true,
    sandbox: {
      available: true,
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
      : request.method === 'sandbox.run'
        ? {
            exitCode: 0,
            timedOut: false
          }
      : request.method === 'snapshot.create'
        ? request.params.root === '/work/invalid-response'
          ? {
              tarPath: '/tmp/snapshot-fixture.tar',
              sha256: 'invalid',
              fileCount: 1,
              bytes: 42
            }
          : {
              tarPath: '/tmp/snapshot-fixture.tar',
              sha256: 'a'.repeat(64),
              fileCount: 1,
              bytes: 42
            }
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

  it('creates a typed snapshot through the RPC client', async () => {
    const client = await EngineClient.connect({
      executable: process.execPath,
      args: ['-e', fakeEngine],
      cwd: process.cwd(),
      env: {},
    });

    await expect(client.createSnapshot({ root: '/work/project', maxFiles: 50 })).resolves.toEqual({
      tarPath: '/tmp/snapshot-fixture.tar',
      sha256: 'a'.repeat(64),
      fileCount: 1,
      bytes: 42,
    });
    await client.close();
  });

  it('rejects invalid snapshot inputs and malformed snapshot responses', async () => {
    const client = await EngineClient.connect({
      executable: process.execPath,
      args: ['-e', fakeEngine],
      cwd: process.cwd(),
      env: {},
    });

    await expect(client.createSnapshot({ root: 'relative/path' })).rejects.toMatchObject({
      code: 'INVALID_PARAMS',
    });
    await expect(
      client.createSnapshot({ root: '/work/project', maxBytes: 0 }),
    ).rejects.toMatchObject({ code: 'INVALID_PARAMS' });
    await expect(
      client.createSnapshot({ root: '/work/invalid-response' }),
    ).rejects.toMatchObject({ code: 'PROTOCOL_ERROR' });
    await client.close();
  });

  it('runs a sandbox command through the RPC client', async () => {
    const client = await EngineClient.connect({
      executable: process.execPath,
      args: ['-e', fakeEngine],
      cwd: process.cwd(),
      env: {},
    });

    await expect(
      client.runSandbox({ command: ['/work/hook.sh'], timeoutMs: 1_000 }),
    ).resolves.toEqual({ exitCode: 0, timedOut: false });
    await client.close();
  });

  it('rejects invalid sandbox requests and malformed results', async () => {
    const malformedResultEngine = fakeEngine.replace(
      'exitCode: 0,',
      "exitCode: 'invalid',",
    );
    const client = await EngineClient.connect({
      executable: process.execPath,
      args: ['-e', malformedResultEngine],
      cwd: process.cwd(),
      env: {},
    });

    await expect(client.runSandbox({ command: [] })).rejects.toMatchObject({
      code: 'INVALID_PARAMS',
    });
    await expect(
      client.runSandbox({ command: ['/work/hook.sh'], timeoutMs: 30_001 }),
    ).rejects.toMatchObject({ code: 'INVALID_PARAMS' });
    await expect(
      client.runSandbox({ command: ['/work/hook.sh'], timeoutMs: 2_000 }, 2_000),
    ).rejects.toMatchObject({ code: 'INVALID_PARAMS' });
    await expect(
      client.runSandbox({ command: ['/work/hook.sh'] }),
    ).rejects.toMatchObject({ code: 'PROTOCOL_ERROR' });
    await client.close();
  });

  it('does not call sandbox.run when the engine lacks the capability', async () => {
    const unavailableEngine = fakeEngine.replace('available: true', 'available: false');
    const client = await EngineClient.connect({
      executable: process.execPath,
      args: ['-e', unavailableEngine],
      cwd: process.cwd(),
      env: {},
    });

    await expect(
      client.runSandbox({ command: ['/work/hook.sh'] }),
    ).rejects.toMatchObject({ code: 'CAPABILITY_MISSING' });
    await client.close();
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

  it('creates a snapshot with the real Python engine', async () => {
    const root = await mkdtemp(join(tmpdir(), 'agentseal-rpc-snapshot-source-'));
    const inputFile = join(root, 'AGENTS.md');
    let client: EngineClient | undefined;
    try {
      await writeFile(inputFile, 'snapshot through RPC\n');
      const cwd = process.cwd();
      client = await EngineClient.connect({
        executable: process.platform === 'win32' ? 'python' : 'python3',
        args: ['-m', 'engine.rpc'],
        cwd,
        env: {
          PATH: process.env['PATH'] ?? '',
          PYTHONIOENCODING: 'utf-8',
          PYTHONPATH: cwd,
        },
      });

      const snapshot = await client.createSnapshot({ root });
      expect(snapshot.sha256).toBe(
        createHash('sha256').update(await readFile(snapshot.tarPath)).digest('hex'),
      );
      expect(snapshot.fileCount).toBe(1);
      expect(snapshot.bytes).toBeGreaterThan(0);
      await client.close();
    } finally {
      if (client !== undefined) await client.close();
      await rm(root, { recursive: true, force: true });
    }
  });
});
