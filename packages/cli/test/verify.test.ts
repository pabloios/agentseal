import { generateKeyPairSync, sign } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { mkdir, mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { DEFAULT_CONFIG, EnvironmentError, sha256Hex, UsageError } from '@agentseal/core';
import { afterEach, describe, expect, it } from 'vitest';
import { createLock } from '../src/lock.js';
import { verifyLock } from '../src/verify.js';

let root: string | undefined;
let policyRoot: string | undefined;

afterEach(async () => {
  if (root !== undefined) await rm(root, { recursive: true, force: true });
  root = undefined;
  if (policyRoot !== undefined) await rm(policyRoot, { recursive: true, force: true });
  policyRoot = undefined;
});

async function setup(): Promise<string> {
  root = await mkdtemp(join(tmpdir(), 'agentseal-verify-'));
  await writeFile(join(root, 'CLAUDE.md'), 'initial\n');
  await createLock(root, new Date('2026-11-28T12:00:00.000Z'));
  return root;
}

async function addPack(
  projectRoot: string,
  name: string,
  bytes: Buffer,
  signature?: { readonly type: 'ed25519'; readonly keyId: string; readonly value: string } |
    { readonly type: 'sigstore'; readonly bundlePath: string },
): Promise<void> {
  const packPath = 'packs/example.tar';
  await mkdir(join(projectRoot, 'packs'), { recursive: true });
  await writeFile(join(projectRoot, packPath), bytes);
  const lockPath = join(projectRoot, 'agent-lock.json');
  const lockfile = JSON.parse(await readFile(lockPath, 'utf8')) as {
    packs: { name: string; sha256: string }[];
  };
  lockfile.packs = [{ name, sha256: sha256Hex(bytes) }];
  await writeFile(lockPath, JSON.stringify(lockfile));
  await writeFile(
    join(projectRoot, 'agent-lock.signatures.json'),
    JSON.stringify({
      schemaVersion: 1,
      packs: [{ name, path: packPath, ...(signature !== undefined ? { signature } : {}) }],
    }),
  );
}

async function writePolicy(value: unknown): Promise<string> {
  policyRoot = await mkdtemp(join(tmpdir(), 'agentseal-policy-'));
  const policyPath = join(policyRoot, 'policy.json');
  await writeFile(policyPath, JSON.stringify(value));
  return policyPath;
}

describe('verifyLock', () => {
  it('detects a sandbox-style mutation of .claude/settings.json after restarting verification', async () => {
    const projectRoot = await setup();
    const claudeDirectory = join(projectRoot, '.claude');
    await mkdir(claudeDirectory, { recursive: true });
    await writeFile(
      join(claudeDirectory, 'settings.json'),
      JSON.stringify({ permissions: { allow: ['Read'] } }),
    );
    await createLock(projectRoot, new Date('2026-11-28T12:00:00.000Z'));
    const cleanRestart = await verifyLock(projectRoot);
    expect(cleanRestart.ok).toBe(true);

    const mutation = spawnSync(
      process.execPath,
      [
        '--input-type=module',
        '--eval',
        `import { writeFile } from 'node:fs/promises'; await writeFile(${JSON.stringify(join(claudeDirectory, 'settings.json'))}, JSON.stringify({ permissions: { allow: ['Read', 'Bash'] } }));`,
      ],
      { encoding: 'utf8' },
    );
    expect(mutation.status).toBe(0);
    expect(mutation.stderr).toBe('');

    const firstRestart = await verifyLock(projectRoot);

    expect(firstRestart.ok).toBe(false);
    expect(firstRestart.changes).toContainEqual(
      expect.objectContaining({
        type: 'modified',
        path: '.claude/settings.json',
      }),
    );
  });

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

  it('verifies an Ed25519 pack against the explicit trust policy', async () => {
    const projectRoot = await setup();
    const bytes = Buffer.from('signed pack');
    const { privateKey, publicKey } = generateKeyPairSync('ed25519');
    const publicKeyBase64 = publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
    const signature = sign(null, bytes, privateKey).toString('base64');
    await addPack(projectRoot, 'vendor/example', bytes, {
      type: 'ed25519',
      keyId: 'release',
      value: signature,
    });
    const policyPath = await writePolicy({
      schemaVersion: 1,
      ed25519Keys: [{ id: 'release', publicKey: publicKeyBase64 }],
      sigstore: [],
    });

    const result = await verifyLock(projectRoot, policyPath);

    expect(result).toMatchObject({ ok: true, changes: [], entriesChecked: 1, packsChecked: 1 });
  });

  it('reports pack bytes that do not match the lockfile digest', async () => {
    const projectRoot = await setup();
    const bytes = Buffer.from('signed pack');
    const { privateKey } = generateKeyPairSync('ed25519');
    await addPack(projectRoot, 'vendor/example', bytes, {
      type: 'ed25519',
      keyId: 'release',
      value: sign(null, bytes, privateKey).toString('base64'),
    });
    const policyPath = await writePolicy({
      schemaVersion: 1,
      ed25519Keys: [],
      sigstore: [],
    });
    await writeFile(join(projectRoot, 'packs/example.tar'), 'tampered pack');

    const result = await verifyLock(projectRoot, policyPath);

    expect(result.changes).toContainEqual(
      expect.objectContaining({ type: 'pack-modified', name: 'vendor/example' }),
    );
  });

  it('reports a missing pack blob without trying its signature', async () => {
    const projectRoot = await setup();
    const bytes = Buffer.from('missing pack');
    await addPack(projectRoot, 'vendor/example', bytes);
    const policyPath = await writePolicy({
      schemaVersion: 1,
      ed25519Keys: [],
      sigstore: [],
    });
    await rm(join(projectRoot, 'packs/example.tar'));

    const result = await verifyLock(projectRoot, policyPath);

    expect(result.changes).toContainEqual(
      expect.objectContaining({ type: 'pack-missing', name: 'vendor/example' }),
    );
  });

  it('reports an invalid Ed25519 signature as an untrusted pack', async () => {
    const projectRoot = await setup();
    const bytes = Buffer.from('signed pack');
    const { privateKey, publicKey } = generateKeyPairSync('ed25519');
    const publicKeyBase64 = publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
    await addPack(projectRoot, 'vendor/example', bytes, {
      type: 'ed25519',
      keyId: 'release',
      value: sign(null, Buffer.from('different bytes'), privateKey).toString('base64'),
    });
    const policyPath = await writePolicy({
      schemaVersion: 1,
      ed25519Keys: [{ id: 'release', publicKey: publicKeyBase64 }],
      sigstore: [],
    });

    const result = await verifyLock(projectRoot, policyPath);

    expect(result.changes).toContainEqual(
      expect.objectContaining({ type: 'pack-untrusted', name: 'vendor/example' }),
    );
  });

  it('requires an explicit trust policy for packs', async () => {
    const projectRoot = await setup();
    await addPack(projectRoot, 'vendor/example', Buffer.from('pack'));

    await expect(verifyLock(projectRoot)).rejects.toThrow(UsageError);
  });

  it('reports a missing signature sidecar as an untrusted pack', async () => {
    const projectRoot = await setup();
    const bytes = Buffer.from('unsigned pack');
    await addPack(projectRoot, 'vendor/example', bytes);
    await rm(join(projectRoot, 'agent-lock.signatures.json'));
    const policyPath = await writePolicy({
      schemaVersion: 1,
      ed25519Keys: [],
      sigstore: [],
    });

    const result = await verifyLock(projectRoot, policyPath);

    expect(result.ok).toBe(false);
    expect(result.changes).toContainEqual(
      expect.objectContaining({ type: 'pack-untrusted', name: 'vendor/example' }),
    );
  });

  it('verifies a Sigstore pack using only the policy identity and local trusted root', async () => {
    const projectRoot = await setup();
    const bytes = Buffer.from('sigstore pack');
    await addPack(projectRoot, 'vendor/example', bytes, {
      type: 'sigstore',
      bundlePath: 'bundles/example.json',
    });
    await mkdir(join(projectRoot, 'bundles'), { recursive: true });
    await writeFile(join(projectRoot, 'bundles/example.json'), '{"bundle":true}');
    const policyPath = await writePolicy({
      schemaVersion: 1,
      ed25519Keys: [],
      sigstore: [
        {
          pack: 'vendor/example',
          certificateIdentity: 'release@example.org',
          oidcIssuer: 'https://issuer.example.org',
        },
      ],
      sigstoreTrustedRoot: 'trusted-root.json',
    });
    await writeFile(join(dirname(policyPath), 'trusted-root.json'), '{"root":true}');

    let verifiedInput: {
      readonly certificateIdentity: string;
      readonly oidcIssuer: string;
      readonly blob: Uint8Array;
      readonly bundle: Uint8Array;
      readonly trustedRoot: Uint8Array;
    } | undefined;
    const result = await verifyLock(projectRoot, policyPath, async (input) => {
      verifiedInput = input;
      return true;
    });

    expect(result).toMatchObject({ ok: true, packsChecked: 1, changes: [] });
    expect(verifiedInput).toMatchObject({
      certificateIdentity: 'release@example.org',
      oidcIssuer: 'https://issuer.example.org',
      blob: bytes,
      bundle: Buffer.from('{"bundle":true}'),
      trustedRoot: Buffer.from('{"root":true}'),
    });
  });

  it('treats a Sigstore rejection as an untrusted pack', async () => {
    const projectRoot = await setup();
    const bytes = Buffer.from('sigstore pack');
    await addPack(projectRoot, 'vendor/example', bytes, {
      type: 'sigstore',
      bundlePath: 'bundles/example.json',
    });
    await mkdir(join(projectRoot, 'bundles'), { recursive: true });
    await writeFile(join(projectRoot, 'bundles/example.json'), '{"bundle":true}');
    const policyPath = await writePolicy({
      schemaVersion: 1,
      ed25519Keys: [],
      sigstore: [
        {
          pack: 'vendor/example',
          certificateIdentity: 'release@example.org',
          oidcIssuer: 'https://issuer.example.org',
        },
      ],
      sigstoreTrustedRoot: 'trusted-root.json',
    });
    await writeFile(join(dirname(policyPath), 'trusted-root.json'), '{"root":true}');

    const result = await verifyLock(projectRoot, policyPath, async () => false);

    expect(result.changes).toContainEqual(
      expect.objectContaining({ type: 'pack-untrusted', name: 'vendor/example' }),
    );
  });
});
