import { generateKeyPairSync } from 'node:crypto';
import { mkdtemp, rm, symlink } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it, afterEach } from 'vitest';
import { loadPackSignatureFiles, readPackBlob } from '../src/lockfile/pack-signature-files.js';
import { put, tempProject, type TempProject } from './helpers.js';

let project: TempProject | undefined;
let policyRoot: string | undefined;

afterEach(async () => {
  await project?.cleanup();
  project = undefined;
  if (policyRoot !== undefined) await rm(policyRoot, { recursive: true, force: true });
  policyRoot = undefined;
});

describe('loadPackSignatureFiles', () => {
  it('loads the sidecar, explicit policy, and trusted root bytes', async () => {
    project = await tempProject();
    policyRoot = await mkdtemp(join(tmpdir(), 'agentseal-policy-'));
    const { publicKey } = generateKeyPairSync('ed25519');
    const publicKeyBase64 = publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
    await put(
      project.root,
      'agent-lock.signatures.json',
      JSON.stringify({
        schemaVersion: 1,
        packs: [
          {
            name: 'vendor/one',
            path: 'packs/one.tar',
            signature: { type: 'sigstore', bundlePath: 'bundles/one.json' },
          },
        ],
      }),
    );
    const policyPath = await put(
      policyRoot,
      'policy.json',
      JSON.stringify({
        schemaVersion: 1,
        ed25519Keys: [{ id: 'release', publicKey: publicKeyBase64 }],
        sigstore: [
          {
            pack: 'vendor/one',
            certificateIdentity: 'release@example.org',
            oidcIssuer: 'https://issuer.example.org',
          },
        ],
        sigstoreTrustedRoot: 'trusted-root.json',
      }),
    );
    const trustedRoot = Buffer.from('{"trustedRoot":true}');
    await put(policyRoot, 'trusted-root.json', trustedRoot);

    const result = await loadPackSignatureFiles(
      project.root,
      [{ name: 'vendor/one', sha256: 'a'.repeat(64) }],
      policyPath,
    );

    expect(result.sidecar?.packs[0]?.name).toBe('vendor/one');
    expect(result.policy?.sigstoreTrustedRoot).toBe('trusted-root.json');
    expect(result.sigstoreTrustedRootBytes).toEqual(trustedRoot);
  });

  it('refuses to load a trust policy from inside the verified root', async () => {
    project = await tempProject();
    const policyPath = await put(
      project.root,
      'trust-policy.json',
      JSON.stringify({ schemaVersion: 1, ed25519Keys: [], sigstore: [] }),
    );

    await expect(
      loadPackSignatureFiles(
        project.root,
        [{ name: 'vendor/one', sha256: 'a'.repeat(64) }],
        policyPath,
      ),
    ).rejects.toThrow();
  });

  it('reports an absent blob and refuses symlinked path components', async () => {
    project = await tempProject();
    await put(project.root, 'outside/pack.tar', 'pack');
    await symlink('outside', join(project.root, 'linked'), 'dir');

    await expect(readPackBlob(project.root, 'packs/missing.tar')).resolves.toBeUndefined();
    await expect(readPackBlob(project.root, 'linked/pack.tar')).rejects.toThrow(/symlinks/);
  });

  it('rejects a non-string pack path at runtime', async () => {
    project = await tempProject();

    await expect(readPackBlob(project.root, null as never)).rejects.toThrow(
      /normalized and relative/,
    );
  });
});
