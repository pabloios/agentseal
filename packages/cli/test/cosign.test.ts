import { access, readFile } from 'node:fs/promises';
import { describe, expect, it } from 'vitest';
import { EnvironmentError } from '@agentseal/core';
import { verifySigstoreBlob, type CosignExecutor } from '../src/cosign.js';

const input = {
  blob: Buffer.from('pack bytes'),
  bundle: Buffer.from('{"mediaType":"application/vnd.dev.sigstore.bundle+json;version=0.3"}'),
  trustedRoot: Buffer.from('{"trustedRoot":true}'),
  certificateIdentity: 'release@example.org',
  oidcIssuer: 'https://issuer.example.org',
};

describe('verifySigstoreBlob', () => {
  it('uses the pinned Cosign version, local trusted root, exact identity, and bounded temp files', async () => {
    let workingDirectory = '';
    const executor: CosignExecutor = async (_file, args, options) => {
      if (args[0] === 'version') return 'GitVersion: v3.1.6\n';
      workingDirectory = options.cwd;
      expect(args).not.toContain('--new-bundle-format');
      expect(args).not.toContain('--offline');
      expect(args).toContain('--trusted-root');
      expect(args).toContain('--certificate-identity');
      expect(args).toContain(input.certificateIdentity);
      expect(args).toContain(input.oidcIssuer);
      const blobPath = args[1];
      const bundlePath = args[args.indexOf('--bundle') + 1];
      const rootPath = args[args.indexOf('--trusted-root') + 1];
      if (blobPath === undefined || bundlePath === undefined || rootPath === undefined) {
        throw new Error('test executor received incomplete arguments');
      }
      await expect(readFile(blobPath)).resolves.toEqual(input.blob);
      await expect(readFile(bundlePath)).resolves.toEqual(input.bundle);
      await expect(readFile(rootPath)).resolves.toEqual(input.trustedRoot);
      expect(options).toMatchObject({
        timeout: 30_000,
        maxBuffer: 64 * 1024,
        shell: false,
        windowsHide: true,
      });
      return '';
    };

    await expect(verifySigstoreBlob(input, executor)).resolves.toBe(true);
    await expect(access(workingDirectory)).rejects.toThrow();
  });

  it('reports a cryptographic rejection as an untrusted pack', async () => {
    const executor: CosignExecutor = async (_file, args) => {
      if (args[0] === 'version') return 'GitVersion: v3.1.6\n';
      throw Object.assign(new Error('untrusted bundle'), { code: 1, killed: false, signal: null });
    };

    await expect(verifySigstoreBlob(input, executor)).resolves.toBe(false);
  });

  it('reports a missing or unsupported Cosign installation as an environment error', async () => {
    const missing: CosignExecutor = async () => {
      throw Object.assign(new Error('missing binary'), { code: 'ENOENT' });
    };
    const oldVersion: CosignExecutor = async () => 'GitVersion: v2.6.0\n';
    const belowMinimumVersion: CosignExecutor = async () => 'GitVersion: v3.1.5\n';

    await expect(verifySigstoreBlob(input, missing)).rejects.toThrow(EnvironmentError);
    await expect(verifySigstoreBlob(input, oldVersion)).rejects.toThrow(EnvironmentError);
    await expect(verifySigstoreBlob(input, belowMinimumVersion)).rejects.toMatchObject({
      code: 'COSIGN_UNSUPPORTED_VERSION',
    });
  });

  describe('verifySigstoreBlob with real Cosign', () => {
    const enabled = process.env.AGENTSEAL_COSIGN_E2E === '1';

    it.skipIf(!enabled)('verifies a real signed release bundle against the local trusted root', async () => {
      const blobPath = process.env.AGENTSEAL_COSIGN_E2E_BLOB;
      const bundlePath = process.env.AGENTSEAL_COSIGN_E2E_BUNDLE;
      const trustedRootPath = process.env.AGENTSEAL_COSIGN_E2E_TRUSTED_ROOT;
      if (blobPath === undefined || bundlePath === undefined || trustedRootPath === undefined) {
        throw new Error('real Cosign test requires blob, bundle, and trusted-root paths');
      }

      const [blob, bundle, trustedRoot] = await Promise.all([
        readFile(blobPath),
        readFile(bundlePath),
        readFile(trustedRootPath),
      ]);
      const input = {
        blob,
        bundle,
        trustedRoot,
        certificateIdentity: 'keyless@projectsigstore.iam.gserviceaccount.com',
        oidcIssuer: 'https://accounts.google.com',
      };

      await expect(verifySigstoreBlob(input)).resolves.toBe(true);
      await expect(
        verifySigstoreBlob({ ...input, blob: Buffer.concat([blob, Buffer.from('tampered')]) }),
      ).resolves.toBe(false);
    });
  });

  it('does not treat a timed-out Cosign process as a signature failure', async () => {
    const executor: CosignExecutor = async (_file, args) => {
      if (args[0] === 'version') return 'GitVersion: v3.1.6\n';
      throw Object.assign(new Error('timed out'), {
        code: null,
        killed: true,
        signal: 'SIGTERM',
      });
    };

    await expect(verifySigstoreBlob(input, executor)).rejects.toMatchObject({
      code: 'COSIGN_TIMEOUT',
    });
  });

  it('does not classify an unspecified Cosign failure as a timeout', async () => {
    const executor: CosignExecutor = async (_file, args) => {
      if (args[0] === 'version') return 'GitVersion: v3.1.6\n';
      throw new Error('unexpected executor failure');
    };

    await expect(verifySigstoreBlob(input, executor)).rejects.toMatchObject({
      code: 'COSIGN_VERIFY_FAILED',
    });
  });
});
