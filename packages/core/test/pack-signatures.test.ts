import { generateKeyPairSync, sign } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { parsePackSignatureSidecar, parsePackTrustPolicy, verifyEd25519 } from '../src/index.js';

const bytes = Buffer.from('signed pack bytes');

function ed25519Fixture() {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const publicKeyBase64 = publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
  const signatureBase64 = sign(null, bytes, privateKey).toString('base64');
  return { publicKeyBase64, signatureBase64 };
}

describe('pack signature contracts', () => {
  it('parses valid Ed25519 and Sigstore sidecar records', () => {
    const { signatureBase64 } = ed25519Fixture();
    const sidecar = parsePackSignatureSidecar({
      schemaVersion: 1,
      packs: [
        {
          name: 'vendor/one',
          path: 'packs/one.tar',
          signature: { type: 'ed25519', keyId: 'release', value: signatureBase64 },
        },
        {
          name: 'vendor/two',
          path: 'packs/two.tar',
          signature: { type: 'sigstore', bundlePath: 'bundles/two.json' },
        },
        { name: 'vendor/unsigned', path: 'packs/unsigned.tar' },
      ],
    });

    expect(sidecar.packs).toHaveLength(3);
    expect(sidecar.packs[2]?.signature).toBeUndefined();
  });

  it('rejects duplicate names, unknown fields, and unsafe paths', () => {
    expect(() =>
      parsePackSignatureSidecar({
        schemaVersion: 1,
        packs: [
          { name: 'vendor/one', path: 'packs/one.tar' },
          { name: 'vendor/one', path: 'packs/two.tar' },
        ],
      }),
    ).toThrow();
    expect(() =>
      parsePackSignatureSidecar({
        schemaVersion: 1,
        packs: [{ name: 'vendor/one', path: '../one.tar', extra: true }],
      }),
    ).toThrow();
  });

  it('requires a local trusted root when Sigstore identities are configured', () => {
    expect(() =>
      parsePackTrustPolicy({
        schemaVersion: 1,
        ed25519Keys: [],
        sigstore: [
          {
            pack: 'vendor/one',
            certificateIdentity: 'release@example.org',
            oidcIssuer: 'https://issuer.example.org',
          },
        ],
      }),
    ).toThrow();
  });

  it('accepts a trusted root path relative to the policy file', () => {
    const policy = parsePackTrustPolicy({
      schemaVersion: 1,
      ed25519Keys: [],
      sigstore: [
        {
          pack: 'vendor/one',
          certificateIdentity: 'release@example.org',
          oidcIssuer: 'https://issuer.example.org',
        },
      ],
      sigstoreTrustedRoot: 'sigstore/trusted-root.json',
    });

    expect(policy.sigstoreTrustedRoot).toBe('sigstore/trusted-root.json');
  });

  it('verifies Ed25519 signatures over the exact pack bytes', () => {
    const { publicKeyBase64, signatureBase64 } = ed25519Fixture();
    const policy = parsePackTrustPolicy({
      schemaVersion: 1,
      ed25519Keys: [{ id: 'release', publicKey: publicKeyBase64 }],
      sigstore: [],
    });
    const sidecar = parsePackSignatureSidecar({
      schemaVersion: 1,
      packs: [
        {
          name: 'vendor/one',
          path: 'packs/one.tar',
          signature: { type: 'ed25519', keyId: 'release', value: signatureBase64 },
        },
      ],
    });
    const signature = sidecar.packs[0]?.signature;
    const key = policy.ed25519Keys[0];
    if (signature?.type !== 'ed25519' || key === undefined) {
      throw new Error('test setup did not produce Ed25519 inputs');
    }

    expect(verifyEd25519(bytes, signature, key)).toBe(true);
    expect(verifyEd25519(Buffer.from('different bytes'), signature, key)).toBe(false);
  });

  it('rejects malformed or non-Ed25519 public keys', () => {
    expect(() =>
      parsePackSignatureSidecar({
        schemaVersion: 1,
        packs: [
          {
            name: 'vendor/one',
            path: 'packs/one.tar',
            signature: { type: 'ed25519', keyId: 'release', value: 'not-base64' },
          },
        ],
      }),
    ).toThrow();

    const { publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const ecdsaPublicKey = publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
    expect(() =>
      parsePackTrustPolicy({
        schemaVersion: 1,
        ed25519Keys: [{ id: 'bad', publicKey: ecdsaPublicKey }],
        sigstore: [],
      }),
    ).toThrow();
  });
});
