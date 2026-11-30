import { createPublicKey, verify as verifySignature, type KeyObject } from 'node:crypto';
import { UsageError } from '../errors.js';

const MAX_PACKS = 5000;
const MAX_NAME_LENGTH = 256;
const MAX_PATH_LENGTH = 4096;
const MAX_IDENTITY_LENGTH = 2048;
const ED25519_SIGNATURE_BYTES = 64;

export interface Ed25519TrustKey {
  readonly id: string;
  readonly publicKey: string;
}

export interface SigstoreTrustRule {
  readonly pack: string;
  readonly certificateIdentity: string;
  readonly oidcIssuer: string;
}

export type PackSignature =
  | { readonly type: 'ed25519'; readonly keyId: string; readonly value: string }
  | { readonly type: 'sigstore'; readonly bundlePath: string };

export interface PackSignatureRecord {
  readonly name: string;
  readonly path: string;
  readonly signature?: PackSignature;
}

export interface PackSignatureSidecar {
  readonly schemaVersion: 1;
  readonly packs: readonly PackSignatureRecord[];
}

export interface PackTrustPolicy {
  readonly schemaVersion: 1;
  readonly ed25519Keys: readonly Ed25519TrustKey[];
  readonly sigstore: readonly SigstoreTrustRule[];
  readonly sigstoreTrustedRoot?: string;
}

export function parsePackSignatureSidecar(value: unknown): PackSignatureSidecar {
  const source = 'agent-lock.signatures.json';
  const object = record(value, source);
  exactKeys(object, ['schemaVersion', 'packs'], source);
  if (object['schemaVersion'] !== 1) invalid(source, 'schemaVersion must be 1');
  const packs = array(object['packs'], `${source}.packs`, MAX_PACKS).map((pack, index) =>
    parsePackSignatureRecord(pack, `${source}.packs[${index}]`),
  );
  const names = new Set<string>();
  for (const pack of packs) {
    if (names.has(pack.name)) invalid(`${source}.packs`, `duplicate pack "${pack.name}"`);
    names.add(pack.name);
  }
  return { schemaVersion: 1, packs };
}

export function parsePackTrustPolicy(value: unknown): PackTrustPolicy {
  const source = 'trust policy';
  const object = record(value, source);
  exactKeys(
    object,
    ['schemaVersion', 'ed25519Keys', 'sigstore', 'sigstoreTrustedRoot'],
    source,
  );
  if (object['schemaVersion'] !== 1) invalid(source, 'schemaVersion must be 1');

  const ed25519Keys = array(object['ed25519Keys'], `${source}.ed25519Keys`, MAX_PACKS).map(
    (key, index) => parseEd25519TrustKey(key, `${source}.ed25519Keys[${index}]`),
  );
  const keyIds = new Set<string>();
  for (const key of ed25519Keys) {
    if (keyIds.has(key.id)) invalid(`${source}.ed25519Keys`, `duplicate key id "${key.id}"`);
    keyIds.add(key.id);
  }

  const sigstore = array(object['sigstore'], `${source}.sigstore`, MAX_PACKS).map(
    (rule, index) => parseSigstoreTrustRule(rule, `${source}.sigstore[${index}]`),
  );
  const sigstorePacks = new Set<string>();
  for (const rule of sigstore) {
    if (sigstorePacks.has(rule.pack)) {
      invalid(`${source}.sigstore`, `duplicate pack "${rule.pack}"`);
    }
    sigstorePacks.add(rule.pack);
  }

  const sigstoreTrustedRoot =
    object['sigstoreTrustedRoot'] === undefined
      ? undefined
      : relativePath(object['sigstoreTrustedRoot'], `${source}.sigstoreTrustedRoot`);
  if (sigstore.length > 0 && sigstoreTrustedRoot === undefined) {
    invalid(source, 'sigstoreTrustedRoot is required when Sigstore rules are configured');
  }

  return {
    schemaVersion: 1,
    ed25519Keys,
    sigstore,
    ...(sigstoreTrustedRoot !== undefined ? { sigstoreTrustedRoot } : {}),
  };
}

export function verifyEd25519(
  data: Uint8Array,
  signature: Extract<PackSignature, { type: 'ed25519' }>,
  trustedKey: Ed25519TrustKey,
): boolean {
  const publicKey = createEd25519PublicKey(
    trustedKey.publicKey,
    `trust policy key "${trustedKey.id}"`,
  );
  const signatureBytes = decodeBase64(signature.value, 'Ed25519 signature');
  return verifySignature(null, data, publicKey, signatureBytes);
}

function parsePackSignatureRecord(value: unknown, path: string): PackSignatureRecord {
  const object = record(value, path);
  exactKeys(object, ['name', 'path', 'signature'], path);
  const name = nonEmptyString(object['name'], `${path}.name`, MAX_NAME_LENGTH);
  const packPath = relativePath(object['path'], `${path}.path`);
  const signature =
    object['signature'] === undefined
      ? undefined
      : parsePackSignature(object['signature'], `${path}.signature`);
  return { name, path: packPath, ...(signature !== undefined ? { signature } : {}) };
}

function parsePackSignature(value: unknown, path: string): PackSignature {
  const object = record(value, path);
  const type = object['type'];
  if (type === 'ed25519') {
    exactKeys(object, ['type', 'keyId', 'value'], path);
    const keyId = nonEmptyString(object['keyId'], `${path}.keyId`, MAX_NAME_LENGTH);
    const signature = nonEmptyString(object['value'], `${path}.value`, 128);
    const bytes = decodeBase64(signature, `${path}.value`);
    if (bytes.length !== ED25519_SIGNATURE_BYTES) {
      invalid(`${path}.value`, 'must encode exactly 64 bytes');
    }
    return { type, keyId, value: signature };
  }
  if (type === 'sigstore') {
    exactKeys(object, ['type', 'bundlePath'], path);
    return { type, bundlePath: relativePath(object['bundlePath'], `${path}.bundlePath`) };
  }
  invalid(`${path}.type`, 'must be "ed25519" or "sigstore"');
}

function parseEd25519TrustKey(value: unknown, path: string): Ed25519TrustKey {
  const object = record(value, path);
  exactKeys(object, ['id', 'publicKey'], path);
  const id = nonEmptyString(object['id'], `${path}.id`, MAX_NAME_LENGTH);
  const publicKey = nonEmptyString(object['publicKey'], `${path}.publicKey`, 256);
  createEd25519PublicKey(publicKey, `${path}.publicKey`);
  return { id, publicKey };
}

function parseSigstoreTrustRule(value: unknown, path: string): SigstoreTrustRule {
  const object = record(value, path);
  exactKeys(object, ['pack', 'certificateIdentity', 'oidcIssuer'], path);
  return {
    pack: nonEmptyString(object['pack'], `${path}.pack`, MAX_NAME_LENGTH),
    certificateIdentity: nonEmptyString(
      object['certificateIdentity'],
      `${path}.certificateIdentity`,
      MAX_IDENTITY_LENGTH,
    ),
    oidcIssuer: nonEmptyString(object['oidcIssuer'], `${path}.oidcIssuer`, MAX_IDENTITY_LENGTH),
  };
}

function createEd25519PublicKey(value: string, path: string) {
  const bytes = decodeBase64(value, path);
  let key: KeyObject;
  try {
    key = createPublicKey({ key: bytes, format: 'der', type: 'spki' });
  } catch {
    invalid(path, 'must be a valid Ed25519 DER/SPKI public key');
  }
  if (key.asymmetricKeyType !== 'ed25519') {
    invalid(path, 'must be an Ed25519 DER/SPKI public key');
  }
  return key;
}

function decodeBase64(value: string, path: string): Buffer {
  if (
    value === '' ||
    !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)
  ) {
    invalid(path, 'must be canonical Base64');
  }
  const bytes = Buffer.from(value, 'base64');
  if (bytes.toString('base64') !== value) invalid(path, 'must be canonical Base64');
  return bytes;
}

function relativePath(value: unknown, path: string): string {
  const result = nonEmptyString(value, path, MAX_PATH_LENGTH);
  if (
    result.includes('\0') ||
    result.includes('\\') ||
    result.startsWith('/') ||
    /^[A-Za-z]:/.test(result) ||
    result !== result.normalize('NFC') ||
    result.split('/').some((part) => part === '' || part === '.' || part === '..')
  ) {
    invalid(path, 'must be a normalized relative path');
  }
  return result;
}

function record(value: unknown, path: string): Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    invalid(path, 'must be an object');
  }
  return value as Record<string, unknown>;
}

function exactKeys(object: Record<string, unknown>, allowed: readonly string[], path: string): void {
  for (const key of Object.keys(object)) {
    if (!allowed.includes(key)) invalid(`${path}.${key}`, 'unknown field');
  }
}

function array(value: unknown, path: string, maxLength: number): readonly unknown[] {
  if (!Array.isArray(value)) invalid(path, 'must be an array');
  if (value.length > maxLength) invalid(path, `exceeds ${maxLength} items`);
  return value;
}

function nonEmptyString(value: unknown, path: string, maxLength: number): string {
  if (typeof value !== 'string' || value.length === 0 || value.length > maxLength) {
    invalid(path, `must be a non-empty string of at most ${maxLength} characters`);
  }
  return value;
}

function invalid(path: string, message: string): never {
  throw new UsageError('PACK_SIGNATURES_INVALID', `${path}: ${message}`);
}
