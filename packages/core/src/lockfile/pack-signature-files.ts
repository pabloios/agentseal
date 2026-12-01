import { lstat, realpath } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { UsageError } from '../errors.js';
import { readCapped } from '../io/read.js';
import { isInside } from '../inventory/walk.js';
import type { LockPack } from '../types.js';
import {
  parsePackSignatureSidecar,
  parsePackTrustPolicy,
  type PackSignatureSidecar,
  type PackTrustPolicy,
} from './pack-signatures.js';

const SIDECAR_NAME = 'agent-lock.signatures.json';
const MAX_DOCUMENT_BYTES = 1024 * 1024;
const MAX_PACK_BYTES = 64 * 1024 * 1024;

export interface PackSignatureFiles {
  readonly sidecar: PackSignatureSidecar | undefined;
  readonly policy: PackTrustPolicy | undefined;
  readonly sigstoreTrustedRootBytes: Uint8Array | undefined;
}

export async function loadPackSignatureFiles(
  root: string,
  packs: readonly LockPack[],
  policyPath: string | undefined,
): Promise<PackSignatureFiles> {
  if (packs.length === 0) {
    return { sidecar: undefined, policy: undefined, sigstoreTrustedRootBytes: undefined };
  }
  if (policyPath === undefined) {
    throw new UsageError(
      'PACK_TRUST_POLICY_REQUIRED',
      'verify requires --trust-policy when the lockfile contains packs',
    );
  }

  let realRoot: string;
  try {
    realRoot = await realpath(root);
  } catch {
    throw new UsageError('PACK_SIGNATURES_INVALID', 'cannot resolve the verified root');
  }
  const resolvedPolicyPath = resolve(policyPath);
  let realPolicyPath: string;
  try {
    realPolicyPath = await realpath(resolvedPolicyPath);
  } catch {
    throw new UsageError('PACK_TRUST_POLICY_INVALID', 'cannot resolve the trust policy path');
  }
  if (isInside(realRoot, realPolicyPath)) {
    throw new UsageError(
      'PACK_TRUST_POLICY_INVALID',
      'trust policy must be outside the verified root',
    );
  }

  const policyFile = await readExplicitFile(resolvedPolicyPath, MAX_DOCUMENT_BYTES, 'trust policy');
  const policy = parsePackTrustPolicy(parseJson(policyFile, 'trust policy'));
  let sigstoreTrustedRootBytes: Uint8Array | undefined;
  if (policy.sigstoreTrustedRoot !== undefined) {
    const policyDirectory = dirname(realPolicyPath);
    sigstoreTrustedRootBytes =
      (await readRelativeFile(
        policyDirectory,
        policy.sigstoreTrustedRoot,
        MAX_DOCUMENT_BYTES,
        'Sigstore trusted root',
      )) ?? undefined;
    if (sigstoreTrustedRootBytes === undefined) {
      throw new UsageError('PACK_TRUST_POLICY_INVALID', 'Sigstore trusted root file is missing');
    }
    requireJsonObject(sigstoreTrustedRootBytes, 'Sigstore trusted root');
  }

  const sidecarBytes = await readRelativeFile(
    realRoot,
    SIDECAR_NAME,
    MAX_DOCUMENT_BYTES,
    'signature sidecar',
  );
  const sidecar =
    sidecarBytes === undefined
      ? undefined
      : parsePackSignatureSidecar(parseJson(sidecarBytes, 'signature sidecar'));
  const lockNames = new Set(packs.map((pack) => pack.name));
  for (const record of sidecar?.packs ?? []) {
    if (!lockNames.has(record.name)) {
      throw new UsageError(
        'PACK_SIGNATURES_INVALID',
        `signature sidecar contains an unknown pack "${record.name}"`,
      );
    }
  }

  return { sidecar, policy, sigstoreTrustedRootBytes };
}

export async function readPackBlob(root: string, path: string): Promise<Buffer | undefined> {
  return readRelativeFile(root, path, MAX_PACK_BYTES, 'pack blob');
}

export async function readPackBundle(root: string, path: string): Promise<Buffer> {
  const bytes = await readRelativeFile(root, path, MAX_DOCUMENT_BYTES, 'Sigstore bundle');
  if (bytes === undefined) {
    throw new UsageError('PACK_SIGNATURES_INVALID', 'Sigstore bundle file is missing');
  }
  requireJsonObject(bytes, 'Sigstore bundle');
  return bytes;
}

async function readExplicitFile(
  path: string,
  maxBytes: number,
  description: string,
): Promise<Buffer> {
  let stats;
  try {
    stats = await lstat(path);
  } catch {
    throw new UsageError('PACK_TRUST_POLICY_INVALID', `${description} file is missing or unreadable`);
  }
  if (stats.isSymbolicLink() || !stats.isFile()) {
    throw new UsageError('PACK_TRUST_POLICY_INVALID', `${description} must be a regular file`);
  }

  const result = await readCapped(path, maxBytes);
  if (!result.ok) {
    const reason = result.reason === 'size' ? 'exceeds the size limit' : result.reason;
    throw new UsageError('PACK_TRUST_POLICY_INVALID', `${description} cannot be read: ${reason}`);
  }
  return Buffer.from(result.bytes);
}

async function readRelativeFile(
  root: string,
  relativePath: string,
  maxBytes: number,
  description: string,
): Promise<Buffer | undefined> {
  let realRoot: string;
  try {
    realRoot = await realpath(root);
  } catch {
    throw new UsageError('PACK_SIGNATURES_INVALID', `${description} root cannot be resolved`);
  }
  const segments = validateRelativePath(relativePath, description);
  let path = realRoot;
  for (let index = 0; index < segments.length; index += 1) {
    const segment = segments[index];
    if (segment === undefined) continue;
    path = join(path, segment);
    if (!isInside(realRoot, path)) {
      throw new UsageError('PACK_SIGNATURES_INVALID', `${description} path escapes its root`);
    }

    let stats;
    try {
      stats = await lstat(path);
    } catch (error) {
      if (isMissing(error) || isNotDirectory(error)) return undefined;
      throw new UsageError('PACK_SIGNATURES_INVALID', `${description} path is unreadable`);
    }
    if (stats.isSymbolicLink()) {
      throw new UsageError('PACK_SIGNATURES_INVALID', `${description} path must not contain symlinks`);
    }
    const isLast = index === segments.length - 1;
    if (isLast ? !stats.isFile() : !stats.isDirectory()) {
      throw new UsageError('PACK_SIGNATURES_INVALID', `${description} path is not a regular file`);
    }
  }

  const result = await readCapped(path, maxBytes);
  if (!result.ok) {
    const reason = result.reason === 'size' ? 'exceeds the size limit' : result.reason;
    throw new UsageError('PACK_SIGNATURES_INVALID', `${description} cannot be read: ${reason}`);
  }
  return Buffer.from(result.bytes);
}

function validateRelativePath(path: string, description: string): string[] {
  if (
    typeof path !== 'string' ||
    path === '' ||
    path.length > 4096 ||
    path.includes('\0') ||
    path.includes('\\') ||
    path.startsWith('/') ||
    /^[A-Za-z]:/.test(path) ||
    path !== path.normalize('NFC') ||
    path.split('/').some((part) => part === '' || part === '.' || part === '..')
  ) {
    throw new UsageError('PACK_SIGNATURES_INVALID', `${description} path must be normalized and relative`);
  }
  return path.split('/');
}

function parseJson(bytes: Uint8Array, description: string): unknown {
  try {
    return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)) as unknown;
  } catch {
    throw new UsageError('PACK_SIGNATURES_INVALID', `${description} must be valid UTF-8 JSON`);
  }
}

function requireJsonObject(bytes: Uint8Array, description: string): void {
  const value = parseJson(bytes, description);
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new UsageError('PACK_SIGNATURES_INVALID', `${description} must be a JSON object`);
  }
}

function isMissing(error: unknown): boolean {
  return typeof error === 'object' && error !== null && 'code' in error && error.code === 'ENOENT';
}

function isNotDirectory(error: unknown): boolean {
  return typeof error === 'object' && error !== null && 'code' in error && error.code === 'ENOTDIR';
}
