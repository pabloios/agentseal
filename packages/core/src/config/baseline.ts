import { UsageError } from '../errors.js';
import { readCapped } from '../io/read.js';

const MAX_BASELINE_BYTES = 16 * 1024 * 1024;
const MAX_FINDINGS = 100_000;
const FINGERPRINT = /^[0-9a-f]{64}$/;

/**
 * Read the known fingerprints from a previous `scan --json` report.
 * Invalid baselines fail closed so a typo cannot silently disable new findings.
 */
export async function loadBaseline(path: string): Promise<ReadonlySet<string>> {
  const read = await readCapped(path, MAX_BASELINE_BYTES);
  if (!read.ok) {
    const message =
      read.reason === 'size'
        ? `file exceeds ${MAX_BASELINE_BYTES} bytes`
        : `cannot read file: ${read.reason}`;
    throw new UsageError('BASELINE_UNREADABLE', `${path}: ${message}`);
  }

  let report: unknown;
  try {
    report = JSON.parse(Buffer.from(read.bytes).toString('utf8')) as unknown;
  } catch (error) {
    throw new UsageError('BASELINE_INVALID', `${path}: invalid JSON: ${describeError(error)}`);
  }

  const object = record(report, path);
  if (object['schemaVersion'] !== '1') {
    throw new UsageError('BASELINE_INVALID', `${path}: schemaVersion must be "1"`);
  }
  const findings = object['findings'];
  if (!Array.isArray(findings)) {
    throw new UsageError('BASELINE_INVALID', `${path}: findings must be an array`);
  }
  if (findings.length > MAX_FINDINGS) {
    throw new UsageError('BASELINE_INVALID', `${path}: findings exceeds ${MAX_FINDINGS} items`);
  }

  const fingerprints = new Set<string>();
  for (const [index, finding] of findings.entries()) {
    const entry = record(finding, `${path}: findings[${index}]`);
    const fingerprint = entry['fingerprint'];
    if (typeof fingerprint !== 'string' || !FINGERPRINT.test(fingerprint)) {
      throw new UsageError(
        'BASELINE_INVALID',
        `${path}: findings[${index}].fingerprint must be a lowercase SHA-256 digest`,
      );
    }
    fingerprints.add(fingerprint);
  }
  return fingerprints;
}

function record(value: unknown, path: string): Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new UsageError('BASELINE_INVALID', `${path}: expected an object`);
  }
  return value as Record<string, unknown>;
}

function describeError(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}
