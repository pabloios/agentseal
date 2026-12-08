import type { Stats } from 'node:fs';
import { lstat } from 'node:fs/promises';
import { join } from 'node:path';
import { UsageError } from '../errors.js';
import { readCapped } from '../io/read.js';
import { SEVERITY_ORDER, type Config } from '../types.js';

const CONFIG_FILE = 'agentseal.config.json';
const MAX_CONFIG_BYTES = 1024 * 1024;
const MAX_ARRAY_ITEMS = 5000;
const RULE_ID = /^AS-[A-Z]{2,4}-[0-9]{3}$/;

const RUNTIMES = ['auto', 'docker', 'podman', 'none'] as const;
const EGRESS_MODES = ['none', 'proxy'] as const;
const SEMANTIC_BACKENDS = ['none', 'ollama', 'openai-compatible'] as const;
const REPORTERS = ['console', 'json', 'sarif', 'markdown'] as const;

export const DEFAULT_CONFIG: Config = {
  schemaVersion: '1',
  failOn: 'high',
  ignore: [],
  artifacts: {
    include: [],
    exclude: [],
    maxFiles: 5000,
    maxFileBytes: 1024 * 1024,
  },
  sandbox: {
    runtime: 'auto',
    timeoutMs: 30_000,
    egress: { mode: 'none' },
  },
  semantic: {
    backend: 'none',
    maxArtifacts: 10,
  },
  reporters: ['console'],
};

type JsonObject = Record<string, unknown>;

/**
 * Load and validate the project's v1 configuration. Missing config is normal;
 * an unreadable or malformed file is an explicit usage error.
 */
export async function loadConfig(root: string): Promise<Config> {
  const path = join(root, CONFIG_FILE);
  let file: Stats;
  try {
    file = await lstat(path);
  } catch (error) {
    if (isMissing(error)) return DEFAULT_CONFIG;
    throw new UsageError('CONFIG_UNREADABLE', `cannot inspect ${path}: ${describeError(error)}`);
  }

  if (file.isSymbolicLink()) {
    throw new UsageError('CONFIG_UNREADABLE', `${path}: configuration file must not be a symlink`);
  }
  if (!file.isFile()) {
    throw new UsageError('CONFIG_UNREADABLE', `${path}: configuration path is not a regular file`);
  }

  const read = await readCapped(path, MAX_CONFIG_BYTES);
  if (!read.ok) {
    const message =
      read.reason === 'size'
        ? `file exceeds ${MAX_CONFIG_BYTES} bytes`
        : `cannot read file: ${read.reason}`;
    throw new UsageError('CONFIG_UNREADABLE', `${path}: ${message}`);
  }

  let source = Buffer.from(read.bytes).toString('utf8');
  if (source.charCodeAt(0) === 0xfeff) source = source.slice(1);

  let value: unknown;
  try {
    value = JSON.parse(source) as unknown;
  } catch (error) {
    throw new UsageError('CONFIG_INVALID', `${path}: invalid JSON: ${describeError(error)}`);
  }

  return parseConfig(value, path);
}

function parseConfig(value: unknown, source: string): Config {
  const object = record(value, source);
  exactKeys(object, ['schemaVersion', 'failOn', 'ignore', 'artifacts', 'sandbox', 'semantic', 'reporters'], source);

  const schemaVersion = string(object['schemaVersion'], `${source}.schemaVersion`, 8);
  if (schemaVersion !== '1') invalid(`${source}.schemaVersion`, 'must be "1"');

  const failOn = enumValue(object['failOn'], SEVERITY_ORDER, `${source}.failOn`);
  const ignore = array(object['ignore'], `${source}.ignore`).map((entry, index) =>
    parseIgnore(entry, `${source}.ignore[${index}]`),
  );
  const artifacts = parseArtifacts(object['artifacts'], `${source}.artifacts`);
  const sandbox = parseSandbox(object['sandbox'], `${source}.sandbox`);
  const semantic = parseSemantic(object['semantic'], `${source}.semantic`);
  const reporters = array(object['reporters'], `${source}.reporters`).map((reporter, index) =>
    enumValue(reporter, REPORTERS, `${source}.reporters[${index}]`),
  );
  if (reporters.length === 0) invalid(`${source}.reporters`, 'must not be empty');

  return {
    schemaVersion,
    failOn,
    ignore,
    artifacts,
    sandbox,
    semantic,
    reporters,
  };
}

function parseIgnore(value: unknown, path: string): Config['ignore'][number] {
  const object = record(value, path);
  exactKeys(object, ['ruleId', 'paths', 'until', 'reason'], path);
  const ruleId = string(object['ruleId'], `${path}.ruleId`, 16);
  if (!RULE_ID.test(ruleId)) invalid(`${path}.ruleId`, 'must be a valid rule id');

  const paths =
    object['paths'] === undefined ? undefined : stringArray(object['paths'], `${path}.paths`, 4096);
  const until = object['until'] === undefined ? undefined : isoDate(object['until'], `${path}.until`);
  const reason = string(object['reason'], `${path}.reason`, 1024);
  return {
    ruleId,
    ...(paths !== undefined ? { paths } : {}),
    ...(until !== undefined ? { until } : {}),
    reason,
  };
}

function parseArtifacts(value: unknown, path: string): Config['artifacts'] {
  const object = record(value, path);
  exactKeys(object, ['include', 'exclude', 'maxFiles', 'maxFileBytes'], path);
  return {
    include: stringArray(object['include'], `${path}.include`, 4096),
    exclude: stringArray(object['exclude'], `${path}.exclude`, 4096),
    maxFiles: positiveInteger(object['maxFiles'], `${path}.maxFiles`),
    maxFileBytes: positiveInteger(object['maxFileBytes'], `${path}.maxFileBytes`),
  };
}

function parseSandbox(value: unknown, path: string): Config['sandbox'] {
  const object = record(value, path);
  exactKeys(object, ['runtime', 'timeoutMs', 'egress'], path);
  const runtime = enumValue(object['runtime'], RUNTIMES, `${path}.runtime`);
  const timeoutMs = positiveInteger(object['timeoutMs'], `${path}.timeoutMs`);
  const egressObject = record(object['egress'], `${path}.egress`);
  const mode = enumValue(egressObject['mode'], EGRESS_MODES, `${path}.egress.mode`);

  if (mode === 'none') {
    exactKeys(egressObject, ['mode'], `${path}.egress`);
    return { runtime, timeoutMs, egress: { mode } };
  }

  exactKeys(egressObject, ['mode', 'allowDomains'], `${path}.egress`);
  return {
    runtime,
    timeoutMs,
    egress: {
      mode,
      allowDomains: domainArray(egressObject['allowDomains'], `${path}.egress.allowDomains`),
    },
  };
}

function parseSemantic(value: unknown, path: string): Config['semantic'] {
  const object = record(value, path);
  exactKeys(object, ['backend', 'baseUrl', 'model', 'maxArtifacts'], path);
  const backend = enumValue(object['backend'], SEMANTIC_BACKENDS, `${path}.backend`);
  const baseUrl =
    object['baseUrl'] === undefined ? undefined : string(object['baseUrl'], `${path}.baseUrl`, 2048);
  const model = object['model'] === undefined ? undefined : string(object['model'], `${path}.model`, 256);
  const maxArtifacts = nonNegativeInteger(object['maxArtifacts'], `${path}.maxArtifacts`);
  return {
    backend,
    ...(baseUrl !== undefined ? { baseUrl } : {}),
    ...(model !== undefined ? { model } : {}),
    maxArtifacts,
  };
}

function record(value: unknown, path: string): JsonObject {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    invalid(path, 'must be an object');
  }
  return value as JsonObject;
}

function exactKeys(object: JsonObject, allowed: readonly string[], path: string): void {
  for (const key of Object.keys(object)) {
    if (!allowed.includes(key)) invalid(`${path}.${key}`, `unknown field "${key}"`);
  }
}

function array(value: unknown, path: string): readonly unknown[] {
  if (!Array.isArray(value)) invalid(path, 'must be an array');
  if (value.length > MAX_ARRAY_ITEMS) invalid(path, `maximum ${MAX_ARRAY_ITEMS} items`);
  return value;
}

function stringArray(value: unknown, path: string, maxLength: number): string[] {
  return array(value, path).map((item, index) => string(item, `${path}[${index}]`, maxLength));
}

function domainArray(value: unknown, path: string): string[] {
  const domains = array(value, path);
  if (domains.length === 0 || domains.length > 256) {
    invalid(path, 'must contain between 1 and 256 exact domains');
  }

  const canonical: string[] = [];
  const seen = new Set<string>();
  for (const [index, rawDomain] of domains.entries()) {
    const itemPath = `${path}[${index}]`;
    const domain = string(rawDomain, itemPath, 253);
    if (!/^[\x00-\x7F]+$/.test(domain) || domain !== domain.trim()) {
      invalid(itemPath, 'must be an ASCII DNS name without surrounding whitespace');
    }

    const normalized = domain.toLowerCase();
    const labels = normalized.split('.');
    const labelPattern = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
    const numericAddress = /^(?:[0-9]+|0x[0-9a-f]+)(?:\.(?:[0-9]+|0x[0-9a-f]+)){0,3}$/i;
    if (
      labels.length < 2 ||
      labels.some((label) => !labelPattern.test(label)) ||
      !/[a-z]/.test(labels.at(-1) ?? '') ||
      numericAddress.test(normalized)
    ) {
      invalid(itemPath, 'must be an exact DNS domain, not a wildcard or IP literal');
    }
    if (seen.has(normalized)) {
      invalid(itemPath, 'must not duplicate another domain');
    }
    seen.add(normalized);
    canonical.push(normalized);
  }
  return canonical;
}

function string(value: unknown, path: string, maxLength: number): string {
  if (typeof value !== 'string' || value.length === 0) invalid(path, 'must be a non-empty string');
  if (value.length > maxLength) invalid(path, `maximum length is ${maxLength} characters`);
  return value;
}

function positiveInteger(value: unknown, path: string): number {
  const result = nonNegativeInteger(value, path);
  if (result === 0) invalid(path, 'must be greater than zero');
  return result;
}

function nonNegativeInteger(value: unknown, path: string): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) {
    invalid(path, 'must be a non-negative safe integer');
  }
  return value;
}

function enumValue<const T extends readonly string[]>(value: unknown, values: T, path: string): T[number] {
  if (typeof value !== 'string' || !values.includes(value)) {
    invalid(path, `must be one of: ${values.join(', ')}`);
  }
  return value;
}

function isoDate(value: unknown, path: string): string {
  const result = string(value, path, 10);
  if (!/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/.test(result)) invalid(path, 'must be an ISO date (YYYY-MM-DD)');
  const parsed = new Date(`${result}T00:00:00.000Z`);
  if (!Number.isFinite(parsed.getTime()) || parsed.toISOString().slice(0, 10) !== result) {
    invalid(path, 'must be a valid ISO date (YYYY-MM-DD)');
  }
  return result;
}

function invalid(path: string, message: string): never {
  throw new UsageError('CONFIG_INVALID', `${path}: ${message}`);
}

function isMissing(error: unknown): boolean {
  return typeof error === 'object' && error !== null && 'code' in error && error.code === 'ENOENT';
}

function describeError(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}
