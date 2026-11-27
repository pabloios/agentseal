import { readdir } from 'node:fs/promises';
import { extname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse as parseYaml } from 'yaml';
import { EnvironmentError, UsageError } from '../errors.js';
import { readCapped } from '../io/read.js';
import { compileRule, RuleError, type CompiledRule } from './compile.js';

const MAX_RULE_BYTES = 64 * 1024;
const MAX_RULE_FILES = 500;
const RULE_EXTENSIONS = new Set(['.yaml', '.yml']);

export interface LoadRulesOptions {
  /** 0 disables YAML aliases entirely. Default 100. */
  readonly maxAliasCount?: number;
}

export interface RulePack {
  readonly dir: string;
  readonly rules: readonly CompiledRule[];
}

/** `packages/core/policies` in the source tree and in `dist/`. */
export function builtinRulesDir(): string {
  return fileURLToPath(new URL('../../policies/', import.meta.url));
}

let builtinCache: RulePack | undefined;

/**
 * Load the shipped policy pack. A failure here is a packaging bug, not a user
 * error, so it surfaces as an environment error with exit code 3.
 */
export async function loadBuiltinRules(): Promise<RulePack> {
  if (builtinCache !== undefined) return builtinCache;
  try {
    const pack = await loadRulesFromDir(builtinRulesDir());
    builtinCache = pack;
    return pack;
  } catch (error) {
    if (error instanceof RuleError) {
      throw new EnvironmentError('BUILTIN_RULES_INVALID', error.toString());
    }
    throw new EnvironmentError('BUILTIN_RULES_UNREADABLE', describeFsError(error));
  }
}

/**
 * Load every `.yaml` / `.yml` file in a directory.
 *
 * A broken rule aborts the load: scanning with a silently truncated ruleset is
 * worse than not scanning at all. Paths and messages name the file and the
 * field, because a contributor has to be able to fix it from the error alone.
 */
export async function loadRulesFromDir(
  dir: string,
  options: LoadRulesOptions = {},
): Promise<RulePack> {
  let names: string[];
  try {
    names = await readdir(dir);
  } catch (error) {
    throw new UsageError('RULES_DIR_UNREADABLE', `cannot read rules directory: ${dir}`, {
      cause: describeFsError(error),
    });
  }

  const files = names
    .filter((name) => RULE_EXTENSIONS.has(extname(name).toLowerCase()))
    .sort((a, b) => Buffer.compare(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8')));

  if (files.length === 0) {
    throw new UsageError('RULES_EMPTY', `no .yaml rules found in ${dir}`);
  }
  if (files.length > MAX_RULE_FILES) {
    throw new UsageError('RULES_TOO_MANY', `more than ${MAX_RULE_FILES} rule files in ${dir}`);
  }

  const rules: CompiledRule[] = [];
  const seen = new Map<string, string>();

  for (const name of files) {
    const path = join(dir, name);
    const document = parseFile(await readFileCapped(path), name, options);
    const rule = compileRule(document, name);

    const previous = seen.get(rule.rule.id);
    if (previous !== undefined) {
      throw new RuleError(
        name,
        'id',
        `duplicate rule id "${rule.rule.id}" (already defined in ${previous})`,
        rule.rule.id,
      );
    }
    seen.set(rule.rule.id, name);
    rules.push(rule);
  }

  rules.sort((a, b) => (a.rule.id < b.rule.id ? -1 : a.rule.id > b.rule.id ? 1 : 0));
  return { dir, rules };
}

/**
 * Merge several packs into one, rejecting duplicate ids.
 *
 * A duplicate is not merged or overridden: two rules with the same id would
 * produce findings that no baseline can tell apart.
 */
export function mergeRulePacks(packs: readonly RulePack[]): RulePack {
  const rules: CompiledRule[] = [];
  const seen = new Map<string, string>();

  for (const pack of packs) {
    for (const rule of pack.rules) {
      const previous = seen.get(rule.rule.id);
      if (previous !== undefined) {
        throw new RuleError(
          rule.source,
          'id',
          `duplicate rule id "${rule.rule.id}" (already defined in ${previous})`,
          rule.rule.id,
        );
      }
      seen.set(rule.rule.id, rule.source);
      rules.push(rule);
    }
  }

  rules.sort((a, b) => (a.rule.id < b.rule.id ? -1 : a.rule.id > b.rule.id ? 1 : 0));
  return { dir: packs.map((pack) => pack.dir).join(':'), rules };
}

async function readFileCapped(path: string): Promise<Buffer> {
  const result = await readCapped(path, MAX_RULE_BYTES);
  if (!result.ok) {
    const message =
      result.reason === 'size'
        ? `rule file exceeds ${MAX_RULE_BYTES} bytes`
        : `cannot read rule file: ${result.reason}`;
    throw new RuleError(path, '', message);
  }
  return Buffer.from(result.bytes);
}

function parseFile(bytes: Buffer, source: string, options: LoadRulesOptions): unknown {
  let text = bytes.toString('utf8');
  if (text.charCodeAt(0) === 0xfeff) text = text.slice(1);

  try {
    return parseYaml(text, {
      uniqueKeys: true,
      maxAliasCount: options.maxAliasCount ?? 100,
      prettyErrors: false,
    });
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    throw new RuleError(source, '', `invalid YAML: ${message}`);
  }
}

function describeFsError(error: unknown): string {
  if (error instanceof Error) return error.message;
  return String(error);
}
