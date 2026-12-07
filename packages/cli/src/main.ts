#!/usr/bin/env node
import {
  EXIT,
  EnvironmentError,
  RuleError,
  UsageError,
  buildReport,
  describeError,
  detectProviders,
  discover,
  evaluateInventory,
  exitCodeFor,
  failsAt,
  loadBuiltinRules,
  loadBaseline,
  loadConfig,
  loadRulesFromDir,
  mergeRulePacks,
  resolveRoot,
  type RulePack,
} from '@agentseal/core';
import { parseArgs, resolveScanOptions, usage, type ParsedArgs } from './args.js';
import { diffLockfilesAtPaths, renderLockDiff } from './diff.js';
import { renderVerifyCiErrorJson, renderVerifyCiJson } from './ci.js';
import { installPostCheckoutHook } from './hooks.js';
import { createLock } from './lock.js';
import { renderHuman, toJsonReport } from './render.js';
import { trustLock } from './trust.js';
import { verifyLock } from './verify.js';
import { TOOL_NAME, VERSION } from './version.js';

async function main(argv: readonly string[]): Promise<number> {
  let parsed: ParsedArgs;
  try {
    parsed = parseArgs(argv);
  } catch (error) {
    if (argv[0] === 'verify' && argv.includes('--ci')) {
      const exitCode = exitCodeFor(error);
      const code =
        error instanceof UsageError || error instanceof EnvironmentError
          ? error.code
          : 'INTERNAL_ERROR';
      const message = error instanceof Error ? error.message : String(error);
      process.stdout.write(renderVerifyCiErrorJson({ code, message, exitCode: exitCode as 2 | 3 }));
      return exitCode;
    }
    process.stderr.write(`${describeError(error)}\n\n${usage()}`);
    return exitCodeFor(error);
  }

  if (parsed.command === 'help') {
    process.stdout.write(usage());
    return EXIT.ok;
  }
  if (parsed.command === 'version') {
    process.stdout.write(`${TOOL_NAME} ${VERSION}\n`);
    return EXIT.ok;
  }

  try {
    if (parsed.command === 'lock') {
      const lockfile = await createLock(parsed.root ?? process.cwd());
      process.stdout.write(`wrote ${lockfile.entries.length} entries to agent-lock.json\n`);
      return EXIT.ok;
    }
    if (parsed.command === 'verify') {
      const result = await verifyLock(
        parsed.root ?? process.cwd(),
        parsed.trustPolicy,
      );
      if (parsed.ci) {
        process.stdout.write(renderVerifyCiJson(result));
        return result.ok ? EXIT.ok : EXIT.findings;
      }
      if (result.ok) {
        const packs = result.packsChecked === 0 ? '' : ` and ${result.packsChecked} packs`;
        process.stdout.write(
          `verified ${result.entriesChecked} entries${packs} in ${result.path}\n`,
        );
        return EXIT.ok;
      }

      process.stdout.write(`verification failed: ${result.changes.length} change(s)\n`);
      for (const change of result.changes) {
        switch (change.type) {
          case 'added':
            process.stdout.write(`ADDED ${JSON.stringify(change.path)} sha256=${change.after}\n`);
            break;
          case 'removed':
            process.stdout.write(`REMOVED ${JSON.stringify(change.path)} sha256=${change.before}\n`);
            break;
          case 'modified':
            process.stdout.write(`MODIFIED ${JSON.stringify(change.path)}\n${change.diff}\n`);
            break;
          case 'untrusted':
            process.stdout.write(`UNTRUSTED ${JSON.stringify(change.path)} ${change.trust}\n`);
            break;
          case 'pack-modified':
            process.stdout.write(
              `PACK MODIFIED ${JSON.stringify(change.name)} sha256=${change.before} -> ${change.after}\n`,
            );
            break;
          case 'pack-missing':
            process.stdout.write(`PACK MISSING ${JSON.stringify(change.name)}\n`);
            break;
          case 'pack-untrusted':
            process.stdout.write(`PACK UNTRUSTED ${JSON.stringify(change.name)}\n`);
            break;
        }
      }
      return EXIT.findings;
    }
    if (parsed.command === 'diff') {
      const result = await diffLockfilesAtPaths(parsed.before, parsed.after);
      process.stdout.write(renderLockDiff(result));
      return result.same ? EXIT.ok : EXIT.findings;
    }
    if (parsed.command === 'trust') {
      const result = await trustLock(process.cwd(), parsed.target);
      if (result.paths.length === 0) {
        process.stdout.write('no unsigned entries to review\n');
      } else {
        for (const path of result.paths) {
          process.stdout.write(
            `reviewed ${JSON.stringify(path)} by ${JSON.stringify(result.reviewedBy)} at ${result.reviewedAt}\n`,
          );
        }
      }
      return EXIT.ok;
    }
    if (parsed.command === 'hooks') {
      const cliEntry = process.argv[1];
      if (cliEntry === undefined) throw new Error('unable to resolve the AgentSeal CLI entry point');
      const result = await installPostCheckoutHook(process.cwd(), process.execPath, cliEntry);
      process.stdout.write(
        `${result.changed ? 'installed' : 'already installed'} advisory post-checkout hook at ${result.path}\n`,
      );
      return EXIT.ok;
    }

    const startedAt = new Date();
    const root = await resolveRoot(parsed.root ?? (await defaultRoot()));
    const config = await loadConfig(root);
    const options = resolveScanOptions(parsed, config);
    const baseline =
      parsed.baseline === undefined ? undefined : await loadBaseline(parsed.baseline);
    const rulePack = await loadRulePacks(parsed);
    const inventory = await discover({
      root,
      include: options.include,
      exclude: options.exclude,
      ...(parsed.providers.length > 0 ? { providers: parsed.providers } : {}),
      maxFiles: options.maxFiles,
      ...(options.maxDepth !== undefined ? { maxDepth: options.maxDepth } : {}),
      maxFileBytes: options.maxFileBytes,
    });

    const evaluation = evaluateInventory(inventory, {
      rules: rulePack.rules,
      ignore: config.ignore,
      ...(baseline !== undefined ? { baseline } : {}),
      configPath: 'agentseal.config.json',
    });
    const hints = await detectProviders(inventory.root);
    const report = buildReport({
      inventory,
      evaluation,
      providerHints: hints,
      tool: { name: TOOL_NAME, version: VERSION },
      startedAt,
      durationMs: Date.now() - startedAt.getTime(),
    });

    process.stdout.write(
      options.json
        ? `${JSON.stringify(toJsonReport(report), null, 2)}\n`
        : renderHuman(report, { quiet: options.quiet }),
    );

    return failsAt(evaluation.findings, options.failOn) ? EXIT.findings : EXIT.ok;
  } catch (error) {
    if (parsed.command === 'verify' && parsed.ci) {
      const exitCode = exitCodeFor(error);
      const code =
        error instanceof UsageError || error instanceof EnvironmentError
          ? error.code
          : 'INTERNAL_ERROR';
      const message = error instanceof Error ? error.message : String(error);
      process.stdout.write(renderVerifyCiErrorJson({ code, message, exitCode: exitCode as 2 | 3 }));
      return exitCode;
    }
    if (error instanceof RuleError) {
      process.stderr.write(`${error.toString()}\n`);
      return EXIT.usage;
    }
    process.stderr.write(`${describeError(error)}\n`);
    return exitCodeFor(error);
  }
}

async function loadRulePacks(parsed: Extract<ParsedArgs, { command: 'scan' }>): Promise<RulePack> {
  const packs: RulePack[] = [];
  if (parsed.builtinRules) packs.push(await loadBuiltinRules());
  for (const dir of parsed.rulesDirs) packs.push(await loadRulesFromDir(dir));

  if (packs.length === 0) {
    throw new UsageError('NO_RULES', '--no-builtin leaves no rule pack to evaluate');
  }
  return mergeRulePacks(packs);
}

/**
 * With no explicit root, only scan the cwd when it looks like an agent
 * project. Scanning a bare directory by accident is how a CLI becomes slow
 * and noisy in CI.
 */
async function defaultRoot(): Promise<string> {
  const cwd = process.cwd();
  const hints = await detectProviders(cwd);
  if (hints.length === 0) {
    throw new UsageError(
      'NO_ROOT',
      'no root given and no agent configuration found in the current directory',
      { cwd },
    );
  }
  return cwd;
}

const code = await main(process.argv.slice(2));
process.exitCode = code;
