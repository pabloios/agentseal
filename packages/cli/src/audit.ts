import {
  UsageError,
  compareFindings,
  discover,
  failsAt,
  loadConfig,
  resolveRoot,
  type Artifact,
  type Finding,
  type RegistryName,
} from '@lockagent/core';
import type { AuditArgs } from './args.js';
import {
  extractMcpPackages,
  extractPackages,
  isNewPackage,
  lookupPackage,
  missingPackageFinding,
  newPackageFinding,
  type PackageLookup,
} from './packages.js';
import { reviewArtifact, type Backend } from './semantic.js';

const MAX_LOOKUPS = 50;
const REVIEWED_KINDS = new Set(['context', 'skill', 'rule', 'hook-script']);
const DEFAULT_OLLAMA = 'http://127.0.0.1:11434';

export interface AuditResult {
  readonly findings: readonly Finding[];
  /** What was asked for and not covered, so silence is never read as clean. */
  readonly notes: readonly string[];
  readonly failed: boolean;
}

export async function runAudit(args: AuditArgs): Promise<AuditResult> {
  // The backend comes only from flags: a scanned repository must not choose
  // where its contents, or your API key, are sent.
  const backend = args.semantic ? backendFrom(args) : null;
  const root = await resolveRoot(args.root ?? process.cwd());
  const config = await loadConfig(root);
  const inventory = await discover({
    root,
    include: config.artifacts.include,
    exclude: config.artifacts.exclude,
    maxFiles: config.artifacts.maxFiles,
    maxFileBytes: config.artifacts.maxFileBytes,
  });
  const readable = inventory.artifacts.flatMap((artifact) => {
    const content = inventory.texts.get(artifact.path);
    return typeof content === 'string' ? [{ artifact, content }] : [];
  });

  const findings: Finding[] = [];
  const notes: string[] = [];
  if (args.packages) await auditPackages(readable, findings, notes);
  if (backend !== null) {
    const targets = readable.filter(({ artifact }) => REVIEWED_KINDS.has(artifact.kind));
    for (const { artifact, content } of targets.slice(0, args.maxArtifacts)) {
      findings.push(...(await reviewArtifact(backend, artifact, content)));
    }
    if (targets.length > args.maxArtifacts) {
      notes.push(`${targets.length - args.maxArtifacts} artifact(s) not reviewed by the model (--max-artifacts)`);
    }
  }
  findings.sort(compareFindings);
  return {
    findings,
    notes,
    failed: args.failOn !== undefined && failsAt(findings, args.failOn),
  };
}

async function auditPackages(
  files: readonly { artifact: Artifact; content: string }[],
  findings: Finding[],
  notes: string[],
): Promise<void> {
  const seen = new Map<string, PackageLookup>();
  let skipped = 0;
  for (const { artifact, content } of files) {
    const mentions = artifact.kind === 'mcp'
      ? [...extractPackages(content), ...extractMcpPackages(content)]
      : extractPackages(content);
    for (const mention of mentions) {
      const key: `${RegistryName}:${string}` = `${mention.registry}:${mention.name}`;
      let lookup = seen.get(key);
      if (lookup === undefined) {
        if (seen.size >= MAX_LOOKUPS) {
          skipped += 1;
          continue;
        }
        lookup = await lookupPackage(mention.registry, mention.name);
        seen.set(key, lookup);
      }
      if (lookup.status === 'missing') findings.push(missingPackageFinding(artifact, mention));
      if (lookup.createdAt !== undefined && isNewPackage(lookup)) {
        findings.push(newPackageFinding(artifact, mention, lookup.createdAt));
      }
    }
  }
  const unknown = [...seen.values()].filter((lookup) => lookup.status === 'unknown').length;
  if (unknown > 0) notes.push(`${unknown} package(s) could not be checked`);
  if (skipped > 0) notes.push(`${skipped} package mention(s) over the ${MAX_LOOKUPS} lookup limit`);
}

function backendFrom(args: AuditArgs): Backend {
  const baseUrl = args.baseUrl ?? (args.backend === 'ollama' ? DEFAULT_OLLAMA : undefined);
  if (baseUrl === undefined || args.model === undefined) {
    throw new UsageError('MISSING_ARGUMENT', '--semantic requires --model, and --base-url unless the backend is ollama');
  }
  return { kind: args.backend, baseUrl, model: args.model, apiKey: process.env['LOCKAGENT_API_KEY'] };
}

export function renderAudit(result: AuditResult): string {
  const lines = result.findings.map(
    (finding) =>
      `${finding.severity.toUpperCase().padEnd(9)} ${finding.ruleId}  ${JSON.stringify(finding.artifact.path)}  ${finding.message}` +
      finding.evidence.map((e) => (e.type === 'text' ? `\n          line ${e.line}: ${JSON.stringify(e.excerpt)}` : '')).join(''),
  );
  if (lines.length === 0) lines.push('no findings');
  lines.push(...result.notes.map((note) => `warning: ${note}`));
  return `${lines.join('\n')}\n`;
}
