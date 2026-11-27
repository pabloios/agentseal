import type { ArtifactKind, ProviderId, Surface } from '../types.js';

/**
 * Discovery is a manifest, not a glob.
 *
 * `precedence` is reported, never applied: AgentSeal does not synthesize an
 * "effective" configuration, because a wrong merge assumption produces false
 * negatives — the only failure mode that makes a security scanner worthless.
 */
export interface SurfaceSpec {
  readonly glob: string;
  readonly kind: ArtifactKind;
  readonly surface: Surface;
  readonly layer: 'base' | 'local' | 'project' | 'user' | 'unknown';
  readonly precedence: number;
  readonly parse: 'text' | 'json' | 'yaml' | 'none';
  readonly provider: ProviderId;
}

export interface ProviderManifest {
  readonly id: ProviderId;
  /** Literal relative paths whose presence means "this repo uses this agent". */
  readonly markers: readonly string[];
  readonly surfaces: readonly SurfaceSpec[];
}

function s(
  provider: ProviderId,
  glob: string,
  kind: ArtifactKind,
  surface: Surface,
  layer: SurfaceSpec['layer'] = 'project',
  precedence = 10,
  parse: SurfaceSpec['parse'] = 'text',
): SurfaceSpec {
  return { glob, kind, surface, layer, precedence, parse, provider };
}

export const PROVIDERS: readonly ProviderManifest[] = [
  {
    id: 'claude-code',
    markers: ['CLAUDE.md', '.claude', '.mcp.json'],
    surfaces: [
      s('claude-code', 'CLAUDE.md', 'context', 'context', 'base', 10),
      s('claude-code', 'CLAUDE.local.md', 'context', 'context', 'local', 20),
      s('claude-code', '.claude/CLAUDE.md', 'context', 'context', 'base', 10),
      s('claude-code', '.claude/settings.json', 'hook-config', 'hooks', 'project', 10, 'json'),
      s('claude-code', '.claude/settings.local.json', 'hook-config', 'hooks', 'local', 20, 'json'),
      s('claude-code', '.claude/hooks/**', 'hook-script', 'hooks', 'project', 10, 'none'),
      s('claude-code', '.claude/skills/*/SKILL.md', 'skill', 'skill', 'project', 10),
      s('claude-code', '.claude/skills/*/*/SKILL.md', 'skill', 'skill', 'project', 10),
      s('claude-code', '.claude/agents/**', 'context', 'context', 'project', 10),
      s('claude-code', '.claude/commands/**', 'context', 'context', 'project', 10),
      s('claude-code', '.mcp.json', 'mcp', 'mcp', 'project', 10, 'json'),
    ],
  },
  {
    id: 'cursor',
    markers: ['.cursorrules', '.cursor'],
    surfaces: [
      s('cursor', '.cursorrules', 'context', 'context', 'base', 10),
      s('cursor', '.cursor/rules/**/*.mdc', 'rule', 'context', 'project', 10),
      s('cursor', '.cursor/mcp.json', 'mcp', 'mcp', 'project', 10, 'json'),
    ],
  },
  {
    id: 'gemini',
    markers: ['GEMINI.md', '.gemini'],
    surfaces: [
      s('gemini', 'GEMINI.md', 'context', 'context', 'base', 10),
      s('gemini', '.gemini/settings.json', 'hook-config', 'hooks', 'project', 20, 'json'),
      s('gemini', '.gemini/**', 'context', 'context', 'project', 5),
    ],
  },
  {
    id: 'codex',
    markers: ['codex.md', '.codex'],
    surfaces: [
      s('codex', 'codex.md', 'context', 'context', 'base', 10),
      s('codex', '.codex/**', 'context', 'context', 'project', 5),
    ],
  },
  {
    id: 'copilot',
    markers: ['.github/copilot-instructions.md', '.github/instructions'],
    surfaces: [
      s('copilot', '.github/copilot-instructions.md', 'context', 'context', 'base', 10),
      s('copilot', '.github/instructions/**/*.instructions.md', 'context', 'context', 'project', 10),
      s('copilot', '.github/prompts/**', 'context', 'context', 'project', 5),
    ],
  },
  {
    id: 'windsurf',
    markers: ['.windsurfrules', '.windsurf'],
    surfaces: [
      s('windsurf', '.windsurfrules', 'context', 'context', 'base', 10),
      s('windsurf', '.windsurf/rules/**', 'rule', 'context', 'project', 10),
    ],
  },
  {
    id: 'continue',
    markers: ['.continuerules', '.continue'],
    surfaces: [
      s('continue', '.continuerules', 'context', 'context', 'base', 10),
      s('continue', '.continue/config.json', 'mcp', 'mcp', 'project', 20, 'json'),
      s('continue', '.continue/**', 'context', 'context', 'project', 5),
    ],
  },
  {
    id: 'roo',
    markers: ['.roo', '.roorules'],
    surfaces: [
      s('roo', '.roorules', 'context', 'context', 'base', 10),
      s('roo', '.roo/rules/**', 'rule', 'context', 'project', 10),
    ],
  },
  {
    id: 'amazon-q',
    markers: ['.amazonq'],
    surfaces: [
      s('amazon-q', '.amazonq/rules/**', 'rule', 'context', 'project', 10),
      s('amazon-q', '.amazonq/**', 'context', 'context', 'project', 5),
    ],
  },
  {
    id: 'antigravity',
    markers: ['.agent'],
    surfaces: [s('antigravity', '.agent/**', 'context', 'context', 'project', 5)],
  },
  {
    // AGENTS.md is shared by several tools: discover it once, as `shared`.
    // Duplicating it per provider would inflate findings and wreck the
    // false-positive budget.
    id: 'shared',
    markers: ['AGENTS.md', 'agentseal.config.json'],
    surfaces: [
      s('shared', 'AGENTS.md', 'context', 'context', 'base', 10),
      s('shared', 'agentseal.config.json', 'unknown', 'context', 'project', 10, 'json'),
    ],
  },
];

export function specsFor(providers?: readonly ProviderId[]): readonly SurfaceSpec[] {
  if (providers === undefined) {
    return PROVIDERS.flatMap((p) => p.surfaces);
  }
  const wanted = new Set<ProviderId>([...providers, 'shared']);
  return PROVIDERS.filter((p) => wanted.has(p.id)).flatMap((p) => p.surfaces);
}
