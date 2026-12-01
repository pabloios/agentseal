export * from './types.js';
export * from './errors.js';
export { sha256Hex, sha256Text, normalizeForDigest } from './digest/sha256.js';
export { decode, detectLineEndings, type DecodedText } from './text/encoding.js';
export {
  classifyCodePoint,
  classifyUnicode,
  escapeInvisibles,
  nameForCodePoint,
  type ClassifyOptions,
  type UnicodeClassification,
} from './text/unicode.js';
export {
  PROVIDERS,
  specsFor,
  type ProviderManifest,
  type SurfaceSpec,
} from './inventory/manifests.js';
export { walk, isInside, type WalkOptions, type WalkResult, type WalkedFile } from './inventory/walk.js';
export {
  discover,
  detectProviders,
  createArtifactPathMatcher,
  resolveRoot,
  type DiscoverOptions,
  type UnicodeFact,
} from './inventory/discover.js';
export {
  compilePredicate,
  compileRule,
  parseRule,
  parseStringMatch,
  RuleError,
  usedContexts,
  type CompiledPredicate,
  type CompiledRule,
  type JsonPrimitive,
  type StringMatcher,
} from './rules/compile.js';
export {
  evaluateRule,
  excerptAt,
  factsFor,
  type EvaluateOptions,
} from './rules/evaluate.js';
export { buildFinding, compareFindings, fingerprintFor } from './rules/findings.js';
export {
  builtinRulesDir,
  loadBuiltinRules,
  loadRulesFromDir,
  mergeRulePacks,
  type LoadRulesOptions,
  type RulePack,
} from './rules/load.js';
export {
  buildReport,
  evaluateInventory,
  failsAt,
  type BuildReportOptions,
  type EvaluateInventoryOptions,
  type EvaluateInventoryResult,
  type SkippedRule,
} from './rules/scan.js';
export { DEFAULT_CONFIG, loadConfig } from './config/load.js';
export { loadBaseline } from './config/baseline.js';
export {
  buildLockfile,
  diffLockfiles,
  loadLockfile,
  type BuildLockfileOptions,
} from './lockfile.js';
export {
  parsePackSignatureSidecar,
  parsePackTrustPolicy,
  verifyEd25519,
  type Ed25519TrustKey,
  type PackSignature,
  type PackSignatureRecord,
  type PackSignatureSidecar,
  type PackTrustPolicy,
  type SigstoreTrustRule,
} from './lockfile/pack-signatures.js';
export {
  loadPackSignatureFiles,
  readPackBlob,
  readPackBundle,
  type PackSignatureFiles,
} from './lockfile/pack-signature-files.js';
