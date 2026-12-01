// Shapes of the generated catalog (public/catalog.json). Produced at build time by
// tools/Export-PortalCatalog.ps1 (raw script metadata) and scripts/build-catalog.ts (merge).
// Everything optional is optional because the repository may not document it; the UI shows
// "Not documented" rather than a guess.

export type Platform = 'Windows' | 'macOS' | 'Linux';
export type Language = 'powershell' | 'bash';
export type RiskLevel = 'Read-Only' | 'Safe' | 'Elevated' | 'Destructive';
export type ParamKind = 'switch' | 'bool' | 'int' | 'string' | 'array' | 'path';
export type ValidationLevel = 'run' | 'ci' | 'mocked' | 'stubbed' | 'not-run' | 'none';
/** How a recorded run went, separate from how it was run (ValidationLevel). */
export type ValidationOutcome = 'passed' | 'failed' | 'skipped' | 'untested' | 'simulated' | 'not-applicable';

export type DeliveryMethodId = 'command' | 'paste' | 'raw-paste' | 'download' | 'package' | 'rmm' | 'remote-shell';
export type DeliveryStatus = 'supported' | 'conditional' | 'pending' | 'unsupported' | 'not-applicable';

export interface DeliveryMethod {
  id: DeliveryMethodId;
  status: DeliveryStatus;
  summary: string;
  /** why: each reason names its evidence (code fact, README sentence, test) */
  reasons: string[];
}

export interface VersionEntry {
  version: string;
  date: string;
  commit: string;
  subject: string;
}

export interface ReleaseMembership {
  tag: string;
  /** script version in that release, from the header at the tag */
  version?: string;
}

export type Elevation = 'none' | 'recommended' | 'required' | 'cloud-role' | 'user' | 'unknown';

export interface DefaultValue {
  value: unknown;
  text: string;
  /** false when the default is an expression (e.g. Join-Path ...) shown as text only */
  static: boolean;
}

export interface ScriptParameter {
  name: string;
  /** exactly as typed on the command line: -Days or --days */
  flag: string;
  kind: ParamKind;
  /** PowerShell type or bash argument name (N, DIR, LIST...) */
  type?: string | null;
  /** bash: the argument name in the help text (N, DIR, LIST...) */
  argName?: string | null;
  default?: DefaultValue | null;
  /** mandatory in every parameter set */
  mandatory: boolean;
  /** parameter sets in which it is mandatory / optional (PowerShell only) */
  mandatoryIn: string[];
  optionalIn: string[];
  validateSet?: string[] | null;
  pattern?: string | null;
  notEmpty?: boolean;
  aliases?: string[];
  range?: { min: number; max: number } | null;
  /** names (without dashes) that cannot be given together with this one */
  excludes: string[];
  /** names (without dashes) this one needs ('rmm' = RMM mode) */
  requires?: string[];
  help?: string | null;
  /** ast = read by PowerShell's parser; help-text = parsed from the bash header */
  source: 'ast' | 'help-text';
  /** set by the build from supplement.yml: what traffic this option sends */
  sendsTraffic?: string;
  /** not offered by the command builder until its invocation form is verified */
  builderRestricted?: string;
}

export interface ScriptVariant {
  path: string;
  fileName: string;
  language: Language;
  platforms: Platform[];
  /** how to start it on each platform, e.g. Windows PowerShell 5.1 / pwsh 7 / bash 3.2+ */
  shells: Partial<Record<Platform, string>>;
  scriptName: string;
  version?: string;
  riskLevel?: RiskLevel;
  synopsis?: string;
  description?: string;
  notes: Record<string, string>;
  examples: string[];
  usage?: string | null;
  parameters: ScriptParameter[];
  parameterSets: string[];
  defaultParameterSet?: string | null;
  supportsWhatIf: boolean;
  supportsRmm: boolean;
  supportsForce: boolean;
  requiresVersion?: string | null;
  lineCount: number;
  generatedRegion?: { startLine: number; endLine: number } | null;
  sha256: string;
  bytes: number;
  /** path under the deployed site (files/...) */
  downloadPath: string;
  lastModified?: string;
  lastCommit?: string;
  dataFiles: string[];
  tests: string[];
  outputTables: string[];
  /** delivery methods per platform this script runs on */
  delivery: Partial<Record<Platform, DeliveryMethod[]>>;
  /** per-tool package for each platform (zip under the site), with its SHA-256 */
  packages: Partial<Record<Platform, { path: string; sha256: string; bytes: number; files: string[] }>>;
  /** release tags that contain this script (release membership, separate from validation) */
  releases: ReleaseMembership[];
  /** each version of the Version header and the commit where it first appeared, oldest first (git, current path only) */
  versionHistory: VersionEntry[];
  /** dry-run support per platform; absent when the script has no dry-run switch */
  dryRun: Partial<Record<Platform, DryRun>>;
}

/** Dry-run (-WhatIf / --what-if) support of one script on one platform, and its evidence. */
export interface DryRun {
  flag: string;
  /** true only when the validation record shows a passing run with the dry-run flag */
  verified: boolean;
  evidence: string;
}

// ---------------------------------------------------------------------------------------------
// Operational approval (docs/operations/approvals.yml): separate from validation and releases.

export type ApprovalState = 'pilot' | 'production' | 'revoked';
/** interactive-user | interactive-admin | system | rmm:<rmm platform id> */
export type ApprovalContext = string;

export interface ApprovalGrant {
  platform: Platform;
  context: ApprovalContext;
  state: ApprovalState;
  version: string;
  sha256: string;
  script: string;
  approvedBy: string;
  approvedOn: string;
  organizationalApproval?: { reference: string; approvedBy: string; date: string };
  conditions?: string;
  revocation?: { date: string; by: string; reason: string };
}

export interface ToolApproval {
  /** production > pilot > revoked > none, over the grants that apply to the current scripts */
  summary: ApprovalState | 'none';
  /** grants that apply to the current script version and digest (after revocations) */
  grants: ApprovalGrant[];
  /** approvals recorded for other versions or digests: they do not apply */
  outdated: { platform: Platform; version: string; state: ApprovalState; reason: string }[];
}

export interface RmmPlatform {
  id: string;
  name: string;
  /** unconfirmed until the organization confirms it is in use (and its version) */
  status: 'unconfirmed' | 'confirmed' | 'retired';
  version?: string | null;
  /** measured limits of the product's script editor / console; null until measured */
  limits: { scriptChars: number | null; outputChars: number | null; timeoutSeconds: number | null };
  /** recorded acceptance-test findings only; empty until tests are run */
  findings: { tool: string; platform: Platform; result: 'passed' | 'failed' | 'limited'; note: string; testedOn: string }[];
}

/** Endpoint security products the acceptance tests run against (no exclusions are ever added). */
export interface EndpointSecurityProduct {
  id: string;
  name: string;
  status: 'unconfirmed' | 'confirmed' | 'retired';
  version?: string | null;
  /** recorded results per delivery method; empty until tested */
  findings: { method: string; platform: Platform; result: 'passed' | 'blocked' | 'alerted'; note: string; testedOn: string }[];
}

export interface ValidationCell {
  level: ValidationLevel;
  outcome: ValidationOutcome;
  /** the limiting part of the record, e.g. "--what-if and refusal only" */
  qualifier?: string;
  /** the cell as written in final-summary.md */
  text: string;
  tested?: string;
}

export interface Tool {
  id: string;
  displayName: string;
  title?: string;
  purpose?: string;
  useCase?: string;
  scope?: string;
  domain: string;
  domainLabel: string;
  function: string;
  functionLabel: string;
  category?: string;
  riskLevel?: RiskLevel;
  riskText?: string;
  changesSystem: boolean;
  platforms: Platform[];
  languages: Language[];
  variants: ScriptVariant[];
  privileges?: string;
  elevation: Elevation;
  dependencies?: string;
  limitations?: string;
  validation: Partial<Record<Platform, ValidationCell>>;
  validationDate?: string;
  networkTraffic: { option: string | null; sends: string }[];
  /** where it is meant to run: on the computer being supported, or the technician's own */
  runOn: 'endpoint' | 'technician' | 'either';
  constraints: ToolConstraint[];
  /** operational approval for customer environments (docs/operations/approvals.yml) */
  approval: ToolApproval;
  tags: string[];
  lastModified?: string;
  /** fields the repository does not document for this tool */
  missing: string[];
}

export interface ToolConstraint {
  kind: 'excludes' | 'requires' | 'note';
  params: string[];
  text: string;
  source: string;
}

export interface Symptom {
  id: string;
  title: string;
  keywords: string[];
  summary: string;
  steps: { tool: string; why: string; options?: string }[];
  notCovered?: string;
  /** false = draft: written for the portal, not reviewed by a maintainer */
  reviewed: boolean;
  reviewedBy?: string;
  reviewedOn?: string;
  /** optional Markdown: decision points and escalation */
  body: string;
  /** docs/workflows/<id>.md */
  source: string;
}

export interface Runbook {
  id: string;
  title: string;
  markdown: string;
  source: string;
  tools: string[];
}

export interface CommitInfo {
  hash: string;
  date: string;
  subject: string;
  tools: string[];
}

export interface ReleaseInfo {
  tag: string;
  date: string;
  commit: string;
  isGitHubRelease: boolean;
  url: string;
  notes?: string;
  assets: { name: string; url: string; size?: number }[];
}

export interface CatalogWarning {
  file: string;
  message: string;
}

/** Identity of one build: shown in the UI and carried by every paste block and download. */
export interface ReleaseIdentity {
  /** YYYY.MM.DD-<short commit> (commit date); "-dev" when built from uncommitted changes */
  id: string;
  commit: string | null;
  dirty: boolean;
  /** signed release manifest verified (ADR-25). False for every build until signing exists. */
  signed: boolean;
}

export interface Catalog {
  schemaVersion: 1;
  product: string;
  release: ReleaseIdentity;
  /** every published file (scripts, data files, packages) with its SHA-256; downloads are checked against it */
  files: Record<string, { sha256: string; bytes: number }>;
  repository: { url: string; owner: string; name: string; commit: string | null; branch: string };
  generatedAt: string;
  tools: Tool[];
  domains: { id: string; label: string; count: number; description?: string }[];
  symptoms: Symptom[];
  /** whether this build includes draft workflows (AH_INCLUDE_DRAFTS=1), and how many it left out */
  workflowPolicy: { draftsIncluded: boolean; draftsExcluded: number; total: number };
  quickAccess: string[];
  runbooks: Runbook[];
  recentChanges: CommitInfo[];
  releases: ReleaseInfo[];
  releaseNote: string;
  handTests: { title: string; anchor: string }[];
  validationSource: { file: string; updated?: string };
  warnings: CatalogWarning[];
  approvalsSource: { file: string; maintainers: number; entries: number };
  /** RMM platforms the acceptance tests cover; findings are recorded results only */
  rmmPlatforms: RmmPlatform[];
  /** endpoint security products for acceptance testing; findings are recorded results only */
  endpointSecurity: EndpointSecurityProduct[];
  /** superseded scripts kept in _archive/ (never published or offered) */
  archived: { file: string; archived: string; reason: string; replacedBy: string }[];
}
