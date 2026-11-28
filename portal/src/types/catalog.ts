// Shapes of the generated catalog (public/catalog.json). Produced at build time by
// tools/Export-PortalCatalog.ps1 (raw script metadata) and scripts/build-catalog.ts (merge).
// Everything optional is optional because the repository may not document it; the UI shows
// "Not documented" rather than a guess.

export type Platform = 'Windows' | 'macOS' | 'Linux';
export type Language = 'powershell' | 'bash';
export type RiskLevel = 'Read-Only' | 'Safe' | 'Elevated' | 'Destructive';
export type ParamKind = 'switch' | 'bool' | 'int' | 'string' | 'array' | 'path';
export type ValidationLevel = 'run' | 'ci' | 'mocked' | 'stubbed' | 'not-run' | 'none';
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
}

export interface ValidationCell {
  level: ValidationLevel;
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
  constraints: ToolConstraint[];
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
  reviewed: boolean;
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

export interface Catalog {
  schemaVersion: 1;
  product: string;
  repository: { url: string; owner: string; name: string; commit: string | null; branch: string };
  generatedAt: string;
  tools: Tool[];
  domains: { id: string; label: string; count: number; description?: string }[];
  symptoms: Symptom[];
  quickAccess: string[];
  runbooks: Runbook[];
  recentChanges: CommitInfo[];
  releases: ReleaseInfo[];
  releaseNote: string;
  handTests: { title: string; anchor: string }[];
  validationSource: { file: string; updated?: string };
  warnings: CatalogWarning[];
}
