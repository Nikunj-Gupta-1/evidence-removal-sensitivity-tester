export type VerdictType =
  | 'AFFECTED_CONFIRMED'
  | 'NOT_AFFECTED_CONFIRMED'
  | 'INSUFFICIENT_EVIDENCE'
  | 'CONFLICTING_EVIDENCE';

export interface EvidenceItem {
  id: string;
  fact_type: string;
  source_category?: string;
  text: string;
}

export interface ManifestLocation {
  file_path: string;
  relative_path: string;
  line: number;
  col_start: number;
  col_end: number;
  raw_line: string;
  version: string;
  is_lockfile: boolean;
}

export interface CodeLocation {
  file: string;
  line: number;
  symbol: string;
  snippet: string;
}

export interface ReachabilityResult {
  package: string;
  status: 'REACHABLE_DIRECT' | 'DECLARED_ONLY' | 'NO_SOURCE_SCANNED';
  imported_modules: string[];
  call_sites: CodeLocation[];
}

export interface PatchAction {
  action_type: 'UPGRADE_PIN' | 'PIN_UNPINNED' | 'RESOLVE_CONFLICT' | 'NONE';
  title: string;
  file_path: string;
  relative_path: string;
  line: number;
  old_line: string;
  new_line: string;
  target_version: string;
  semver_bump: 'PATCH' | 'MINOR' | 'MAJOR' | 'PIN' | 'ALIGN';
  breaking_risk: 'LOW' | 'MEDIUM' | 'HIGH';
  unified_diff: string;
}

export interface AblationProbeResult {
  full_verdict: VerdictType;
  ablated_verdict: VerdictType;
  removed_fact: string;
  passed_sensitivity_check: boolean;
  warning?: string | null;
}

export interface FindingTriageReport {
  case_id: string;
  ecosystem: string;
  package: string;
  advisory_id: string;
  affected_range: string;
  fixed_version: string;
  severity: string;
  sources: string[];
  installed_versions: string[];
  scenario_type: string;
  evidence_items: EvidenceItem[];
  raw_llm_verdict: VerdictType;
  final_verdict: VerdictType;
  gate_intervened: boolean;
  gate_action: string;
  cited_evidence_ids: string[];
  missing_required_facts: string[];
  decision_summary: string;
  ablation_probe?: AblationProbeResult | null;
  locations: ManifestLocation[];
  reachability?: ReachabilityResult | null;
  patch_action?: PatchAction | null;
  live_model_used: boolean;
  latency_ms: number;
}

export interface BenchmarkSummaryRow {
  setup_id: string;
  label: string;
  axis: string;
  provider: string;
  FEA: number;
  UPR_baseline: number;
  UPR_gated: number;
  CRR_baseline: number;
  CRR_gated: number;
  NDS: number;
  DCR: number;
  CDR: number;
}
