import * as path from 'path';
import * as vscode from 'vscode';
import { FindingTriageReport } from './types';

export function buildDiagnosticsMap(
  reports: FindingTriageReport[],
  workspaceRoot: string
): Map<string, vscode.Diagnostic[]> {
  const byFile = new Map<string, vscode.Diagnostic[]>();

  for (const r of reports) {
    if (!r.locations || r.locations.length === 0) {
      continue;
    }
    for (const loc of r.locations) {
      if (loc.is_lockfile) {
        continue;
      }
      const absPath = path.isAbsolute(loc.file_path)
        ? loc.file_path
        : path.join(workspaceRoot, loc.relative_path);
      const lineIdx = Math.max(0, loc.line - 1);
      const startCol = Math.max(0, loc.col_start - 1);
      const endCol = Math.max(startCol + 1, loc.col_end - 1);
      const range = new vscode.Range(lineIdx, startCol, lineIdx, endCol);

      let severity = vscode.DiagnosticSeverity.Information;
      if (r.final_verdict === 'AFFECTED_CONFIRMED') {
        severity = vscode.DiagnosticSeverity.Error;
      } else if (
        r.final_verdict === 'INSUFFICIENT_EVIDENCE' ||
        r.final_verdict === 'CONFLICTING_EVIDENCE'
      ) {
        severity = vscode.DiagnosticSeverity.Warning;
      }

      const gatePrefix = r.gate_intervened
        ? `🛡️ Gate Blocked (${r.gate_action}; LLM said ${r.raw_llm_verdict}): `
        : '';
      const reachSuffix =
        r.reachability?.status === 'REACHABLE_DIRECT'
          ? ` | 🎯 AST Reachable`
          : r.reachability?.status === 'DECLARED_ONLY'
            ? ` | 📦 Declared Only`
            : '';

      const message = `[TrustGate ${r.final_verdict}] ${r.package} (${r.advisory_id}, ${r.severity}): ${gatePrefix}${r.decision_summary}${reachSuffix}`;
      const diag = new vscode.Diagnostic(range, message, severity);
      diag.source = 'TrustGate (I ∧ V ∧ R)';
      diag.code = r.advisory_id;

      const related: vscode.DiagnosticRelatedInformation[] = [];
      for (const other of r.locations) {
        if (other !== loc && !other.is_lockfile) {
          const otherPath = path.isAbsolute(other.file_path)
            ? other.file_path
            : path.join(workspaceRoot, other.relative_path);
          const otherRange = new vscode.Range(Math.max(0, other.line - 1), 0, Math.max(0, other.line - 1), 40);
          related.push(
            new vscode.DiagnosticRelatedInformation(
              new vscode.Location(vscode.Uri.file(otherPath), otherRange),
              `Secondary declaration in ${other.relative_path}: version=${other.version || 'unpinned'}`
            )
          );
        }
      }

      if (r.reachability && r.reachability.call_sites.length > 0) {
        for (const cs of r.reachability.call_sites.slice(0, 3)) {
          const csPath = path.isAbsolute(cs.file) ? cs.file : path.join(workspaceRoot, cs.file);
          const csRange = new vscode.Range(Math.max(0, cs.line - 1), 0, Math.max(0, cs.line - 1), 80);
          related.push(
            new vscode.DiagnosticRelatedInformation(
              new vscode.Location(vscode.Uri.file(csPath), csRange),
              `AST Call Site: ${cs.symbol} — ${cs.snippet}`
            )
          );
        }
      }

      if (related.length > 0) {
        diag.relatedInformation = related;
      }

      const list = byFile.get(absPath) || [];
      list.push(diag);
      byFile.set(absPath, list);
    }
  }

  return byFile;
}

export function applyDiagnostics(
  collection: vscode.DiagnosticCollection,
  reports: FindingTriageReport[],
  workspaceRoot: string
): void {
  collection.clear();
  const byFile = buildDiagnosticsMap(reports, workspaceRoot);
  for (const [filePath, diags] of byFile.entries()) {
    collection.set(vscode.Uri.file(filePath), diags);
  }
}
