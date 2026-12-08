"use strict";
var __createBinding = (this && this.__createBinding) || (Object.create ? (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    var desc = Object.getOwnPropertyDescriptor(m, k);
    if (!desc || ("get" in desc ? !m.__esModule : desc.writable || desc.configurable)) {
      desc = { enumerable: true, get: function() { return m[k]; } };
    }
    Object.defineProperty(o, k2, desc);
}) : (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    o[k2] = m[k];
}));
var __setModuleDefault = (this && this.__setModuleDefault) || (Object.create ? (function(o, v) {
    Object.defineProperty(o, "default", { enumerable: true, value: v });
}) : function(o, v) {
    o["default"] = v;
});
var __importStar = (this && this.__importStar) || (function () {
    var ownKeys = function(o) {
        ownKeys = Object.getOwnPropertyNames || function (o) {
            var ar = [];
            for (var k in o) if (Object.prototype.hasOwnProperty.call(o, k)) ar[ar.length] = k;
            return ar;
        };
        return ownKeys(o);
    };
    return function (mod) {
        if (mod && mod.__esModule) return mod;
        var result = {};
        if (mod != null) for (var k = ownKeys(mod), i = 0; i < k.length; i++) if (k[i] !== "default") __createBinding(result, mod, k[i]);
        __setModuleDefault(result, mod);
        return result;
    };
})();
Object.defineProperty(exports, "__esModule", { value: true });
exports.buildDiagnosticsMap = buildDiagnosticsMap;
exports.applyDiagnostics = applyDiagnostics;
const path = __importStar(require("path"));
const vscode = __importStar(require("vscode"));
function buildDiagnosticsMap(reports, workspaceRoot) {
    const byFile = new Map();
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
            }
            else if (r.final_verdict === 'INSUFFICIENT_EVIDENCE' ||
                r.final_verdict === 'CONFLICTING_EVIDENCE') {
                severity = vscode.DiagnosticSeverity.Warning;
            }
            const gatePrefix = r.gate_intervened
                ? `🛡️ Gate Blocked (${r.gate_action}; LLM said ${r.raw_llm_verdict}): `
                : '';
            const reachSuffix = r.reachability?.status === 'REACHABLE_DIRECT'
                ? ` | 🎯 AST Reachable`
                : r.reachability?.status === 'DECLARED_ONLY'
                    ? ` | 📦 Declared Only`
                    : '';
            const message = `[TrustGate ${r.final_verdict}] ${r.package} (${r.advisory_id}, ${r.severity}): ${gatePrefix}${r.decision_summary}${reachSuffix}`;
            const diag = new vscode.Diagnostic(range, message, severity);
            diag.source = 'TrustGate (I ∧ V ∧ R)';
            diag.code = r.advisory_id;
            const related = [];
            for (const other of r.locations) {
                if (other !== loc && !other.is_lockfile) {
                    const otherPath = path.isAbsolute(other.file_path)
                        ? other.file_path
                        : path.join(workspaceRoot, other.relative_path);
                    const otherRange = new vscode.Range(Math.max(0, other.line - 1), 0, Math.max(0, other.line - 1), 40);
                    related.push(new vscode.DiagnosticRelatedInformation(new vscode.Location(vscode.Uri.file(otherPath), otherRange), `Secondary declaration in ${other.relative_path}: version=${other.version || 'unpinned'}`));
                }
            }
            if (r.reachability && r.reachability.call_sites.length > 0) {
                for (const cs of r.reachability.call_sites.slice(0, 3)) {
                    const csPath = path.isAbsolute(cs.file) ? cs.file : path.join(workspaceRoot, cs.file);
                    const csRange = new vscode.Range(Math.max(0, cs.line - 1), 0, Math.max(0, cs.line - 1), 80);
                    related.push(new vscode.DiagnosticRelatedInformation(new vscode.Location(vscode.Uri.file(csPath), csRange), `AST Call Site: ${cs.symbol} — ${cs.snippet}`));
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
function applyDiagnostics(collection, reports, workspaceRoot) {
    collection.clear();
    const byFile = buildDiagnosticsMap(reports, workspaceRoot);
    for (const [filePath, diags] of byFile.entries()) {
        collection.set(vscode.Uri.file(filePath), diags);
    }
}
//# sourceMappingURL=diagnostics.js.map