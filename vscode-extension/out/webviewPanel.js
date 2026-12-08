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
exports.TrustGateDashboardPanel = void 0;
const vscode = __importStar(require("vscode"));
function escapeHtml(text) {
    return text
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;');
}
class TrustGateDashboardPanel {
    static currentPanel;
    panel;
    constructor(panel) {
        this.panel = panel;
        this.panel.onDidDispose(() => {
            TrustGateDashboardPanel.currentPanel = undefined;
        });
    }
    static show(findings, benchmark) {
        const column = vscode.window.activeTextEditor
            ? vscode.window.activeTextEditor.viewColumn
            : undefined;
        if (TrustGateDashboardPanel.currentPanel) {
            TrustGateDashboardPanel.currentPanel.panel.reveal(column);
            TrustGateDashboardPanel.currentPanel.update(findings, benchmark);
            return;
        }
        const panel = vscode.window.createWebviewPanel('trustgateDashboard', 'TrustGate Security Dashboard', column || vscode.ViewColumn.One, { enableScripts: false });
        TrustGateDashboardPanel.currentPanel = new TrustGateDashboardPanel(panel);
        TrustGateDashboardPanel.currentPanel.update(findings, benchmark);
    }
    update(findings, benchmark) {
        const interventions = findings.filter((f) => f.gate_intervened).length;
        const affected = findings.filter((f) => f.final_verdict === 'AFFECTED_CONFIRMED').length;
        const reachable = findings.filter((f) => f.reachability?.status === 'REACHABLE_DIRECT').length;
        const findingRows = findings
            .map((f) => `
      <tr>
        <td><strong>${escapeHtml(f.package)}</strong><br><small>${escapeHtml(f.ecosystem)} · ${escapeHtml(f.advisory_id)}</small></td>
        <td><code>${escapeHtml(f.raw_llm_verdict)}</code></td>
        <td><span class="badge ${escapeHtml(f.final_verdict)}">${escapeHtml(f.final_verdict)}</span></td>
        <td>${escapeHtml(f.gate_action)}</td>
        <td>${escapeHtml(f.reachability?.status || '—')}</td>
        <td>${f.patch_action ? `<code>${escapeHtml(f.patch_action.target_version)}</code> (${escapeHtml(f.patch_action.semver_bump)})` : '—'}</td>
      </tr>`)
            .join('');
        const benchRows = benchmark
            .map((b) => `
      <tr>
        <td><strong>${escapeHtml(b.label)}</strong></td>
        <td><code>${escapeHtml(b.axis)}</code></td>
        <td>${(b.FEA * 100).toFixed(1)}%</td>
        <td style="color:#b91c1c;font-weight:700;">${(b.UPR_baseline * 100).toFixed(1)}%</td>
        <td style="color:#047857;font-weight:700;">${(b.UPR_gated * 100).toFixed(1)}%</td>
        <td>${(b.CDR * 100).toFixed(1)}%</td>
      </tr>`)
            .join('');
        this.panel.webview.html = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, sans-serif; padding: 20px; color: #0f172a; background: #f8fafc; }
  h1 { color: #0f172a; font-size: 20px; border-bottom: 3px solid #881337; padding-bottom: 8px; }
  h2 { color: #881337; font-size: 14px; text-transform: uppercase; margin-top: 24px; }
  .kpis { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin: 16px 0; }
  .kpi { background: #fff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px; }
  .kpi-val { font-size: 24px; font-weight: 800; }
  .kpi-lbl { font-size: 12px; color: #64748b; }
  table { width: 100%; border-collapse: collapse; background: #fff; border: 1px solid #e2e8f0; margin-top: 8px; font-size: 13px; }
  th, td { padding: 8px 10px; border-bottom: 1px solid #e2e8f0; text-align: left; }
  th { background: #e8ecf5; color: #1b365d; }
  .badge { padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; }
  .AFFECTED_CONFIRMED { background: #fce7f3; color: #881337; }
  .NOT_AFFECTED_CONFIRMED { background: #d1fae5; color: #047857; }
  .INSUFFICIENT_EVIDENCE { background: #fef3c7; color: #b45309; }
  .CONFLICTING_EVIDENCE { background: #ede9fe; color: #6d28d9; }
</style>
</head>
<body>
  <h1>🛡️ TrustGate Security &amp; Evidence-Removal Benchmark Dashboard</h1>
  <div class="kpis">
    <div class="kpi"><div class="kpi-val">${findings.length}</div><div class="kpi-lbl">Matched Advisories</div></div>
    <div class="kpi"><div class="kpi-val" style="color:#881337">${affected}</div><div class="kpi-lbl">Verified Affected (I∧V∧R)</div></div>
    <div class="kpi"><div class="kpi-val" style="color:#b45309">${interventions}</div><div class="kpi-lbl">Gate Blocked Hallucinations</div></div>
    <div class="kpi"><div class="kpi-val" style="color:#1d4ed8">${reachable}</div><div class="kpi-lbl">AST Reachable in Code</div></div>
  </div>
  <h2>Live Workspace Scan Results</h2>
  <table>
    <thead><tr><th>Package</th><th>Raw LLM</th><th>TrustGate Final</th><th>Gate Action</th><th>AST Reachability</th><th>Patch</th></tr></thead>
    <tbody>${findingRows || '<tr><td colspan="6">Run TrustGate: Scan Workspace to populate results.</td></tr>'}</tbody>
  </table>
  <h2>864-Run 4-Axis Benchmark Summary (Baseline vs. MinimumEvidenceGate)</h2>
  <table>
    <thead><tr><th>Setup</th><th>Axis</th><th>FEA</th><th>UPR (Ungated)</th><th>UPR (Gated)</th><th>CDR (Conflict)</th></tr></thead>
    <tbody>${benchRows}</tbody>
  </table>
</body>
</html>`;
    }
}
exports.TrustGateDashboardPanel = TrustGateDashboardPanel;
//# sourceMappingURL=webviewPanel.js.map