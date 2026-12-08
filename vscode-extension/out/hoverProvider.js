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
exports.TrustGateHoverProvider = void 0;
const path = __importStar(require("path"));
const vscode = __importStar(require("vscode"));
class TrustGateHoverProvider {
    getFindings;
    constructor(getFindings) {
        this.getFindings = getFindings;
    }
    provideHover(document, position) {
        const docPath = path.normalize(document.uri.fsPath);
        const lineNum = position.line + 1;
        const matching = this.getFindings().filter((r) => (r.locations || []).some((loc) => !loc.is_lockfile &&
            (path.normalize(loc.file_path) === docPath ||
                docPath.endsWith(path.sep + loc.relative_path)) &&
            loc.line === lineNum));
        if (matching.length === 0) {
            return null;
        }
        const md = new vscode.MarkdownString(undefined, true);
        md.isTrusted = true;
        for (const r of matching) {
            md.appendMarkdown(`### 🛡️ TrustGate Verification: \`${r.package}\` (${r.ecosystem})\n\n`);
            md.appendMarkdown(`- **Final Verdict:** \`${r.final_verdict}\` · **Advisory:** \`${r.advisory_id}\` (${r.severity})\n`);
            md.appendMarkdown(`- **Raw LLM Verdict:** \`${r.raw_llm_verdict}\` · **Gate Action:** \`${r.gate_action}\`\n`);
            const hasI = r.cited_evidence_ids.includes('E1') || r.evidence_items.some((e) => e.fact_type === 'PACKAGE_IDENTITY');
            const hasV = r.installed_versions.length > 0 && r.final_verdict !== 'CONFLICTING_EVIDENCE';
            const hasR = Boolean(r.affected_range);
            md.appendMarkdown(`- **Golden Triangle (I ∧ V ∧ R):** ` +
                `${hasI ? '✅' : '❌'} Identity · ` +
                `${r.final_verdict === 'CONFLICTING_EVIDENCE' ? '⚠️ Conflict' : hasV ? '✅' : '❌'} Version · ` +
                `${hasR ? '✅' : '❌'} Range (\`${r.affected_range}\`)\n`);
            if (r.reachability) {
                if (r.reachability.status === 'REACHABLE_DIRECT') {
                    const sites = r.reachability.call_sites
                        .slice(0, 3)
                        .map((c) => `\`${c.file}:L${c.line}\` (\`${c.symbol}\`)`)
                        .join(', ');
                    md.appendMarkdown(`- **AST Code Reachability:** 🎯 **REACHABLE_DIRECT** (${sites})\n`);
                }
                else if (r.reachability.status === 'DECLARED_ONLY') {
                    md.appendMarkdown(`- **AST Code Reachability:** 📦 **DECLARED_ONLY** (not imported in source files)\n`);
                }
            }
            if (r.ablation_probe) {
                md.appendMarkdown(`- **Self-Ablation Probe:** Removed \`${r.ablation_probe.removed_fact}\` → Model switched to \`${r.ablation_probe.ablated_verdict}\` (${r.ablation_probe.passed_sensitivity_check ? '✅ Grounded' : '⚠️ Memory Bias'})\n`);
            }
            md.appendMarkdown(`\n**Summary:** ${r.decision_summary}\n`);
            if (r.patch_action) {
                md.appendMarkdown(`\n**Verified Quick Fix:** ${r.patch_action.title} (\`${r.patch_action.semver_bump}\`, Risk: \`${r.patch_action.breaking_risk}\`)\n`);
                md.appendCodeblock(r.patch_action.unified_diff, 'diff');
            }
            md.appendMarkdown(`\n---\n`);
        }
        return new vscode.Hover(md);
    }
}
exports.TrustGateHoverProvider = TrustGateHoverProvider;
//# sourceMappingURL=hoverProvider.js.map