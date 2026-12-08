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
exports.TrustGateFindingsProvider = exports.FindingTreeItem = void 0;
const path = __importStar(require("path"));
const vscode = __importStar(require("vscode"));
class FindingTreeItem extends vscode.TreeItem {
    report;
    fileUri;
    lineNum;
    constructor(label, collapsibleState, report, fileUri, lineNum) {
        super(label, collapsibleState);
        this.report = report;
        this.fileUri = fileUri;
        this.lineNum = lineNum;
        if (fileUri && lineNum !== undefined) {
            this.command = {
                command: 'trustgate.jumpToLocation',
                title: 'Jump to Location',
                arguments: [fileUri, lineNum],
            };
        }
    }
}
exports.FindingTreeItem = FindingTreeItem;
class TrustGateFindingsProvider {
    _onDidChangeTreeData = new vscode.EventEmitter();
    onDidChangeTreeData = this._onDidChangeTreeData.event;
    findings = [];
    workspaceRoot = '';
    refresh(findings, workspaceRoot) {
        this.findings = findings;
        this.workspaceRoot = workspaceRoot;
        this._onDidChangeTreeData.fire();
    }
    getTreeItem(element) {
        return element;
    }
    getChildren(element) {
        if (!element) {
            if (this.findings.length === 0) {
                return [new FindingTreeItem('Click 🛡️ Scan Workspace to analyze manifests', vscode.TreeItemCollapsibleState.None)];
            }
            return this.findings.map((r) => {
                const icon = r.final_verdict === 'AFFECTED_CONFIRMED'
                    ? '🔴'
                    : r.final_verdict === 'INSUFFICIENT_EVIDENCE'
                        ? '🟡'
                        : r.final_verdict === 'CONFLICTING_EVIDENCE'
                            ? '🟣'
                            : '🟢';
                const reach = r.reachability?.status === 'REACHABLE_DIRECT' ? ' · 🎯 Reachable' : '';
                const primaryLoc = r.locations.find((l) => !l.is_lockfile);
                const uri = primaryLoc
                    ? vscode.Uri.file(path.isAbsolute(primaryLoc.file_path)
                        ? primaryLoc.file_path
                        : path.join(this.workspaceRoot, primaryLoc.relative_path))
                    : undefined;
                const item = new FindingTreeItem(`${icon} ${r.package} (${r.final_verdict})${reach}`, vscode.TreeItemCollapsibleState.Collapsed, r, uri, primaryLoc ? primaryLoc.line : undefined);
                item.description = `${r.advisory_id} · ${r.severity}`;
                item.tooltip = r.decision_summary;
                return item;
            });
        }
        const r = element.report;
        if (!r) {
            return [];
        }
        const children = [
            new FindingTreeItem(`Gate: ${r.gate_action} (Raw LLM: ${r.raw_llm_verdict})`, vscode.TreeItemCollapsibleState.None),
            new FindingTreeItem(`Cited Proof: ${r.cited_evidence_ids.join(', ') || 'none'}`, vscode.TreeItemCollapsibleState.None),
        ];
        if (r.reachability) {
            children.push(new FindingTreeItem(`Reachability: ${r.reachability.status}`, vscode.TreeItemCollapsibleState.None));
            for (const cs of r.reachability.call_sites.slice(0, 3)) {
                const csUri = vscode.Uri.file(path.isAbsolute(cs.file) ? cs.file : path.join(this.workspaceRoot, cs.file));
                children.push(new FindingTreeItem(`↳ ${cs.file}:L${cs.line} (${cs.symbol})`, vscode.TreeItemCollapsibleState.None, undefined, csUri, cs.line));
            }
        }
        if (r.patch_action) {
            children.push(new FindingTreeItem(`🔧 Fix: ${r.patch_action.title}`, vscode.TreeItemCollapsibleState.None));
        }
        return children;
    }
}
exports.TrustGateFindingsProvider = TrustGateFindingsProvider;
//# sourceMappingURL=treeView.js.map