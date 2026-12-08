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
exports.TrustGateCodeActionProvider = void 0;
const path = __importStar(require("path"));
const vscode = __importStar(require("vscode"));
class TrustGateCodeActionProvider {
    getFindings;
    static providedCodeActionKinds = [vscode.CodeActionKind.QuickFix];
    constructor(getFindings) {
        this.getFindings = getFindings;
    }
    provideCodeActions(document, range) {
        const docPath = path.normalize(document.uri.fsPath);
        const targetLine = range.start.line + 1;
        const actions = [];
        for (const r of this.getFindings()) {
            const patch = r.patch_action;
            if (!patch || patch.action_type === 'NONE') {
                continue;
            }
            const matchesFile = path.normalize(patch.file_path) === docPath ||
                docPath.endsWith(path.sep + patch.relative_path);
            if (!matchesFile || patch.line !== targetLine) {
                continue;
            }
            const lineIdx = Math.max(0, patch.line - 1);
            if (lineIdx >= document.lineCount) {
                continue;
            }
            const docLine = document.lineAt(lineIdx);
            const fix = new vscode.CodeAction(`🛡️ TrustGate: ${patch.title} [${patch.semver_bump}]`, vscode.CodeActionKind.QuickFix);
            fix.isPreferred = true;
            const edit = new vscode.WorkspaceEdit();
            edit.replace(document.uri, docLine.range, patch.new_line);
            fix.edit = edit;
            actions.push(fix);
        }
        if (actions.length > 0) {
            const openDash = new vscode.CodeAction('📊 TrustGate: Inspect Proof & Benchmark Dashboard', vscode.CodeActionKind.QuickFix);
            openDash.command = {
                command: 'trustgate.openDashboard',
                title: 'Open TrustGate Dashboard',
            };
            actions.push(openDash);
        }
        return actions;
    }
}
exports.TrustGateCodeActionProvider = TrustGateCodeActionProvider;
//# sourceMappingURL=codeActions.js.map