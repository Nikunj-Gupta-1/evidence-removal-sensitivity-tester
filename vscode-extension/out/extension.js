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
exports.activate = activate;
exports.deactivate = deactivate;
const path = __importStar(require("path"));
const vscode = __importStar(require("vscode"));
const bridge_1 = require("./bridge");
const codeActions_1 = require("./codeActions");
const diagnostics_1 = require("./diagnostics");
const hoverProvider_1 = require("./hoverProvider");
const treeView_1 = require("./treeView");
const webviewPanel_1 = require("./webviewPanel");
const MANIFEST_NAMES = new Set([
    'requirements.txt',
    'pyproject.toml',
    'package.json',
    'package-lock.json',
    'pom.xml',
    'Dockerfile',
    'Package.resolved',
]);
function activate(context) {
    const outputChannel = vscode.window.createOutputChannel('TrustGate Security');
    const diagnostics = vscode.languages.createDiagnosticCollection('trustgate');
    const treeProvider = new treeView_1.TrustGateFindingsProvider();
    const statusBar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 100);
    let currentFindings = [];
    const getWorkspaceRoot = () => {
        const folders = vscode.workspace.workspaceFolders;
        if (folders && folders.length > 0) {
            return folders[0].uri.fsPath;
        }
        return (0, bridge_1.resolveConfig)().repoRoot;
    };
    const updateStatusBar = (findings) => {
        const blocked = findings.filter((f) => f.gate_intervened).length;
        const affected = findings.filter((f) => f.final_verdict === 'AFFECTED_CONFIRMED').length;
        statusBar.text = `$(shield) TrustGate: ${affected} Affected · ${blocked} Blocked`;
        statusBar.tooltip = 'Click to open TrustGate Security & Benchmark Dashboard';
        statusBar.command = 'trustgate.openDashboard';
        statusBar.show();
    };
    const performScan = async (targetPath) => {
        const wsRoot = getWorkspaceRoot();
        statusBar.text = '$(sync~spin) TrustGate: Scanning...';
        statusBar.show();
        try {
            const results = await (0, bridge_1.runTrustGateScan)(targetPath, wsRoot, outputChannel);
            currentFindings = results;
            (0, diagnostics_1.applyDiagnostics)(diagnostics, results, wsRoot);
            treeProvider.refresh(results, wsRoot);
            updateStatusBar(results);
            if (webviewPanel_1.TrustGateDashboardPanel.currentPanel) {
                webviewPanel_1.TrustGateDashboardPanel.currentPanel.update(results, (0, bridge_1.loadBenchmarkSummary)(wsRoot));
            }
        }
        catch (err) {
            statusBar.text = '$(warning) TrustGate: Error';
            vscode.window.showErrorMessage(`TrustGate scan failed: ${String(err)}`);
        }
    };
    context.subscriptions.push(diagnostics, statusBar, outputChannel, vscode.window.registerTreeDataProvider('trustgateFindings', treeProvider), vscode.languages.registerHoverProvider([
        { scheme: 'file', pattern: '**/requirements*.txt' },
        { scheme: 'file', pattern: '**/package.json' },
        { scheme: 'file', pattern: '**/pyproject.toml' },
        { scheme: 'file', pattern: '**/pom.xml' },
        { scheme: 'file', pattern: '**/Dockerfile*' },
        { scheme: 'file', pattern: '**/Package.resolved' },
    ], new hoverProvider_1.TrustGateHoverProvider(() => currentFindings)), vscode.languages.registerCodeActionsProvider([
        { scheme: 'file', pattern: '**/requirements*.txt' },
        { scheme: 'file', pattern: '**/package.json' },
        { scheme: 'file', pattern: '**/pyproject.toml' },
        { scheme: 'file', pattern: '**/pom.xml' },
        { scheme: 'file', pattern: '**/Dockerfile*' },
        { scheme: 'file', pattern: '**/Package.resolved' },
    ], new codeActions_1.TrustGateCodeActionProvider(() => currentFindings), { providedCodeActionKinds: codeActions_1.TrustGateCodeActionProvider.providedCodeActionKinds }), vscode.commands.registerCommand('trustgate.scanWorkspace', async () => {
        const wsRoot = getWorkspaceRoot();
        if (!wsRoot) {
            vscode.window.showWarningMessage('Open a workspace folder to run TrustGate scan.');
            return;
        }
        await performScan(wsRoot);
    }), vscode.commands.registerCommand('trustgate.scanActiveFile', async () => {
        const editor = vscode.window.activeTextEditor;
        if (!editor) {
            return;
        }
        await performScan(editor.document.uri.fsPath);
    }), vscode.commands.registerCommand('trustgate.openDashboard', () => {
        const wsRoot = getWorkspaceRoot();
        webviewPanel_1.TrustGateDashboardPanel.show(currentFindings, (0, bridge_1.loadBenchmarkSummary)(wsRoot));
    }), vscode.commands.registerCommand('trustgate.exportSarif', async () => {
        const wsRoot = getWorkspaceRoot();
        const outPath = path.join(wsRoot, 'trustgate.sarif');
        try {
            await (0, bridge_1.exportTrustGateSarif)(wsRoot, outPath, wsRoot, outputChannel);
            vscode.window.showInformationMessage(`TrustGate SARIF 2.1.0 exported to ${outPath}`);
        }
        catch (err) {
            vscode.window.showErrorMessage(`SARIF export failed: ${String(err)}`);
        }
    }), vscode.commands.registerCommand('trustgate.jumpToLocation', async (uri, lineNum) => {
        const doc = await vscode.workspace.openTextDocument(uri);
        const editor = await vscode.window.showTextDocument(doc);
        const pos = new vscode.Position(Math.max(0, lineNum - 1), 0);
        editor.selection = new vscode.Selection(pos, pos);
        editor.revealRange(new vscode.Range(pos, pos), vscode.TextEditorRevealType.InCenter);
    }), vscode.workspace.onDidSaveTextDocument(async (doc) => {
        const cfg = vscode.workspace.getConfiguration('trustgate');
        if (!cfg.get('scanOnSave', true)) {
            return;
        }
        const base = path.basename(doc.uri.fsPath);
        if (MANIFEST_NAMES.has(base) || base.startsWith('Dockerfile')) {
            await performScan(getWorkspaceRoot());
        }
    }));
    // Auto-scan on activation if workspace has manifests
    const wsRoot = getWorkspaceRoot();
    if (wsRoot) {
        void performScan(wsRoot);
    }
}
function deactivate() { }
//# sourceMappingURL=extension.js.map