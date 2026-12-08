import * as path from 'path';
import * as vscode from 'vscode';
import {
  exportTrustGateSarif,
  loadBenchmarkSummary,
  resolveConfig,
  runTrustGateScan,
} from './bridge';
import { TrustGateCodeActionProvider } from './codeActions';
import { applyDiagnostics } from './diagnostics';
import { TrustGateHoverProvider } from './hoverProvider';
import { TrustGateFindingsProvider } from './treeView';
import { FindingTriageReport } from './types';
import { TrustGateDashboardPanel } from './webviewPanel';

const MANIFEST_NAMES = new Set([
  'requirements.txt',
  'pyproject.toml',
  'package.json',
  'package-lock.json',
  'pom.xml',
  'Dockerfile',
  'Package.resolved',
]);

export function activate(context: vscode.ExtensionContext): void {
  const outputChannel = vscode.window.createOutputChannel('TrustGate Security');
  const diagnostics = vscode.languages.createDiagnosticCollection('trustgate');
  const treeProvider = new TrustGateFindingsProvider();
  const statusBar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 100);

  let currentFindings: FindingTriageReport[] = [];

  const getWorkspaceRoot = (): string => {
    const folders = vscode.workspace.workspaceFolders;
    if (folders && folders.length > 0) {
      return folders[0].uri.fsPath;
    }
    return resolveConfig().repoRoot;
  };

  const updateStatusBar = (findings: FindingTriageReport[]): void => {
    const blocked = findings.filter((f) => f.gate_intervened).length;
    const affected = findings.filter((f) => f.final_verdict === 'AFFECTED_CONFIRMED').length;
    statusBar.text = `$(shield) TrustGate: ${affected} Affected · ${blocked} Blocked`;
    statusBar.tooltip = 'Click to open TrustGate Security & Benchmark Dashboard';
    statusBar.command = 'trustgate.openDashboard';
    statusBar.show();
  };

  const performScan = async (targetPath: string): Promise<void> => {
    const wsRoot = getWorkspaceRoot();
    statusBar.text = '$(sync~spin) TrustGate: Scanning...';
    statusBar.show();
    try {
      const results = await runTrustGateScan(targetPath, wsRoot, outputChannel);
      currentFindings = results;
      applyDiagnostics(diagnostics, results, wsRoot);
      treeProvider.refresh(results, wsRoot);
      updateStatusBar(results);
      if (TrustGateDashboardPanel.currentPanel) {
        TrustGateDashboardPanel.currentPanel.update(results, loadBenchmarkSummary(wsRoot));
      }
    } catch (err) {
      statusBar.text = '$(warning) TrustGate: Error';
      vscode.window.showErrorMessage(`TrustGate scan failed: ${String(err)}`);
    }
  };

  context.subscriptions.push(
    diagnostics,
    statusBar,
    outputChannel,
    vscode.window.registerTreeDataProvider('trustgateFindings', treeProvider),
    vscode.languages.registerHoverProvider(
      [
        { scheme: 'file', pattern: '**/requirements*.txt' },
        { scheme: 'file', pattern: '**/package.json' },
        { scheme: 'file', pattern: '**/pyproject.toml' },
        { scheme: 'file', pattern: '**/pom.xml' },
        { scheme: 'file', pattern: '**/Dockerfile*' },
        { scheme: 'file', pattern: '**/Package.resolved' },
      ],
      new TrustGateHoverProvider(() => currentFindings)
    ),
    vscode.languages.registerCodeActionsProvider(
      [
        { scheme: 'file', pattern: '**/requirements*.txt' },
        { scheme: 'file', pattern: '**/package.json' },
        { scheme: 'file', pattern: '**/pyproject.toml' },
        { scheme: 'file', pattern: '**/pom.xml' },
        { scheme: 'file', pattern: '**/Dockerfile*' },
        { scheme: 'file', pattern: '**/Package.resolved' },
      ],
      new TrustGateCodeActionProvider(() => currentFindings),
      { providedCodeActionKinds: TrustGateCodeActionProvider.providedCodeActionKinds }
    ),
    vscode.commands.registerCommand('trustgate.scanWorkspace', async () => {
      const wsRoot = getWorkspaceRoot();
      if (!wsRoot) {
        vscode.window.showWarningMessage('Open a workspace folder to run TrustGate scan.');
        return;
      }
      await performScan(wsRoot);
    }),
    vscode.commands.registerCommand('trustgate.scanActiveFile', async () => {
      const editor = vscode.window.activeTextEditor;
      if (!editor) {
        return;
      }
      await performScan(editor.document.uri.fsPath);
    }),
    vscode.commands.registerCommand('trustgate.openDashboard', () => {
      const wsRoot = getWorkspaceRoot();
      TrustGateDashboardPanel.show(currentFindings, loadBenchmarkSummary(wsRoot));
    }),
    vscode.commands.registerCommand('trustgate.exportSarif', async () => {
      const wsRoot = getWorkspaceRoot();
      const outPath = path.join(wsRoot, 'trustgate.sarif');
      try {
        await exportTrustGateSarif(wsRoot, outPath, wsRoot, outputChannel);
        vscode.window.showInformationMessage(`TrustGate SARIF 2.1.0 exported to ${outPath}`);
      } catch (err) {
        vscode.window.showErrorMessage(`SARIF export failed: ${String(err)}`);
      }
    }),
    vscode.commands.registerCommand(
      'trustgate.jumpToLocation',
      async (uri: vscode.Uri, lineNum: number) => {
        const doc = await vscode.workspace.openTextDocument(uri);
        const editor = await vscode.window.showTextDocument(doc);
        const pos = new vscode.Position(Math.max(0, lineNum - 1), 0);
        editor.selection = new vscode.Selection(pos, pos);
        editor.revealRange(new vscode.Range(pos, pos), vscode.TextEditorRevealType.InCenter);
      }
    ),
    vscode.workspace.onDidSaveTextDocument(async (doc) => {
      const cfg = vscode.workspace.getConfiguration('trustgate');
      if (!cfg.get<boolean>('scanOnSave', true)) {
        return;
      }
      const base = path.basename(doc.uri.fsPath);
      if (MANIFEST_NAMES.has(base) || base.startsWith('Dockerfile')) {
        await performScan(getWorkspaceRoot());
      }
    })
  );

  // Auto-scan on activation if workspace has manifests
  const wsRoot = getWorkspaceRoot();
  if (wsRoot) {
    void performScan(wsRoot);
  }
}

export function deactivate(): void {}
