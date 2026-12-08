import * as path from 'path';
import * as vscode from 'vscode';
import { FindingTriageReport } from './types';

export class TrustGateCodeActionProvider implements vscode.CodeActionProvider {
  public static readonly providedCodeActionKinds = [vscode.CodeActionKind.QuickFix];

  constructor(private readonly getFindings: () => FindingTriageReport[]) {}

  provideCodeActions(
    document: vscode.TextDocument,
    range: vscode.Range
  ): vscode.CodeAction[] {
    const docPath = path.normalize(document.uri.fsPath);
    const targetLine = range.start.line + 1;
    const actions: vscode.CodeAction[] = [];

    for (const r of this.getFindings()) {
      const patch = r.patch_action;
      if (!patch || patch.action_type === 'NONE') {
        continue;
      }
      const matchesFile =
        path.normalize(patch.file_path) === docPath ||
        docPath.endsWith(path.sep + patch.relative_path);

      if (!matchesFile || patch.line !== targetLine) {
        continue;
      }

      const lineIdx = Math.max(0, patch.line - 1);
      if (lineIdx >= document.lineCount) {
        continue;
      }
      const docLine = document.lineAt(lineIdx);

      const fix = new vscode.CodeAction(
        `🛡️ TrustGate: ${patch.title} [${patch.semver_bump}]`,
        vscode.CodeActionKind.QuickFix
      );
      fix.isPreferred = true;
      const edit = new vscode.WorkspaceEdit();
      edit.replace(document.uri, docLine.range, patch.new_line);
      fix.edit = edit;
      actions.push(fix);
    }

    if (actions.length > 0) {
      const openDash = new vscode.CodeAction(
        '📊 TrustGate: Inspect Proof & Benchmark Dashboard',
        vscode.CodeActionKind.QuickFix
      );
      openDash.command = {
        command: 'trustgate.openDashboard',
        title: 'Open TrustGate Dashboard',
      };
      actions.push(openDash);
    }

    return actions;
  }
}
