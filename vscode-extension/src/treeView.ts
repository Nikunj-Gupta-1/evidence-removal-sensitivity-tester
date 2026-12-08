import * as path from 'path';
import * as vscode from 'vscode';
import { FindingTriageReport } from './types';

export class FindingTreeItem extends vscode.TreeItem {
  constructor(
    label: string,
    collapsibleState: vscode.TreeItemCollapsibleState,
    public readonly report?: FindingTriageReport,
    public readonly fileUri?: vscode.Uri,
    public readonly lineNum?: number
  ) {
    super(label, collapsibleState);
    if (fileUri && lineNum !== undefined) {
      this.command = {
        command: 'trustgate.jumpToLocation',
        title: 'Jump to Location',
        arguments: [fileUri, lineNum],
      };
    }
  }
}

export class TrustGateFindingsProvider implements vscode.TreeDataProvider<FindingTreeItem> {
  private _onDidChangeTreeData = new vscode.EventEmitter<FindingTreeItem | undefined | void>();
  readonly onDidChangeTreeData = this._onDidChangeTreeData.event;
  private findings: FindingTriageReport[] = [];
  private workspaceRoot = '';

  refresh(findings: FindingTriageReport[], workspaceRoot: string): void {
    this.findings = findings;
    this.workspaceRoot = workspaceRoot;
    this._onDidChangeTreeData.fire();
  }

  getTreeItem(element: FindingTreeItem): vscode.TreeItem {
    return element;
  }

  getChildren(element?: FindingTreeItem): FindingTreeItem[] {
    if (!element) {
      if (this.findings.length === 0) {
        return [new FindingTreeItem('Click 🛡️ Scan Workspace to analyze manifests', vscode.TreeItemCollapsibleState.None)];
      }
      return this.findings.map((r) => {
        const icon =
          r.final_verdict === 'AFFECTED_CONFIRMED'
            ? '🔴'
            : r.final_verdict === 'INSUFFICIENT_EVIDENCE'
              ? '🟡'
              : r.final_verdict === 'CONFLICTING_EVIDENCE'
                ? '🟣'
                : '🟢';
        const reach = r.reachability?.status === 'REACHABLE_DIRECT' ? ' · 🎯 Reachable' : '';
        const primaryLoc = r.locations.find((l) => !l.is_lockfile);
        const uri = primaryLoc
          ? vscode.Uri.file(
              path.isAbsolute(primaryLoc.file_path)
                ? primaryLoc.file_path
                : path.join(this.workspaceRoot, primaryLoc.relative_path)
            )
          : undefined;
        const item = new FindingTreeItem(
          `${icon} ${r.package} (${r.final_verdict})${reach}`,
          vscode.TreeItemCollapsibleState.Collapsed,
          r,
          uri,
          primaryLoc ? primaryLoc.line : undefined
        );
        item.description = `${r.advisory_id} · ${r.severity}`;
        item.tooltip = r.decision_summary;
        return item;
      });
    }

    const r = element.report;
    if (!r) {
      return [];
    }
    const children: FindingTreeItem[] = [
      new FindingTreeItem(`Gate: ${r.gate_action} (Raw LLM: ${r.raw_llm_verdict})`, vscode.TreeItemCollapsibleState.None),
      new FindingTreeItem(`Cited Proof: ${r.cited_evidence_ids.join(', ') || 'none'}`, vscode.TreeItemCollapsibleState.None),
    ];

    if (r.reachability) {
      children.push(
        new FindingTreeItem(`Reachability: ${r.reachability.status}`, vscode.TreeItemCollapsibleState.None)
      );
      for (const cs of r.reachability.call_sites.slice(0, 3)) {
        const csUri = vscode.Uri.file(
          path.isAbsolute(cs.file) ? cs.file : path.join(this.workspaceRoot, cs.file)
        );
        children.push(
          new FindingTreeItem(
            `↳ ${cs.file}:L${cs.line} (${cs.symbol})`,
            vscode.TreeItemCollapsibleState.None,
            undefined,
            csUri,
            cs.line
          )
        );
      }
    }

    if (r.patch_action) {
      children.push(
        new FindingTreeItem(
          `🔧 Fix: ${r.patch_action.title}`,
          vscode.TreeItemCollapsibleState.None
        )
      );
    }

    return children;
  }
}
