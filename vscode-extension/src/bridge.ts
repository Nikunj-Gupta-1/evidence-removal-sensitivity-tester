import * as cp from 'child_process';
import * as fs from 'fs';
import * as path from 'path';
import * as vscode from 'vscode';
import { BenchmarkSummaryRow, FindingTriageReport } from './types';

export interface TrustGateConfig {
  pythonPath: string;
  repoRoot: string;
  provider: string;
  model: string;
  offlineMode: boolean;
  enableDebate: boolean;
}

export function resolveConfig(workspaceRoot?: string): TrustGateConfig {
  const cfg = vscode.workspace.getConfiguration('trustgate');
  const configuredRoot = cfg.get<string>('repoRoot', '').trim();
  const repoRoot =
    configuredRoot && fs.existsSync(configuredRoot)
      ? configuredRoot
      : workspaceRoot || '';

  let pythonPath = cfg.get<string>('pythonPath', '').trim();
  if (!pythonPath && repoRoot) {
    const venvPy = path.join(repoRoot, '.venv', 'bin', 'python');
    if (fs.existsSync(venvPy)) {
      pythonPath = venvPy;
    }
  }
  if (!pythonPath && workspaceRoot) {
    const wsVenv = path.join(workspaceRoot, '.venv', 'bin', 'python');
    if (fs.existsSync(wsVenv)) {
      pythonPath = wsVenv;
    }
  }
  if (!pythonPath) {
    pythonPath = 'python3';
  }

  return {
    pythonPath,
    repoRoot,
    provider: cfg.get<string>('provider', 'mlx_lora'),
    model: cfg.get<string>('model', 'trustgate-3b-lora'),
    offlineMode: cfg.get<boolean>('offlineMode', false),
    enableDebate: cfg.get<boolean>('enableDebate', false),
  };
}

export function runTrustGateScan(
  targetPath: string,
  workspaceRoot: string | undefined,
  outputChannel: vscode.OutputChannel
): Promise<FindingTriageReport[]> {
  const conf = resolveConfig(workspaceRoot);
  const args = [
    '-m',
    'src.cli',
    'scan',
    targetPath,
    '--provider',
    conf.provider,
    '--model',
    conf.model,
    '--json-stdout',
  ];
  if (conf.enableDebate) {
    args.push('--debate');
  }
  if (conf.offlineMode) {
    args.push('--offline');
  }

  outputChannel.appendLine(`[TrustGate] Running: ${conf.pythonPath} ${args.join(' ')} (cwd=${conf.repoRoot || workspaceRoot})`);

  return new Promise((resolve, reject) => {
    cp.execFile(
      conf.pythonPath,
      args,
      {
        cwd: conf.repoRoot || workspaceRoot || path.dirname(targetPath),
        env: { ...process.env, PYTHONPATH: conf.repoRoot || workspaceRoot || '' },
        maxBuffer: 10 * 1024 * 1024,
      },
      (err, stdout, stderr) => {
        if (stderr) {
          outputChannel.appendLine(`[TrustGate stderr] ${stderr}`);
        }
        if (err) {
          outputChannel.appendLine(`[TrustGate error] ${err.message}`);
          reject(err);
          return;
        }
        try {
          const parsed = JSON.parse(stdout) as FindingTriageReport[];
          outputChannel.appendLine(`[TrustGate] Scan complete: ${parsed.length} findings returned.`);
          resolve(parsed);
        } catch (parseErr) {
          reject(new Error(`Failed to parse TrustGate JSON output: ${String(parseErr)}`));
        }
      }
    );
  });
}

export function exportTrustGateSarif(
  targetPath: string,
  outSarifPath: string,
  workspaceRoot: string | undefined,
  outputChannel: vscode.OutputChannel
): Promise<void> {
  const conf = resolveConfig(workspaceRoot);
  const args = [
    '-m',
    'src.cli',
    'scan',
    targetPath,
    '--provider',
    conf.provider,
    '--model',
    conf.model,
    '--offline',
    '--output-sarif',
    outSarifPath,
  ];
  return new Promise((resolve, reject) => {
    cp.execFile(
      conf.pythonPath,
      args,
      {
        cwd: conf.repoRoot || workspaceRoot || path.dirname(targetPath),
        env: { ...process.env, PYTHONPATH: conf.repoRoot || workspaceRoot || '' },
      },
      (err) => {
        if (err) {
          outputChannel.appendLine(`[TrustGate SARIF error] ${err.message}`);
          reject(err);
          return;
        }
        outputChannel.appendLine(`[TrustGate] SARIF 2.1.0 written to ${outSarifPath}`);
        resolve();
      }
    );
  });
}

export function loadBenchmarkSummary(workspaceRoot?: string): BenchmarkSummaryRow[] {
  const conf = resolveConfig(workspaceRoot);
  const metricsPath = path.join(conf.repoRoot || workspaceRoot || '', 'results', 'tables', 'summary_metrics.json');
  try {
    if (fs.existsSync(metricsPath)) {
      return JSON.parse(fs.readFileSync(metricsPath, 'utf-8')) as BenchmarkSummaryRow[];
    }
  } catch {
    // ignore
  }
  return [];
}
