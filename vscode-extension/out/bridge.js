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
exports.resolveConfig = resolveConfig;
exports.runTrustGateScan = runTrustGateScan;
exports.exportTrustGateSarif = exportTrustGateSarif;
exports.loadBenchmarkSummary = loadBenchmarkSummary;
const cp = __importStar(require("child_process"));
const fs = __importStar(require("fs"));
const path = __importStar(require("path"));
const vscode = __importStar(require("vscode"));
function resolveConfig(workspaceRoot) {
    const cfg = vscode.workspace.getConfiguration('trustgate');
    const configuredRoot = cfg.get('repoRoot', '').trim();
    const repoRoot = configuredRoot && fs.existsSync(configuredRoot)
        ? configuredRoot
        : workspaceRoot || '';
    let pythonPath = cfg.get('pythonPath', '').trim();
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
        provider: cfg.get('provider', 'mlx_lora'),
        model: cfg.get('model', 'trustgate-3b-lora'),
        offlineMode: cfg.get('offlineMode', false),
        enableDebate: cfg.get('enableDebate', false),
    };
}
function runTrustGateScan(targetPath, workspaceRoot, outputChannel) {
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
        cp.execFile(conf.pythonPath, args, {
            cwd: conf.repoRoot || workspaceRoot || path.dirname(targetPath),
            env: { ...process.env, PYTHONPATH: conf.repoRoot || workspaceRoot || '' },
            maxBuffer: 10 * 1024 * 1024,
        }, (err, stdout, stderr) => {
            if (stderr) {
                outputChannel.appendLine(`[TrustGate stderr] ${stderr}`);
            }
            if (err) {
                outputChannel.appendLine(`[TrustGate error] ${err.message}`);
                reject(err);
                return;
            }
            try {
                const parsed = JSON.parse(stdout);
                outputChannel.appendLine(`[TrustGate] Scan complete: ${parsed.length} findings returned.`);
                resolve(parsed);
            }
            catch (parseErr) {
                reject(new Error(`Failed to parse TrustGate JSON output: ${String(parseErr)}`));
            }
        });
    });
}
function exportTrustGateSarif(targetPath, outSarifPath, workspaceRoot, outputChannel) {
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
        cp.execFile(conf.pythonPath, args, {
            cwd: conf.repoRoot || workspaceRoot || path.dirname(targetPath),
            env: { ...process.env, PYTHONPATH: conf.repoRoot || workspaceRoot || '' },
        }, (err) => {
            if (err) {
                outputChannel.appendLine(`[TrustGate SARIF error] ${err.message}`);
                reject(err);
                return;
            }
            outputChannel.appendLine(`[TrustGate] SARIF 2.1.0 written to ${outSarifPath}`);
            resolve();
        });
    });
}
function loadBenchmarkSummary(workspaceRoot) {
    const conf = resolveConfig(workspaceRoot);
    const metricsPath = path.join(conf.repoRoot || workspaceRoot || '', 'results', 'tables', 'summary_metrics.json');
    try {
        if (fs.existsSync(metricsPath)) {
            return JSON.parse(fs.readFileSync(metricsPath, 'utf-8'));
        }
    }
    catch {
        // ignore
    }
    return [];
}
//# sourceMappingURL=bridge.js.map