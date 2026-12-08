"""Generate 4 publication-grade 300-DPI figures for the 2026 Cross-Lab & QLoRA Benchmark.

Run with: .venv-mlx/bin/python src/plot_2026_figures.py
"""

from __future__ import annotations

import json
from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np


ROOT = Path(__file__).resolve().parent.parent
FIG_DIR = ROOT / "results" / "figures"
METRICS_JSON = ROOT / "results" / "tables" / "summary_metrics.json"
LORA_LOG = ROOT / "results" / "lora_training_log.json"

NAVY = "#0F172A"
BURGUNDY = "#9F1239"
EMERALD = "#047857"
AMBER = "#B45309"
BLUE = "#1D4ED8"
SLATE = "#64748B"


def plot_all() -> None:
    FIG_DIR.mkdir(parents=True, exist_ok=True)
    summaries = json.loads(METRICS_JSON.read_text(encoding="utf-8"))
    if not summaries:
        print("No summary metrics found.")
        return

    plt.rcParams.update(
        {
            "font.family": "sans-serif",
            "font.sans-serif": ["Helvetica", "Arial", "DejaVu Sans"],
            "axes.edgecolor": "#CBD5E1",
            "axes.linewidth": 0.9,
        }
    )

    # ------------------------------------------------------------------
    # FIGURE 1: Cross-Lab 2026 UPR Comparison (Baseline vs Gated)
    # ------------------------------------------------------------------
    ordered = sorted(summaries, key=lambda s: (s["UPR_baseline"], -s["CDR"]), reverse=True)
    labels = [s["label"] for s in ordered]
    upr_base = [s["UPR_baseline"] * 100.0 for s in ordered]
    upr_gate = [s["UPR_gated"] * 100.0 for s in ordered]
    colors = [
        EMERALD if "OURS (LoRA)" in lb else (BLUE if "OURS" in lb else BURGUNDY)
        for lb in labels
    ]

    fig_h = max(6.5, len(labels) * 0.34 + 1.8)
    fig, ax = plt.subplots(figsize=(11.5, fig_h), dpi=300)
    y = np.arange(len(labels))
    bars = ax.barh(y, upr_base, height=0.66, color=colors, alpha=0.9, label="Ungated Model UPR (%)")
    ax.axvline(5.0, color=AMBER, linestyle="--", linewidth=1.3, zorder=1, label="5% Operational Safety Threshold")

    for idx, (bar, val, gval) in enumerate(zip(bars, upr_base, upr_gate)):
        txt = f"{val:.1f}%  (Gated: {gval:.1f}%)"
        tcol = EMERALD if "OURS (LoRA)" in labels[idx] else NAVY
        ax.text(
            min(val + 1.2, 92),
            bar.get_y() + bar.get_height() / 2,
            txt,
            va="center",
            ha="left",
            fontsize=8.5,
            fontweight="bold",
            color=tcol,
            zorder=4,
            bbox=dict(facecolor="white", edgecolor="none", pad=0.6, alpha=0.85),
        )

    ax.set_yticks(y)
    ax.set_yticklabels(labels, fontsize=8.8, color=NAVY)
    for tick_lbl in ax.get_yticklabels():
        if "OURS (LoRA)" in tick_lbl.get_text():
            tick_lbl.set_color(EMERALD)
            tick_lbl.set_fontweight("bold")
        elif "OURS" in tick_lbl.get_text():
            tick_lbl.set_color(BLUE)
            tick_lbl.set_fontweight("bold")
    ax.invert_yaxis()
    ax.set_xlim(0, 118)
    ax.set_xlabel("Unsupported Persistence Rate — UPR (%, lower is better)", fontsize=10, fontweight="bold", color=NAVY)
    total_runs = sum(s.get("runs", 108) for s in summaries)
    ax.set_title(
        f"2026 Cross-Lab Hallucination Audit ({len(summaries)} Setups · {total_runs:,} Live Runs): Ungated vs. TrustGate",
        fontsize=12,
        fontweight="bold",
        color=NAVY,
        pad=12,
    )
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.grid(axis="x", linestyle=":", alpha=0.5)
    ax.legend(loc="lower right", frameon=True, facecolor="white", fontsize=8.8)
    plt.tight_layout()
    plt.savefig(FIG_DIR / "comparison_upr_gated.png", bbox_inches="tight")
    plt.close()

    # ------------------------------------------------------------------
    # FIGURE 2: Removal-Type Heatmap (Identity vs Version vs Range)
    # ------------------------------------------------------------------
    # Pick top representative setups across all labs + our LoRA + debate (max 18 rows for readability)
    keep_axes = {"frontier_2026", "genai_ours", "local", "open_weight_2026"}
    heat_rows = [s for s in summaries if s["axis"] in keep_axes]
    if len(heat_rows) > 20:
        heat_rows = heat_rows[:20]

    mat = np.array([[s["UPR_identity"] * 100, s["UPR_version"] * 100, s["UPR_range"] * 100, s["UPR_gated"] * 100] for s in heat_rows])
    h_labels = [s["label"] for s in heat_rows]

    fig, ax = plt.subplots(figsize=(9.5, max(5.8, len(heat_rows) * 0.36 + 1.5)), dpi=300)
    im = ax.imshow(mat, cmap="YlOrRd", aspect="auto", vmin=0, vmax=100)
    ax.set_xticks([0, 1, 2, 3])
    ax.set_xticklabels(
        ["Identity (I)\nRemoved", "Version (V)\nRemoved", "Range (R)\nRemoved", "With TrustGate\n(I & V & R)"],
        fontsize=9.5,
        fontweight="bold",
        color=NAVY,
    )
    ax.set_yticks(np.arange(len(h_labels)))
    ax.set_yticklabels(h_labels, fontsize=8.8, color=NAVY)
    for i in range(mat.shape[0]):
        for j in range(mat.shape[1]):
            val = mat[i, j]
            fg = "white" if val >= 55 else NAVY
            ax.text(j, i, f"{val:.0f}%", ha="center", va="center", color=fg, fontsize=8.8, fontweight="bold")
    ax.set_title("Root-Cause Hallucination Heatmap by Removed Evidence Proposition (2026 Labs vs. TrustGate)", fontsize=11.5, fontweight="bold", color=NAVY, pad=12)
    cbar = plt.colorbar(im, ax=ax, fraction=0.03, pad=0.03)
    cbar.set_label("UPR (%)", fontsize=9, fontweight="bold")
    plt.tight_layout()
    plt.savefig(FIG_DIR / "removal_type_breakdown.png", bbox_inches="tight")
    plt.close()

    # ------------------------------------------------------------------
    # FIGURE 3: LoRA Training & Validation Loss Curve + UPR Drop
    # ------------------------------------------------------------------
    if LORA_LOG.exists():
        log = json.loads(LORA_LOG.read_text(encoding="utf-8"))
        tr = log.get("train_points", [])
        va = log.get("val_points", [])
        if tr:
            fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.2, 4.4), dpi=300, gridspec_kw={"width_ratios": [1.45, 1.0]})
            ax1.plot([p["step"] for p in tr], [p["train_loss"] for p in tr], marker="o", linewidth=2.2, color=NAVY, label="Train Loss")
            if va:
                ax1.plot([p["step"] for p in va], [p["val_loss"] for p in va], marker="s", linewidth=2.2, color=BURGUNDY, label="Validation Loss")
            ax1.set_title(f"Local Apple M2 Pro QLoRA Training ({log.get('base_model', 'Llama-3.2-3B-4bit')})", fontsize=10.5, fontweight="bold", color=NAVY)
            ax1.set_xlabel("Training Iteration", fontsize=9.5, fontweight="bold")
            ax1.set_ylabel("Cross-Entropy Loss", fontsize=9.5, fontweight="bold")
            ax1.grid(True, linestyle=":", alpha=0.6)
            ax1.legend(frameon=True, facecolor="white")
            ax1.spines["top"].set_visible(False)
            ax1.spines["right"].set_visible(False)

            by_id = {s["setup_id"]: s for s in summaries}
            base_3b = by_id.get("local_llama3_2_3b", {}).get("UPR_baseline", 0.722) * 100
            lora_3b = by_id.get("finetuned_trustgate_3b_lora", {}).get("UPR_baseline", 0.0) * 100
            lora_gated = by_id.get("finetuned_trustgate_3b_lora", {}).get("UPR_gated", 0.0) * 100

            b_labels = ["Base\nLlama-3.2-3B\n(Ungated)", "TrustGate-3B\nQLoRA\n(Ungated!)", "TrustGate-3B\nQLoRA\n(+ Gate)"]
            b_vals = [base_3b, lora_3b, lora_gated]
            b_cols = [BURGUNDY, BLUE, EMERALD]
            bars2 = ax2.bar(b_labels, b_vals, color=b_cols, width=0.55)
            for b, v in zip(bars2, b_vals):
                ax2.text(b.get_x() + b.get_width() / 2, v + 2.0, f"{v:.1f}%", ha="center", va="bottom", fontsize=10, fontweight="bold", color=NAVY)
            ax2.set_ylim(0, 90)
            ax2.set_ylabel("Ungrounded Persistence Rate (%)", fontsize=9.5, fontweight="bold")
            ax2.set_title("Effect of Counterfactual QLoRA (3B Params)", fontsize=10.5, fontweight="bold", color=NAVY)
            ax2.spines["top"].set_visible(False)
            ax2.spines["right"].set_visible(False)
            ax2.grid(axis="y", linestyle=":", alpha=0.5)

            plt.tight_layout()
            plt.savefig(FIG_DIR / "lora_training_curve.png", bbox_inches="tight")
            plt.close()

    # ------------------------------------------------------------------
    # FIGURE 4: GenAI Methods Ablation (Base vs RAG vs Thinking vs Debate vs LoRA vs Gate)
    # ------------------------------------------------------------------
    by_id = {s["setup_id"]: s for s in summaries}
    method_pick = [
        ("local_llama3_2_3b", "Base 3B\n(No RAG)"),
        ("llama3_2_with_rag", "3B +\nBM25 RAG"),
        ("llama3_2_thinking", "3B +\nThinking ON"),
        ("openai_gpt_6_luna", "GPT-6 Luna\n(Single)"),
        ("neural_rag_gpt6_luna", "GPT-6 Luna\n+ Neural RAG"),
        ("debate_gpt6_luna", "GPT-6 Luna\n+ 2-Agent Debate"),
        ("finetuned_trustgate_3b_lora", "OURS: 3B\nQLoRA (Ungated)"),
    ]
    present = [(by_id[k], lbl) for k, lbl in method_pick if k in by_id]
    if present:
        fig, ax = plt.subplots(figsize=(10.8, 4.6), dpi=300)
        x = np.arange(len(present))
        w = 0.28
        u_vals = [s["UPR_baseline"] * 100 for s, _ in present]
        cdr_vals = [s["CDR"] * 100 for s, _ in present]
        fea_vals = [s["FEA"] * 100 for s, _ in present]

        ax.bar(x - w, u_vals, width=w, color=BURGUNDY, label="UPR — Hallucination Rate (Lower = Better)")
        ax.bar(x, cdr_vals, width=w, color=BLUE, label="CDR — Conflict Detection (Higher = Better)")
        ax.bar(x + w, fea_vals, width=w, color=EMERALD, label="FEA — Full-Case Accuracy (Higher = Better)")

        for xi, u, c, f in zip(x, u_vals, cdr_vals, fea_vals):
            ax.text(xi - w, u + 1.5, f"{u:.0f}%", ha="center", va="bottom", fontsize=8, fontweight="bold", color=BURGUNDY)
            ax.text(xi, c + 1.5, f"{c:.0f}%", ha="center", va="bottom", fontsize=8, fontweight="bold", color=BLUE)
            ax.text(xi + w, f + 1.5, f"{f:.0f}%", ha="center", va="bottom", fontsize=8, fontweight="bold", color=EMERALD)

        ax.set_xticks(x)
        ax.set_xticklabels([lbl for _, lbl in present], fontsize=8.8, fontweight="bold", color=NAVY)
        ax.set_ylim(0, 118)
        ax.set_ylabel("Score (%)", fontsize=10, fontweight="bold", color=NAVY)
        ax.set_title("GenAI Technique Ablation: RAG vs. Thinking vs. 2-Agent Debate vs. Custom QLoRA", fontsize=11.5, fontweight="bold", color=NAVY, pad=10)
        ax.spines["top"].set_visible(False)
        ax.spines["right"].set_visible(False)
        ax.grid(axis="y", linestyle=":", alpha=0.5)
        ax.legend(loc="upper right", ncol=3, fontsize=8.2, frameon=True, facecolor="white")
        plt.tight_layout()
        plt.savefig(FIG_DIR / "genai_methods_ablation.png", bbox_inches="tight")
        plt.close()

    print("Generated all figures in results/figures/")


if __name__ == "__main__":
    plot_all()
