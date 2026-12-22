"""Generate report figures into docs/figures/ (metrics, drift, topology, pipeline).

Run: python docs/make_figures.py
Colours use the Okabe-Ito colour-blind-safe palette; bar values are labelled
directly so the figures stay readable in grayscale and for CVD readers.
"""

import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch

OUT = os.path.join("docs", "figures")
os.makedirs(OUT, exist_ok=True)

# Okabe-Ito (validated colour-blind-safe)
BLUE, ORANGE, GREEN, VERM, GREY = "#0072B2", "#E69F00", "#009E73", "#D55E00", "#6b6b6b"
INK = "#1f1a0b"
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 11,
                     "axes.edgecolor": "#bbb", "text.color": INK,
                     "axes.labelcolor": INK, "xtick.color": INK, "ytick.color": INK})


def _label_bars(ax, bars, fmt="{:.2f}"):
    for b in bars:
        h = b.get_height()
        ax.text(b.get_x() + b.get_width() / 2, h + 0.012, fmt.format(h),
                ha="center", va="bottom", fontsize=8, color=INK)


def fig_metrics():
    models = ["Gradient\nBoosting", "Random\nForest", "Logistic\nRegression", "Rule\nbaseline"]
    metrics = ["Accuracy", "Precision", "Recall", "F1"]
    colours = [BLUE, ORANGE, GREEN, VERM]
    data = {
        "Accuracy":  [0.846, 0.834, 0.800, 0.589],
        "Precision": [0.779, 0.760, 0.692, 0.438],
        "Recall":    [0.857, 0.857, 0.900, 0.100],
        "F1":        [0.816, 0.805, 0.783, 0.163],
    }
    x = range(len(models))
    w = 0.2
    fig, ax = plt.subplots(figsize=(8, 4.5))
    for i, m in enumerate(metrics):
        bars = ax.bar([p + (i - 1.5) * w for p in x], data[m], w,
                      label=m, color=colours[i], edgecolor="white", linewidth=0.8)
        _label_bars(ax, bars)
    ax.set_xticks(list(x))
    ax.set_xticklabels(models)
    ax.set_ylim(0, 1.05)
    ax.set_ylabel("Score")
    ax.set_title("Model performance on the held-out test set (175 pages: 70 phishing, 105 legit)",
                 color=INK, fontsize=11)
    ax.legend(ncol=4, loc="upper center", bbox_to_anchor=(0.5, -0.12), frameon=False)
    ax.grid(axis="y", color="#e5e5e5", linewidth=0.8)
    ax.set_axisbelow(True)
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    fig.tight_layout()
    fig.savefig(os.path.join(OUT, "fig_metrics.png"), dpi=150, bbox_inches="tight")
    plt.close(fig)


def fig_drift():
    groups = ["Random split\n(no time gap)", "Temporal split\n(old → new phishing)"]
    metrics = ["Accuracy", "Precision", "Recall", "F1"]
    colours = [BLUE, ORANGE, GREEN, VERM]
    data = {
        "Accuracy":  [0.690, 0.611],
        "Precision": [0.616, 0.483],
        "Recall":    [0.973, 0.976],
        "F1":        [0.755, 0.646],
    }
    x = range(len(groups))
    w = 0.2
    fig, ax = plt.subplots(figsize=(7, 4.5))
    for i, m in enumerate(metrics):
        bars = ax.bar([p + (i - 1.5) * w for p in x], data[m], w,
                      label=m, color=colours[i], edgecolor="white", linewidth=0.8)
        _label_bars(ax, bars)
    ax.set_xticks(list(x))
    ax.set_xticklabels(groups)
    ax.set_ylim(0, 1.08)
    ax.set_ylabel("Score")
    ax.set_title("Drift: accuracy and precision fall on newer phishing URLs", color=INK)
    ax.legend(ncol=4, loc="upper center", bbox_to_anchor=(0.5, -0.12), frameon=False)
    ax.grid(axis="y", color="#e5e5e5", linewidth=0.8)
    ax.set_axisbelow(True)
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    fig.tight_layout()
    fig.savefig(os.path.join(OUT, "fig_drift.png"), dpi=150, bbox_inches="tight")
    plt.close(fig)


def _box(ax, xy, w, h, text, fc, ec=INK):
    ax.add_patch(FancyBboxPatch(xy, w, h, boxstyle="round,pad=0.02,rounding_size=0.08",
                                fc=fc, ec=ec, linewidth=1.3))
    ax.text(xy[0] + w / 2, xy[1] + h / 2, text, ha="center", va="center",
            fontsize=9.5, color=INK)


def _arrow(ax, p1, p2, text=""):
    ax.add_patch(FancyArrowPatch(p1, p2, arrowstyle="-|>", mutation_scale=16,
                                 color=GREY, linewidth=1.4))
    if text:
        ax.text((p1[0] + p2[0]) / 2, (p1[1] + p2[1]) / 2 + 0.12, text,
                ha="center", va="bottom", fontsize=8, color=GREY)


def fig_topology():
    fig, ax = plt.subplots(figsize=(8, 4.8))
    ax.set_xlim(0, 10)
    ax.set_ylim(0, 6)
    ax.axis("off")
    # VM boundary
    ax.add_patch(FancyBboxPatch((0.3, 0.3), 9.4, 5.4, boxstyle="round,pad=0.02,rounding_size=0.1",
                                fc="#FFFDF5", ec="#E6B800", linewidth=2, linestyle="--"))
    ax.text(5, 5.45, "Lab Kali VM  ·  192.168.0.102  ·  no other hosts targeted, synthetic credentials only",
            ha="center", fontsize=9.5, color="#8A6100", weight="bold")
    _box(ax, (0.9, 3.2), 2.6, 1.3, "DVWA (target)\nDocker · 127.0.0.1:4280\nlogin.php", "#DDF5E3")
    _box(ax, (6.5, 3.2), 2.6, 1.3, "SET (attacker)\nCredential harvester\nhttp://192.168.0.102", "#FDE1DF")
    _box(ax, (3.7, 3.2), 2.6, 1.3, "Analyst browser\nsubmits synthetic\ncredentials", "#FFE9A8")
    _box(ax, (2.2, 0.8), 5.6, 1.3,
         "Phish-Hunter defence: collector → features (URL/HTML/domain) →\nmodel → website :5000 + CLI", "#EAF2FF")
    _arrow(ax, (3.5, 3.85), (3.7, 3.85), "clone login")
    _arrow(ax, (6.3, 3.85), (6.5, 3.85), "harvest")
    _arrow(ax, (6.5, 3.6), (4.9, 2.1), "")
    fig.savefig(os.path.join(OUT, "fig_topology.png"), dpi=150, bbox_inches="tight")
    plt.close(fig)


def fig_pipeline():
    fig, ax = plt.subplots(figsize=(11, 2.6))
    ax.set_xlim(0, 13.4)
    ax.set_ylim(0, 2.4)
    ax.axis("off")
    stages = [
        ("OpenPhish\n+ Tranco\n~2000 URLs", "#FFE9A8"),
        ("Safe fetch\nGET · 1/s\nSSRF-guarded", "#EAF2FF"),
        ("Features\nURL · HTML\ndomain", "#DDF5E3"),
        ("Train\nGB/RF/LR\n+ drift", "#FDE1DF"),
        ("Model\nwebsite\n+ CLI", "#E8E8FF"),
    ]
    w, gap, y, h = 2.1, 0.5, 0.5, 1.3
    for i, (text, fc) in enumerate(stages):
        x = 0.2 + i * (w + gap)
        ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.02,rounding_size=0.08",
                                    fc=fc, ec=INK, linewidth=1.3))
        ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=9, color=INK)
        if i < len(stages) - 1:
            _arrow(ax, (x + w + 0.03, y + h / 2), (x + w + gap - 0.03, y + h / 2))
    ax.text(6.7, 2.2, "Defence pipeline (ml/ package)", ha="center", fontsize=11, color=INK, weight="bold")
    fig.savefig(os.path.join(OUT, "fig_pipeline.png"), dpi=150, bbox_inches="tight")
    plt.close(fig)


if __name__ == "__main__":
    fig_metrics()
    fig_drift()
    fig_topology()
    fig_pipeline()
    print("Saved figures to", OUT)
    for f in sorted(os.listdir(OUT)):
        print(" -", f)
