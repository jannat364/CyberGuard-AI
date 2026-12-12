
import pandas as pd
import matplotlib.pyplot as plt
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
RESULTS_DIR = BASE_DIR / "results"
FIGURES_DIR = RESULTS_DIR / "figures"

FIGURES_DIR.mkdir(exist_ok=True)

df = pd.read_csv(
    RESULTS_DIR / "manual_evaluation_reviewed.csv"
)

criteria = [
    "evidence_grounding",
    "unsupported_claims",
    "defensive_recommendations",
    "reference_grounding",
    "uncertainty_handling"
]

# Convert scores to numbers.
# N/A values remain missing.
for criterion in criteria:
    df[criterion] = pd.to_numeric(
        df[criterion],
        errors="coerce"
    )

    if not df[criterion].dropna().isin([0, 1]).all():
        raise ValueError(
            f"Invalid scores in {criterion}"
        )

summary = []

for model in ["A", "B", "C"]:

    subset = df[df["model"] == model]

    row = {
        "model": model,
        "total_responses": len(subset)
    }

    for criterion in criteria:

        row[criterion] = (
            subset[criterion].mean() * 100
        )

        row[criterion + "_assessed"] = (
            subset[criterion].count()
        )

    # 1 means no unsupported claims.
    row["unsupported_claim_rate"] = (
        100 - row["unsupported_claims"]
    )

    summary.append(row)

metrics = pd.DataFrame(summary)

metrics.to_csv(
    RESULTS_DIR / "manual_evaluation_metrics.csv",
    index=False
)

print("=" * 60)
print("AI-ASSISTED QUALITY ASSESSMENT")
print("=" * 60)

print(metrics.round(2).to_string(index=False))

labels = [
    "Model A",
    "Model B",
    "Model C"
]

colors = [
    "#94A3B8",
    "#2563EB",
    "#059669"
]

# Figure 9: Response quality comparison

plot_columns = [
    "evidence_grounding",
    "unsupported_claims",
    "defensive_recommendations",
    "uncertainty_handling"
]

plot_data = metrics.set_index("model")[
    plot_columns
].T

plot_data.columns = labels

plot_data.index = [
    "Evidence grounding",
    "No unsupported claims",
    "Defensive recommendations",
    "Uncertainty handling"
]

ax = plot_data.plot(
    kind="bar",
    figsize=(11, 6),
    color=colors,
    width=0.75
)

ax.set_title("AI Response Quality Comparison")
ax.set_ylabel("Pass Rate (%)")
ax.set_ylim(0, 110)

plt.xticks(rotation=15, ha="right")

for container in ax.containers:
    ax.bar_label(
        container,
        fmt="%.0f%%",
        padding=3
    )

plt.tight_layout()

plt.savefig(
    FIGURES_DIR / "figure_9_response_quality.png",
    dpi=300,
    bbox_inches="tight"
)

plt.close()

# Figure 10: Unsupported claim rate

plt.figure(figsize=(8, 5))

bars = plt.bar(
    labels,
    metrics["unsupported_claim_rate"],
    color=colors
)

plt.title("Unsupported Claim Rate by Model")
plt.ylabel("Responses with Unsupported Claims (%)")
plt.ylim(0, 110)

for bar in bars:

    height = bar.get_height()

    if pd.notna(height):
        plt.text(
            bar.get_x() + bar.get_width() / 2,
            height + 2,
            f"{height:.1f}%",
            ha="center"
        )

plt.tight_layout()

plt.savefig(
    FIGURES_DIR / "figure_10_unsupported_claims.png",
    dpi=300,
    bbox_inches="tight"
)

plt.close()

print("\nFiles successfully generated:")
print("manual_evaluation_metrics.csv")
print("figure_9_response_quality.png")
print("figure_10_unsupported_claims.png")

print("\nNote:")
print("N/A scores are excluded from percentages.")
print("Results represent AI-assisted review.")
