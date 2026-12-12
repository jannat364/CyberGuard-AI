
import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent
RESULTS_DIR = BASE_DIR / "results"
FIGURES_DIR = RESULTS_DIR / "figures"

FIGURES_DIR.mkdir(parents=True, exist_ok=True)

metrics = pd.read_csv(
    RESULTS_DIR / "final_metrics.csv"
)

development = pd.read_csv(
    RESULTS_DIR / "development_results.csv"
)

retrieval = pd.read_csv(
    RESULTS_DIR / "final_retrieval_results.csv"
)

combined = pd.read_csv(
    RESULTS_DIR / "combined_error_analysis.csv"
)

references = pd.read_csv(
    RESULTS_DIR / "reference_analysis.csv"
)

models = ["A", "B", "C"]

labels = [
    "LLM Only",
    "Basic RAG",
    "Advanced RAG"
]

colors = [
    "#94A3B8",
    "#2563EB",
    "#059669"
]

metrics = metrics.set_index("model").loc[models]

plt.rcParams.update({
    "font.size": 11,
    "axes.titlesize": 14,
    "axes.labelsize": 12,
    "figure.dpi": 150,
    "axes.spines.top": False,
    "axes.spines.right": False
})


def save_figure(filename):

    plt.tight_layout()

    path = FIGURES_DIR / filename

    plt.savefig(
        path,
        dpi=300,
        bbox_inches="tight"
    )

    plt.close()

    print("Saved:", filename)


def add_labels(bars, suffix="%", decimals=1):

    for bar in bars:

        height = bar.get_height()

        plt.annotate(
            f"{height:.{decimals}f}{suffix}",
            (
                bar.get_x() + bar.get_width() / 2,
                height
            ),
            xytext=(0, 4),
            textcoords="offset points",
            ha="center",
            fontsize=10
        )


# FIGURE 1: Final classification accuracy

plt.figure(figsize=(8, 5))

bars = plt.bar(
    labels,
    metrics["accuracy_percent"],
    color=colors
)

add_labels(bars)

plt.title("Final Classification Accuracy")
plt.ylabel("Accuracy (%)")
plt.ylim(0, 110)

save_figure("figure_1_classification_accuracy.png")


# FIGURE 2: Valid and invalid MITRE IDs

plt.figure(figsize=(8, 5))

x = np.arange(3)
width = 0.35

bars1 = plt.bar(
    x - width / 2,
    metrics["valid_id_rate_percent"],
    width,
    label="Valid IDs",
    color="#2563EB"
)

bars2 = plt.bar(
    x + width / 2,
    metrics["invalid_id_rate_percent"],
    width,
    label="Invalid IDs",
    color="#DC2626"
)

add_labels(bars1)
add_labels(bars2)

plt.xticks(x, labels)
plt.ylabel("Percentage (%)")
plt.title("MITRE Technique ID Reliability")
plt.ylim(0, 115)
plt.legend()

save_figure("figure_2_id_reliability.png")


# FIGURE 3: Response time

plt.figure(figsize=(8, 5))

bars1 = plt.bar(
    x - width / 2,
    metrics["average_response_time"],
    width,
    label="Mean",
    color="#2563EB"
)

bars2 = plt.bar(
    x + width / 2,
    metrics["median_response_time"],
    width,
    label="Median",
    color="#059669"
)

add_labels(bars1, "s", 2)
add_labels(bars2, "s", 2)

plt.xticks(x, labels)
plt.ylabel("Response Time (seconds)")
plt.title("Response Time Comparison")
plt.ylim(0, 6)
plt.legend()

save_figure("figure_3_response_time.png")


# FIGURE 4: Retrieval performance

hit_rates = [
    retrieval["hit_at_1"].mean() * 100,
    retrieval["hit_at_3"].mean() * 100,
    retrieval["hit_at_5"].mean() * 100
]

plt.figure(figsize=(8, 5))

bars = plt.bar(
    ["Top-1", "Top-3", "Top-5"],
    hit_rates,
    color=colors
)

add_labels(bars)

plt.ylabel("Hit Rate (%)")
plt.title("Final Retrieval Performance")
plt.ylim(0, 110)

save_figure("figure_4_retrieval_performance.png")


# FIGURE 5: Development vs final accuracy

dev_accuracy = [
    development[
        development["model"] == model
    ]["correct"].mean() * 100
    for model in models
]

plt.figure(figsize=(8, 5))

bars1 = plt.bar(
    x - width / 2,
    dev_accuracy,
    width,
    label="Development",
    color="#94A3B8"
)

bars2 = plt.bar(
    x + width / 2,
    metrics["accuracy_percent"],
    width,
    label="Final Test",
    color="#2563EB"
)

add_labels(bars1)
add_labels(bars2)

plt.xticks(x, labels)
plt.ylabel("Accuracy (%)")
plt.title("Development vs Final Test Accuracy")
plt.ylim(0, 110)
plt.legend()

save_figure("figure_5_development_vs_final.png")


# FIGURE 6: Combined error analysis

categories = [
    "Correct with retrieval",
    "Correct without retrieval hit",
    "Classification error",
    "Retrieval-associated error"
]

category_labels = [
    "Correct with\nretrieval",
    "Correct without\nretrieval hit",
    "Classification\nerror",
    "Retrieval-associated\nerror"
]

model_b = [
    len(combined[
        (combined["model"] == "B") &
        (combined["error_category"] == category)
    ])
    for category in categories
]

model_c = [
    len(combined[
        (combined["model"] == "C") &
        (combined["error_category"] == category)
    ])
    for category in categories
]

plt.figure(figsize=(10, 5))

positions = np.arange(4)

bars1 = plt.bar(
    positions - width / 2,
    model_b,
    width,
    label="Basic RAG",
    color="#2563EB"
)

bars2 = plt.bar(
    positions + width / 2,
    model_c,
    width,
    label="Advanced RAG",
    color="#059669"
)

add_labels(bars1, "", 0)
add_labels(bars2, "", 0)

plt.xticks(positions, category_labels)
plt.ylabel("Number of Alerts")
plt.title("Combined Retrieval and Classification Analysis")
plt.ylim(0, 30)
plt.legend()

save_figure("figure_6_combined_errors.png")


# FIGURE 7: Technique name matching

name_accuracy = []

for model in models:

    subset = references[
        references["model"] == model
    ]

    rate = (
        (subset["name_status"] == "Match").mean()
        * 100
    )

    name_accuracy.append(rate)

plt.figure(figsize=(8, 5))

bars = plt.bar(
    labels,
    name_accuracy,
    color=colors
)

add_labels(bars)

plt.ylabel("Name Matching Rate (%)")
plt.title("MITRE Technique Name Consistency")
plt.ylim(0, 110)

save_figure("figure_7_name_consistency.png")


# FIGURE 8: Reference ID validity

reference_validity = []

for model in models:

    subset = references[
        references["model"] == model
    ]

    total = subset["reference_count"].sum()

    invalid = subset[
        "invalid_reference_count"
    ].sum()

    rate = (
        (total - invalid) / total * 100
        if total else np.nan
    )

    reference_validity.append(rate)

plt.figure(figsize=(8, 5))

bars = plt.bar(
    labels,
    reference_validity,
    color=colors
)

add_labels(bars)

plt.ylabel("Valid Reference IDs (%)")
plt.title("MITRE Reference ID Validity")
plt.ylim(0, 110)

save_figure("figure_8_reference_validity.png")


print("\n" + "=" * 65)
print("ALL RESEARCH FIGURES GENERATED SUCCESSFULLY")
print("=" * 65)

print("\nTotal figures: 8")
print("Resolution: 300 DPI")
print("Location:", FIGURES_DIR)
