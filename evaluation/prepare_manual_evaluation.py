
import pandas as pd
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

RESULTS_DIR = BASE_DIR / "results"
EVAL_DIR = BASE_DIR / "evaluation"

# Load existing evaluation results
results = pd.read_csv(
    RESULTS_DIR / "final_test_results.csv"
)

alerts = pd.read_csv(
    EVAL_DIR / "test_alerts.csv"
)

# Randomly select 10 alerts
# Fixed seed ensures reproducibility
sampled_alerts = alerts.sample(
    n=10,
    random_state=42
)

# Select responses from all three models
manual = results.merge(
    sampled_alerts[
        ["alert_id", "security_alert"]
    ],
    on="alert_id",
    how="inner"
)

manual = manual.sort_values(
    ["alert_id", "model"]
)

# Verify sample size
assert len(manual) == 30

# Manual evaluation criteria
criteria = [
    "evidence_grounding",
    "unsupported_claims",
    "defensive_recommendations",
    "reference_grounding",
    "uncertainty_handling",
    "reviewer_notes"
]

for criterion in criteria:
    manual[criterion] = ""

columns = [
    "alert_id",
    "model",
    "security_alert",
    "expected_id",
    "predicted_id",
    "correct",
    "valid_mitre_id",
    "response",
    "evidence_grounding",
    "unsupported_claims",
    "defensive_recommendations",
    "reference_grounding",
    "uncertainty_handling",
    "reviewer_notes"
]

manual = manual[columns]

output = RESULTS_DIR / "manual_evaluation.csv"

manual.to_csv(
    output,
    index=False,
    encoding="utf-8-sig"
)

print("=" * 50)
print("MANUAL EVALUATION DATASET")
print("=" * 50)

print("Selected alerts:", manual["alert_id"].nunique())
print("Total responses:", len(manual))

for model in ["A", "B", "C"]:
    count = len(manual[manual["model"] == model])
    print(f"Model {model}: {count} responses")

print("\nFile saved to:")
print(output)
