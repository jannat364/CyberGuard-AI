
import csv
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

RESULTS_FILE = BASE_DIR / "results" / "development_results.csv"


def analyze_errors():
    with open(RESULTS_FILE, newline="", encoding="utf-8") as file:
        rows = list(csv.DictReader(file))

    print("=" * 65)
    print("CYBERGUARD AI - DEVELOPMENT ERROR ANALYSIS")
    print("=" * 65)

    for model in ("A", "B", "C"):
        model_rows = [r for r in rows if r["model"] == model]

        errors = [
            r for r in model_rows
            if r["correct"] != "1"
        ]

        invalid = [
            r for r in model_rows
            if r["valid_mitre_id"] != "1"
        ]

        print(f"\nMODEL {model}")
        print(f"Total alerts: {len(model_rows)}")
        print(f"Incorrect predictions: {len(errors)}")
        print(f"Invalid or unparsed primary IDs: {len(invalid)}")

        for r in errors:
            print("-" * 55)
            print("Alert:", r["alert_id"])
            print("Expected:", r["expected_id"])
            print("Predicted:", r["predicted_id"])

    print("\n" + "=" * 65)
    print("ANALYSIS COMPLETE")
    print("=" * 65)


if __name__ == "__main__":
    analyze_errors()
