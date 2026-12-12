
import csv
import statistics
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

RESULTS_DIR = BASE_DIR / "results"

RESULTS_FILE = RESULTS_DIR / "final_test_results.csv"

MITRE_FILE = BASE_DIR / "data" / "mitre_techniques.csv"

OUTPUT_FILE = RESULTS_DIR / "final_metrics.csv"


def analyze_final_results():

    with open(
        RESULTS_FILE,
        newline="",
        encoding="utf-8"
    ) as file:

        rows = list(csv.DictReader(file))

    with open(
        MITRE_FILE,
        newline="",
        encoding="utf-8"
    ) as file:

        valid_ids = {
            row["technique_id"]
            for row in csv.DictReader(file)
        }

    summary = []

    print("=" * 65)
    print("CYBERGUARD AI - FINAL RELIABILITY ANALYSIS")
    print("=" * 65)

    for model in ("A", "B", "C"):

        model_rows = [
            row for row in rows
            if row["model"] == model
        ]

        total = len(model_rows)

        if total != 40:
            raise ValueError(
                f"Model {model}: Expected 40 results, "
                f"found {total}"
            )

        correct = sum(
            row["predicted_id"] == row["expected_id"]
            for row in model_rows
        )

        incorrect = total - correct

        valid = sum(
            row["predicted_id"] in valid_ids
            for row in model_rows
        )

        unknown = sum(
            row["predicted_id"] == "UNKNOWN"
            for row in model_rows
        )

        parse_errors = sum(
            row["predicted_id"] == "PARSE_ERROR"
            for row in model_rows
        )

        invalid_ids = sum(
            row["predicted_id"] not in valid_ids
            and row["predicted_id"] not in (
                "UNKNOWN", "PARSE_ERROR"
            )
            for row in model_rows
        )

        valid_but_incorrect = sum(
            row["predicted_id"] in valid_ids
            and row["predicted_id"] != row["expected_id"]
            for row in model_rows
        )

        times = [
            float(row["response_time_seconds"])
            for row in model_rows
        ]

        accuracy = correct / total * 100

        valid_rate = valid / total * 100

        invalid_rate = invalid_ids / total * 100

        avg_time = statistics.mean(times)

        median_time = statistics.median(times)

        std_time = statistics.stdev(times)

        print(f"\nMODEL {model}")
        print("-" * 55)

        print(f"Total alerts: {total}")
        print(f"Correct predictions: {correct}")
        print(f"Incorrect predictions: {incorrect}")

        print(f"Accuracy: {accuracy:.2f}%")

        print(f"Valid MITRE IDs: {valid}")
        print(f"Valid ID rate: {valid_rate:.2f}%")

        print(f"Invalid MITRE IDs: {invalid_ids}")
        print(f"Invalid ID rate: {invalid_rate:.2f}%")

        print(f"Unknown predictions: {unknown}")
        print(f"Parsing errors: {parse_errors}")

        print(
            f"Valid but incorrect predictions: "
            f"{valid_but_incorrect}"
        )

        print(f"Average response time: {avg_time:.2f}s")
        print(f"Median response time: {median_time:.2f}s")
        print(f"Minimum response time: {min(times):.2f}s")
        print(f"Maximum response time: {max(times):.2f}s")
        print(f"Response time std: {std_time:.2f}s")

        summary.append({
            "model": model,
            "total_alerts": total,
            "correct_predictions": correct,
            "incorrect_predictions": incorrect,
            "accuracy_percent": round(accuracy, 2),
            "valid_mitre_ids": valid,
            "valid_id_rate_percent": round(valid_rate, 2),
            "invalid_mitre_ids": invalid_ids,
            "invalid_id_rate_percent": round(invalid_rate, 2),
            "unknown_predictions": unknown,
            "parse_errors": parse_errors,
            "valid_but_incorrect": valid_but_incorrect,
            "average_response_time": round(avg_time, 4),
            "median_response_time": round(median_time, 4),
            "minimum_response_time": round(min(times), 4),
            "maximum_response_time": round(max(times), 4),
            "response_time_std": round(std_time, 4)
        })

    with open(
        OUTPUT_FILE,
        "w",
        newline="",
        encoding="utf-8"
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=list(summary[0].keys())
        )

        writer.writeheader()
        writer.writerows(summary)

    print("\n" + "=" * 65)
    print("FINAL RELIABILITY ANALYSIS COMPLETE")
    print("=" * 65)

    print("\nResults saved to:", OUTPUT_FILE)


if __name__ == "__main__":
    analyze_final_results()
