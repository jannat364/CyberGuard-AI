
import csv
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent
RESULTS_DIR = BASE_DIR / "results"

CLASSIFICATION_FILE = (
    RESULTS_DIR / "final_test_results.csv"
)

RETRIEVAL_FILE = (
    RESULTS_DIR / "final_retrieval_results.csv"
)

OUTPUT_FILE = (
    RESULTS_DIR / "combined_error_analysis.csv"
)


def load_csv(path):

    with open(
        path,
        newline="",
        encoding="utf-8"
    ) as file:

        return list(csv.DictReader(file))


def analyze_combined_errors():

    classification_rows = load_csv(
        CLASSIFICATION_FILE
    )

    retrieval_rows = load_csv(
        RETRIEVAL_FILE
    )

    retrieval_lookup = {
        row["alert_id"]: row
        for row in retrieval_rows
    }

    if len(retrieval_lookup) != 40:
        raise ValueError(
            "Expected 40 unique retrieval results."
        )

    output_rows = []

    print("=" * 65)
    print("CYBERGUARD AI - COMBINED ERROR ANALYSIS")
    print("=" * 65)

    for model in ("B", "C"):

        model_rows = [
            row for row in classification_rows
            if row["model"] == model
        ]

        if len(model_rows) != 40:
            raise ValueError(
                f"Model {model}: Expected 40 results."
            )

        if len({
            row["alert_id"] for row in model_rows
        }) != 40:
            raise ValueError("Duplicate alert IDs.")

        correct_retrieved = 0
        correct_not_retrieved = 0
        classification_errors = 0
        retrieval_associated_errors = 0

        for row in model_rows:

            alert_id = row["alert_id"]

            retrieval = retrieval_lookup[alert_id]

            expected = row["expected_id"]
            predicted = row["predicted_id"]

            if expected != retrieval["expected_id"]:
                raise ValueError(
                    f"Label mismatch for {alert_id}"
                )

            retrieved = (
                retrieval["hit_at_5"] == "1"
            )

            correct = predicted == expected

            if correct and retrieved:

                category = "Correct with retrieval"
                correct_retrieved += 1

            elif correct and not retrieved:

                category = "Correct without retrieval hit"
                correct_not_retrieved += 1

            elif not correct and retrieved:

                category = "Classification error"
                classification_errors += 1

            else:

                category = "Retrieval-associated error"
                retrieval_associated_errors += 1

            output_rows.append({
                "model": model,
                "alert_id": alert_id,
                "expected_id": expected,
                "predicted_id": predicted,
                "retrieval_rank": retrieval["rank"],
                "retrieval_hit": int(retrieved),
                "correct": int(correct),
                "error_category": category
            })

        retrieved_total = (
            correct_retrieved + classification_errors
        )

        conditional_accuracy = (
            correct_retrieved / retrieved_total * 100
            if retrieved_total else 0
        )

        print(f"\nMODEL {model}")
        print("-" * 55)

        print("Total alerts:", len(model_rows))

        print(
            "Correct with retrieval:",
            correct_retrieved
        )

        print(
            "Correct without retrieval hit:",
            correct_not_retrieved
        )

        print(
            "Classification errors:",
            classification_errors
        )

        print(
            "Retrieval-associated errors:",
            retrieval_associated_errors
        )

        print(
            "Accuracy when expected ID is retrieved:",
            f"{conditional_accuracy:.2f}%"
        )

    with open(
        OUTPUT_FILE,
        "w",
        newline="",
        encoding="utf-8"
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=list(output_rows[0].keys())
        )

        writer.writeheader()
        writer.writerows(output_rows)

    print("\n" + "=" * 65)
    print("COMBINED ERROR ANALYSIS COMPLETE")
    print("=" * 65)

    print("\nResults saved to:", OUTPUT_FILE)


if __name__ == "__main__":
    analyze_combined_errors()
