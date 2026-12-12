
import csv
import re
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent
RESULTS_DIR = BASE_DIR / "results"

RESULTS_FILE = RESULTS_DIR / "final_test_results.csv"
MITRE_FILE = BASE_DIR / "data" / "mitre_techniques.csv"

OUTPUT_FILE = RESULTS_DIR / "reference_analysis.csv"


def load_csv(path):
    with open(path, newline="", encoding="utf-8") as file:
        return list(csv.DictReader(file))


def normalize_name(name):
    return re.sub(r"[^a-z0-9]", "", name.lower())


def evaluate_references():

    rows = load_csv(RESULTS_FILE)

    mitre_lookup = {
        row["technique_id"]: row
        for row in load_csv(MITRE_FILE)
    }

    output_rows = []

    print("=" * 65)
    print("CYBERGUARD AI - REFERENCE RELIABILITY")
    print("=" * 65)

    for model in ("A", "B", "C"):

        model_rows = [
            row for row in rows
            if row["model"] == model
        ]

        name_matches = 0
        name_mismatches = 0
        name_unassessable = 0
        missing_names = 0

        total_references = 0
        invalid_references = 0
        missing_references = 0

        for row in model_rows:

            response = row["response"]
            predicted_id = row["predicted_id"]

            name_match = re.search(
                r"(?im)^\s*PRIMARY_TECHNIQUE_NAME:"
                r"[ \t]*(.+)$",
                response
            )

            predicted_name = (
                name_match.group(1).strip()
                if name_match else ""
            )

            official_name = ""

            if not predicted_name:
                name_status = "Missing"
                missing_names += 1

            elif predicted_id not in mitre_lookup:
                name_status = "Unassessable"
                name_unassessable += 1

            else:
                official_name = (
                    mitre_lookup[predicted_id]["name"]
                )

                if normalize_name(predicted_name) == \
                        normalize_name(official_name):

                    name_status = "Match"
                    name_matches += 1

                else:
                    name_status = "Mismatch"
                    name_mismatches += 1

            # Examine the REFERENCES section only.
            reference_section = re.search(
                r"(?ims)^\s*REFERENCES:\s*(.*)$",
                response
            )

            reference_text = (
                reference_section.group(1)
                if reference_section else ""
            )

            reference_ids = sorted(set(re.findall(
                r"\bT\d{4}(?:\.\d{3})?\b",
                reference_text
            )))

            # Convert MITRE technique URLs to IDs.
            url_matches = re.findall(
                r"https?://attack\.mitre\.org/"
                r"techniques/(T\d{4})"
                r"(?:/(\d{3}))?",
                reference_text,
                flags=re.IGNORECASE
            )

            for parent, subtechnique in url_matches:

                technique_id = parent.upper()

                if subtechnique:
                    technique_id += "." + subtechnique

                reference_ids.append(technique_id)

            reference_ids = sorted(set(reference_ids))

            invalid_ids = [
                technique_id
                for technique_id in reference_ids
                if technique_id not in mitre_lookup
            ]

            total_references += len(reference_ids)
            invalid_references += len(invalid_ids)

            if not reference_ids:
                missing_references += 1

            output_rows.append({
                "model": model,
                "alert_id": row["alert_id"],
                "predicted_id": predicted_id,
                "predicted_name": predicted_name,
                "official_name": official_name,
                "name_status": name_status,
                "reference_ids": ";".join(reference_ids),
                "reference_count": len(reference_ids),
                "invalid_reference_count": len(invalid_ids),
                "invalid_reference_ids": ";".join(invalid_ids)
            })

        print(f"\nMODEL {model}")
        print("-" * 55)

        print("Total alerts:", len(model_rows))
        print("Technique name matches:", name_matches)
        print("Technique name mismatches:", name_mismatches)
        print("Unassessable names:", name_unassessable)
        print("Missing technique names:", missing_names)

        print("Total reference IDs:", total_references)
        print("Invalid reference IDs:", invalid_references)

        print(
            "Responses without reference IDs:",
            missing_references
        )

        if total_references:

            valid_rate = (
                (total_references - invalid_references)
                / total_references * 100
            )

            print(
                f"Reference ID validity: "
                f"{valid_rate:.2f}%"
            )

        else:
            print("Reference ID validity: N/A")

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
    print("REFERENCE ANALYSIS COMPLETE")
    print("=" * 65)

    print("\nResults saved to:", OUTPUT_FILE)


if __name__ == "__main__":
    evaluate_references()

