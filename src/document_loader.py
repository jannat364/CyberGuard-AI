
import json
import csv
from pathlib import Path

# Project paths
BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"

INPUT_FILE = DATA_DIR / "enterprise-attack-20.0.json"
OUTPUT_FILE = DATA_DIR / "mitre_techniques.csv"


def extract_mitre_techniques():
    # Load MITRE ATT&CK JSON dataset
    with open(INPUT_FILE, "r", encoding="utf-8") as file:
        dataset = json.load(file)

    techniques = []

    for obj in dataset.get("objects", []):

        # MITRE attack techniques use attack-pattern objects
        if obj.get("type") != "attack-pattern":
            continue

        # Exclude revoked and deprecated techniques
        if obj.get("revoked", False):
            continue

        if obj.get("x_mitre_deprecated", False):
            continue

        technique_id = ""
        technique_url = ""

        # Find the MITRE ATT&CK technique ID
        for ref in obj.get("external_references", []):
            if ref.get("source_name") == "mitre-attack":
                technique_id = ref.get("external_id", "")
                technique_url = ref.get("url", "")
                break

        if not technique_id:
            continue

        techniques.append({
            "technique_id": technique_id,
            "name": obj.get("name", ""),
            "description": obj.get("description", ""),
            "url": technique_url
        })

    # Save extracted data to CSV
    with open(OUTPUT_FILE, "w", newline="",
              encoding="utf-8") as file:

        writer = csv.DictWriter(
            file,
            fieldnames=[
                "technique_id",
                "name",
                "description",
                "url"
            ]
        )

        writer.writeheader()
        writer.writerows(techniques)

    print("MITRE ATT&CK extraction completed!")
    print("Total techniques extracted:", len(techniques))
    print("CSV saved to:", OUTPUT_FILE)

    print("\nFirst 5 techniques:")

    for technique in techniques[:5]:
        print(
            technique["technique_id"],
            "-",
            technique["name"]
        )


if __name__ == "__main__":
    extract_mitre_techniques()

