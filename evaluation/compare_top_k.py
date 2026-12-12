
import csv
from pathlib import Path

import chromadb
from sentence_transformers import SentenceTransformer


BASE_DIR = Path(__file__).resolve().parent.parent

DATASET = BASE_DIR / "evaluation" / "development_alerts.csv"
DB_DIR = BASE_DIR / "chroma_db"
RESULTS_DIR = BASE_DIR / "results"

OUTPUT_FILE = RESULTS_DIR / "top_k_comparison.csv"

TOP_K_VALUES = [3, 5, 10, 15]

RESULTS_DIR.mkdir(exist_ok=True)


def compare_top_k():

    with open(DATASET, newline="", encoding="utf-8") as file:
        alerts = list(csv.DictReader(file))

    print("Loading embedding model...")

    embedding_model = SentenceTransformer(
        "sentence-transformers/all-MiniLM-L6-v2"
    )

    client = chromadb.PersistentClient(
        path=str(DB_DIR)
    )

    collection = client.get_collection("mitre_attack")

    hits = {k: 0 for k in TOP_K_VALUES}
    rows = []

    print("\n" + "=" * 65)
    print("CYBERGUARD AI - TOP-K COMPARISON")
    print("=" * 65)

    for alert in alerts:

        alert_id = alert["alert_id"]
        expected = alert["expected_technique_id"]

        embedding = embedding_model.encode(
            alert["security_alert"],
            normalize_embeddings=True
        ).tolist()

        results = collection.query(
            query_embeddings=[embedding],
            n_results=max(TOP_K_VALUES),
            include=["metadatas", "distances"]
        )

        retrieved_ids = [
            metadata["technique_id"]
            for metadata in results["metadatas"][0]
        ]

        rank = (
            retrieved_ids.index(expected) + 1
            if expected in retrieved_ids
            else 0
        )

        print(f"\nAlert: {alert_id}")
        print(f"Expected: {expected}")
        print(f"Rank: {rank if rank else 'Not found'}")

        row = {
            "alert_id": alert_id,
            "expected_id": expected,
            "rank": rank,
            "retrieved_ids": ";".join(retrieved_ids)
        }

        for k in TOP_K_VALUES:

            hit = int(expected in retrieved_ids[:k])

            hits[k] += hit

            row[f"hit_at_{k}"] = hit

            print(
                f"Top-{k}: "
                f"{'FOUND' if hit else 'NOT FOUND'}"
            )

        rows.append(row)

    with open(
        OUTPUT_FILE,
        "w",
        newline="",
        encoding="utf-8"
    ) as file:

        fieldnames = [
            "alert_id",
            "expected_id",
            "rank",
            "retrieved_ids"
        ] + [
            f"hit_at_{k}" for k in TOP_K_VALUES
        ]

        writer = csv.DictWriter(
            file,
            fieldnames=fieldnames
        )

        writer.writeheader()
        writer.writerows(rows)

    print("\n" + "=" * 65)
    print("TOP-K COMPARISON SUMMARY")
    print("=" * 65)

    total = len(alerts)

    for k in TOP_K_VALUES:

        hit_rate = hits[k] / total

        print(
            f"Top-{k}: "
            f"{hits[k]}/{total} correct | "
            f"Hit Rate = {hit_rate:.2%}"
        )

    print("\nResults saved to:", OUTPUT_FILE)


if __name__ == "__main__":
    compare_top_k()
