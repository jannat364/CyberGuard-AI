
import csv
from pathlib import Path

import chromadb
from sentence_transformers import SentenceTransformer


BASE_DIR = Path(__file__).resolve().parent.parent

DATASET = BASE_DIR / "evaluation" / "test_alerts.csv"
DB_DIR = BASE_DIR / "chroma_db"
RESULTS_DIR = BASE_DIR / "results"

OUTPUT_FILE = RESULTS_DIR / "final_retrieval_results.csv"

RESULTS_DIR.mkdir(exist_ok=True)

MODEL_NAME = "sentence-transformers/all-MiniLM-L6-v2"


def evaluate_retrieval():

    with open(DATASET, newline="", encoding="utf-8") as file:
        alerts = list(csv.DictReader(file))

    if len(alerts) != 40:
        raise ValueError(
            f"Expected 40 test alerts, found {len(alerts)}"
        )

    print("Dataset:", DATASET)
    print("Total test alerts:", len(alerts))

    print("Loading embedding model...")

    embedding_model = SentenceTransformer(MODEL_NAME)

    client = chromadb.PersistentClient(
        path=str(DB_DIR)
    )

    collection = client.get_collection("mitre_attack")

    rows = []

    top1_correct = 0
    top3_correct = 0
    top5_correct = 0
    reciprocal_rank_sum = 0

    print("\n" + "=" * 65)
    print("CYBERGUARD AI - FINAL RETRIEVAL EVALUATION")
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
            n_results=5,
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

        hit1 = int(expected in retrieved_ids[:1])
        hit3 = int(expected in retrieved_ids[:3])
        hit5 = int(expected in retrieved_ids[:5])

        top1_correct += hit1
        top3_correct += hit3
        top5_correct += hit5

        reciprocal_rank = 1 / rank if rank else 0
        reciprocal_rank_sum += reciprocal_rank

        print("\nAlert:", alert_id)
        print("Expected:", expected)
        print("Retrieved:", retrieved_ids)
        print("Correct technique rank:", rank)
        print("Found in Top 5:", bool(hit5))

        rows.append({
            "alert_id": alert_id,
            "expected_id": expected,
            "retrieved_ids": ";".join(retrieved_ids),
            "rank": rank,
            "hit_at_1": hit1,
            "hit_at_3": hit3,
            "hit_at_5": hit5,
            "reciprocal_rank": reciprocal_rank
        })

    total = len(alerts)

    with open(
        OUTPUT_FILE,
        "w",
        newline="",
        encoding="utf-8"
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=[
                "alert_id",
                "expected_id",
                "retrieved_ids",
                "rank",
                "hit_at_1",
                "hit_at_3",
                "hit_at_5",
                "reciprocal_rank"
            ]
        )

        writer.writeheader()
        writer.writerows(rows)

    print("\n" + "=" * 65)
    print("FINAL RETRIEVAL PERFORMANCE SUMMARY")
    print("=" * 65)

    print(f"Total alerts: {total}")
    print(f"Top-1 Hit Rate: {top1_correct / total:.2%}")
    print(f"Top-3 Hit Rate: {top3_correct / total:.2%}")
    print(f"Top-5 Hit Rate: {top5_correct / total:.2%}")
    print(f"Mean Reciprocal Rank: {reciprocal_rank_sum / total:.4f}")

    print("\nResults saved to:", OUTPUT_FILE)


if __name__ == "__main__":
    evaluate_retrieval()
