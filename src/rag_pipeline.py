
from pathlib import Path

import chromadb
from sentence_transformers import SentenceTransformer

BASE_DIR = Path(__file__).resolve().parent.parent
DB_DIR = BASE_DIR / "chroma_db"

MODEL_NAME = "sentence-transformers/all-MiniLM-L6-v2"


def search_threat(query, top_k=5):

    print("\nLoading CyberGuard AI knowledge base...")

    model = SentenceTransformer(MODEL_NAME)

    client = chromadb.PersistentClient(
        path=str(DB_DIR)
    )

    collection = client.get_collection(
        name="mitre_attack"
    )

    query_embedding = model.encode(
        query,
        normalize_embeddings=True
    ).tolist()

    results = collection.query(
        query_embeddings=[query_embedding],
        n_results=top_k,
        include=["documents", "metadatas", "distances"]
    )

    print("\nSecurity Alert:", query)
    print("\nTop Matching MITRE ATT&CK Techniques:\n")

    for i in range(len(results["ids"][0])):

        metadata = results["metadatas"][0][i]
        distance = results["distances"][0][i]

        print(f"Rank {i + 1}")
        print("Technique ID:", metadata["technique_id"])
        print("Technique Name:", metadata["name"])
        print("Cosine Similarity:", round(1 - distance, 4))
        print("Reference:", metadata["url"])
        print("-" * 50)


if __name__ == "__main__":

    alert = (
        "Multiple failed SSH login attempts were detected "
        "from the same IP address. An attacker may be "
        "trying different passwords to gain access."
    )

    search_threat(alert)
