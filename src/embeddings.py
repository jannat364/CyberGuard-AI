
import csv
from pathlib import Path

import chromadb
from sentence_transformers import SentenceTransformer

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"

CSV_FILE = DATA_DIR / "mitre_techniques.csv"
DB_DIR = BASE_DIR / "chroma_db"

MODEL_NAME = "sentence-transformers/all-MiniLM-L6-v2"


def create_vector_database():
    print("Loading MITRE ATT&CK techniques...")

    with open(CSV_FILE, "r", encoding="utf-8") as file:
        techniques = list(csv.DictReader(file))

    print("Total techniques:", len(techniques))

    print("Loading embedding model...")
    model = SentenceTransformer(MODEL_NAME)

    documents = []
    ids = []
    metadata = []

    for technique in techniques:
        text = (
            f"Technique: {technique['name']}\n"
            f"MITRE ID: {technique['technique_id']}\n"
            f"Description: {technique['description']}"
        )

        documents.append(text)
        ids.append(technique["technique_id"])

        metadata.append({
            "technique_id": technique["technique_id"],
            "name": technique["name"],
            "url": technique["url"]
        })

    print("Generating embeddings...")

    embeddings = model.encode(
        documents,
        batch_size=32,
        show_progress_bar=True,
        normalize_embeddings=True
    ).tolist()

    print("Creating ChromaDB database...")

    client = chromadb.PersistentClient(
        path=str(DB_DIR)
    )

    collection = client.get_or_create_collection(
        name="mitre_attack",
        metadata={"hnsw:space": "cosine"}
    )

    collection.upsert(
        ids=ids,
        documents=documents,
        embeddings=embeddings,
        metadatas=metadata
    )

    print("\nVector database created successfully!")
    print("Total stored techniques:", collection.count())
    print("Database location:", DB_DIR)


if __name__ == "__main__":
    create_vector_database()

