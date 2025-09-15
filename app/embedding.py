from sentence_transformers import SentenceTransformer
import os
import pickle

MODEL_NAME = "sentence-transformers/all-MiniLM-L6-v2"
DB_PATH = "data/chroma_db/vector_store.pkl"

model = SentenceTransformer(MODEL_NAME)

def embed_logs(logs):
    texts = [log["message"] for log in logs]
    embeddings = model.encode(texts)
    return embeddings

def save_embeddings(logs, embeddings):
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    with open(DB_PATH, "wb") as f:
        pickle.dump({"logs": logs, "embeddings": embeddings}, f)

def load_embeddings():
    if os.path.exists(DB_PATH):
        with open(DB_PATH, "rb") as f:
            data = pickle.load(f)
        return data["logs"], data["embeddings"]
    return [], []
