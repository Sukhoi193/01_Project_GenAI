from transformers import AutoTokenizer, AutoModelForSeq2SeqLM   #generates pretrained llm for natural language
from detect_log import detect_threats
from embedding import embed_logs, save_embeddings, load_embeddings  #stores and retrieves similar logs
import numpy as np

# Load Hugging Face LLM
tokenizer = AutoTokenizer.from_pretrained("google/flan-t5-large")
model = AutoModelForSeq2SeqLM.from_pretrained("google/flan-t5-large")

# Cosine similarity for vector DB search
def cosine_similarity(a, b):
    return np.dot(a, b) / (np.linalg.norm(a) * np.linalg.norm(b))

# Search similar logs from vector DB
def search_similar_logs(log, stored_logs, stored_embeddings, top_k=3):
    query_emb = embed_logs([{"message": log}])[0]
    scores = [cosine_similarity(query_emb, emb) for emb in stored_embeddings]
    top_indices = np.argsort(scores)[-top_k:]
    context = " ".join([stored_logs[i]["message"] for i in top_indices])
    return context

# Generate natural language alerts
def generate_alerts(logs):
    alerts = []
    suspicious_logs = detect_threats(logs)
    stored_logs, stored_embeddings = load_embeddings()

    for log in suspicious_logs:
        context = search_similar_logs(log["message"], stored_logs, stored_embeddings) if stored_logs else ""
        input_text = f"Generate a cyber threat alert for log: '{log['message']}' with context: '{context}'"
        inputs = tokenizer(input_text, return_tensors="pt")
        output = model.generate(**inputs, max_length=150)
        alert = tokenizer.decode(output[0], skip_special_tokens=True)
        alerts.append(alert)

    # Save logs to vector DB
    embeddings = embed_logs(logs)
    save_embeddings(logs, embeddings)
    return alerts
