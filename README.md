# 🛡️ Project SecureStamp: Blind Zero-Trust Ephemeral Exam Printing Ecosystem

> **Zero-Knowledge Architecture | Ephemeral Printing Engine | Software-Simulated Hardware Security**

Project SecureStamp is a zero-trust, blind-vault exam paper ingestion, encryption, and ephemeral printing ecosystem. Designed for high-security academic and competitive examinations, SecureStamp ensures exam questions remain encrypted until the exact moment of physical print at an isolated edge print station.

---

## 🏗️ System Architecture

```
┌──────────────────────────────┐
│  AI OCR Ingestion Engine     │
│  - PyTesseract / Local OCR   │
│  - Categorization Engine     │
└──────────────┬───────────────┘
               │ Ephemeral Station Key Encryption (AES-GCM-256 + RSA-2048)
               ▼
┌──────────────────────────────┐
│  Central Vault Server        │
│  - Blind SQLite (vault.db)   │
│  - Holds ONLY Encrypted Blobs│
│  - NO Private Keys           │
└──────────────┬───────────────┘
               │ Encrypted Blob + Authorization Challenge
               ▼
┌──────────────────────────────┐
│  Edge Print Station          │
│  🔑 Software GPIO Key Switch  │
│  💾 Software USB Token Auth   │
│  🖨️ Ephemeral Memory Spooler│
│  🔥 Thermal Print Engine     │
│  🔊 Physical Noise Sensor    │
└──────────────────────────────┘
```

---

## 🚀 Deployment Instructions

### 1. 🌐 Deploying Frontend to Vercel
1. Push this repository to GitHub.
2. Log into [Vercel](https://vercel.com) and import the repository.
3. Set **Framework Preset** to `Vite`.
4. Set **Root Directory** to `frontend`.
5. Add Environment Variable:
   - `VITE_API_URL`: `https://your-render-app.onrender.com` (your deployed Render backend URL)
6. Click **Deploy**.

---

### 2. 🐍 Deploying Backend to Render
1. Log into [Render](https://render.com) and click **New > Web Service**.
2. Connect your GitHub repository.
3. Configure the Web Service:
   - **Environment**: `Python 3`
   - **Build Command**: `pip install -r requirements.txt`
   - **Start Command**: `uvicorn server:app --host 0.0.0.0 --port $PORT`
4. Click **Create Web Service**.

---

## 💻 Local Quickstart

### Run Python Server (Backend)
```bash
python server.py
```
*Server runs at `http://localhost:8000`*

### Run React Dashboard (Frontend)
```bash
cd frontend
npm install
npm run dev
```
*Frontend runs at `http://localhost:5173`*

### Run CLI Software Simulation Pipeline
```bash
python run_securestamp.py
```

---

## 🛡️ Key Features

- **Blind Server & Vault:** Central SQLite DB stores raw binary ciphertext blobs only.
- **Hardware-Enforced Logic:** Simulated GPIO key switch, USB authentication token, and thermal printer.
- **Physical Entropy Generator:** Real-time microphone/noise entropy sampling (or fallback pseudo-random noise stream).
- **RAM-Only Ephemeral Memory:** In-memory queue cleared immediately post-print.
- **Tamper-Evident Logs:** Cryptographic hashing of audit trails.
- **Modern React Dashboard:** Glassmorphic UI built with React + Vite + Lucide icons.
