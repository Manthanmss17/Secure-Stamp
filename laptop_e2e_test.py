# laptop_e2e_test.py — same chain the Pi will run, no Pi required
import os, sys, json, base64
from dotenv import load_dotenv

# Enforce UTF-8 stdout encoding on Windows consoles
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

# Ensure encryption_engine is in sys.path
engine_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "encryption_engine")
if engine_dir not in sys.path:
    sys.path.insert(0, engine_dir)

from supabase import create_client
from crypto_core import decrypt_question   # the engine's own function

load_dotenv(".env")   # laptop .env
sb = create_client(os.environ["SUPABASE_URL"], os.environ["SUPABASE_ANON_KEY"])
rows = sb.table("questions").select("*").execute().data
print(f"Fetched {len(rows)} ciphertext rows from vault")

rec = rows[0]
key_data = json.load(open("keys/secret_key.json"))
sk  = base64.b64decode(key_data.get("sk") or key_data.get("secret_key"))  # TEST ONLY: keygen machine
pt  = decrypt_question(rec, sk)
print("✅ DECRYPTED FROM LIVE VAULT:", pt[:80])
