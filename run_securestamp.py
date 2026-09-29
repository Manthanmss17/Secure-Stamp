"""
Deliverable 5: Master Orchestration Script (run_securestamp.py)
Project SecureStamp - Zero-Trust Ephemeral Exam Printing Ecosystem

Orchestrates full workflow:
1. Generates sample exam paper document image
2. Provisions RSA-2048 Station keypair & populates SQLite vault.db via AI Ingestion
3. Starts FastAPI blind vault server in a background thread
4. Runs interactive / automated Edge Node print engine (GPIO key turn, USB PIN auth, Time-Lock, RAM decryption, Thermal print spooling, and os.urandom RAM shredding)
"""

import os
import sys
import io
import time
import threading
import uvicorn
from PIL import Image, ImageDraw

# Enforce UTF-8 stdout encoding for Windows console support
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
elif sys.stdout is not None and hasattr(sys.stdout, "buffer"):
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

import ingestion
from server import app as server_app
import edge_node

SAMPLE_IMAGE_PATH = "./sample_exam.png"


def create_sample_exam_image(path: str = SAMPLE_IMAGE_PATH):
    """Generates a sample exam paper image with Pillow for AI OCR parsing."""
    print("  [📷 OCR] Generating sample exam document image for OCR ingestion...")
    img = Image.new('RGB', (800, 1000), color=(255, 255, 255))
    draw = ImageDraw.Draw(img)

    sample_text = (
        "PROJECT SECURESTAMP OFFICIAL QUESTION BANK\n"
        "SUBJECT: Computer Science\n"
        "VALID_WINDOW: 2026-01-01T00:00:00Z TO 2026-12-31T23:59:59Z\n\n"
        "--- QUESTION BLOCK ---\n"
        "ID: Q-CS-101\n"
        "TOPIC: Cryptography\n"
        "DIFFICULTY: Hard\n"
        "MARKS: 10\n"
        "QUESTION: Explain how Zero-Trust Ephemeral Exam Printing prevents paper leaks.\n"
        "ANSWER: Decrypts only inside RAM disk and shreds memory post print.\n"
        "--- END BLOCK ---\n\n"
        "--- QUESTION BLOCK ---\n"
        "ID: Q-CS-102\n"
        "TOPIC: Operating Systems\n"
        "DIFFICULTY: Medium\n"
        "MARKS: 10\n"
        "QUESTION: Describe how os.urandom memory shredding prevents forensic recovery of tmpfs files.\n"
        "ANSWER: Overwrites raw file blocks with random noise before unlinking file descriptors.\n"
        "--- END BLOCK ---\n\n"
        "--- QUESTION BLOCK ---\n"
        "ID: Q-CS-103\n"
        "TOPIC: Network Security\n"
        "DIFFICULTY: Medium\n"
        "MARKS: 5\n"
        "QUESTION: Define the role of Hardware Key Switch in edge print authorization.\n"
        "ANSWER: Requires physical key turn to complete circuit before decryption is initiated.\n"
        "--- END BLOCK ---\n"
    )

    draw.text((30, 30), sample_text, fill=(0, 0, 0))
    img.save(path)
    print(f"  [📷 OCR] Sample exam image created at {path}")


def start_server_in_background():
    """Starts FastAPI uvicorn server in a background thread."""
    def run_server():
        uvicorn.run(server_app, host="127.0.0.1", port=8000, log_level="error")

    server_thread = threading.Thread(target=run_server, daemon=True)
    server_thread.start()
    print("  [🌐 SERVER] Background Uvicorn server started on http://127.0.0.1:8000")
    time.sleep(1.5)  # Wait for server initialization


def main():
    print("\n" + "="*70)
    print("      PROJECT SECURESTAMP: ZERO-TRUST EXAM PRINTING ENGINE      ")
    print("="*70 + "\n")

    # Step 1: Create sample image document
    create_sample_exam_image()

    # Step 2: Provision Keys & Run AI Ingestion
    print("\n--- PHASE 1: KEY PROVISIONING & AI INGESTION ---")
    ingestion.generate_keypair(pin="1234")
    ingestion.process_document_ocr(SAMPLE_IMAGE_PATH, clear_vault=True)

    # Step 3: Start Blind Server API
    print("\n--- PHASE 2: BLIND VAULT SERVER LAUNCH ---")
    start_server_in_background()

    # Step 4: Run Edge Node Client
    print("\n--- PHASE 3: EDGE PRINT NODE EXECUTION ---")
    # Check if CLI passed flags or default to auto demonstration
    auto_k = "y" if len(sys.argv) <= 1 else sys.argv[1]
    pin_val = "1234" if len(sys.argv) <= 2 else sys.argv[2]
    
    edge_node.run_edge_print_node(auto_key=auto_k, pin=pin_val)


if __name__ == "__main__":
    main()
