"""
SecureStamp Forensic Backtracking Engine Package.
Handles leaked document ingestion, image preprocessing, multi-layer fingerprint
extraction (QR, Geometric, Experimental Text), error correction, HMAC verification,
batch matching, evidence-based attribution, and investigation report generation.
"""

from .attribution_engine import run_forensic_trace

__all__ = ["run_forensic_trace"]
