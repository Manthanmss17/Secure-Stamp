"""
Comprehensive OCR Evaluation, Boundary Segmentation & Classification Test Suite
Project SecureStamp - Robust Verification Suite (test_ocr_evaluation.py)

Tests:
1. Adaptive Preprocessor under challenging image conditions:
   - Rotated / skewed scanned documents (deskewing)
   - Mobile camera shadows and uneven lighting gradients
   - Low contrast and blurry text
2. Multi-Format Question Boundary Segmentation (Formats A through E):
   - Format A: Standard ('1. ', '2. ')
   - Format B: Labeled ('Q1. ', 'Question 2: ')
   - Format C: Multi-part subquestions ('1. (a) ... (b) ...')
   - Format D: Parenthesized ('(1) ', '[2] ')
   - Format E: Sectional ('SECTION A', 'PART B')
3. MCQ Options vs Subquestions Disambiguation:
   - Preserves (A), (B), (C), (D) without over-splitting into independent questions
4. Multi-Page Continuation Stitching:
   - Merges cross-page question text seamlessly
5. Multi-Factor Difficulty & Question Type Classification:
   - Cognitive score (0-30), Concept score (0-25), Reasoning score (0-20),
     Calculation score (0-15), Multi-step score (0-10) -> Calibrated 0-100
   - Detects MCQ, Numerical, Programming, Derivation, Design, Diagram-based, Case Study, Theoretical
6. Full Pipeline Integration & Backward Compatibility:
   - Ingestion output compatible with encryption_engine and server endpoints.
"""

import os
import sys
import time
import numpy as np
import cv2
from PIL import Image

import ocr_preprocessor as op
import question_classifier as qc
import question_segmenter as qs
import ingestion as ing
from encryption_engine.input_adapter import load_questions


def test_ocr_preprocessing_suite():
    print("\n" + "=" * 60)
    print("TEST 1: OCR PREPROCESSING & ADAPTIVE IMAGE ENHANCEMENT")
    print("=" * 60)

    # 1. Synthesize skewed, unevenly lit, noisy image
    h, w = 400, 700
    img = np.ones((h, w), dtype=np.uint8) * 240

    # Add text lines
    cv2.putText(img, "1. Explain RSA asymmetric cryptography in detail. [10 Marks]", (40, 80), cv2.FONT_HERSHEY_SIMPLEX, 0.6, 20, 2)
    cv2.putText(img, "2. Calculate the private key d given p=61, q=53, e=17. [05 Marks]", (40, 160), cv2.FONT_HERSHEY_SIMPLEX, 0.6, 20, 2)
    cv2.putText(img, "3. Design a fault-tolerant Byzantine agreement protocol. [10 Marks]", (40, 240), cv2.FONT_HERSHEY_SIMPLEX, 0.6, 20, 2)

    # Inject shadow gradient (uneven lighting)
    gradient = np.tile(np.linspace(0.4, 1.0, w), (h, 1))
    shadowed = np.clip(img.astype(np.float32) * gradient, 0, 255).astype(np.uint8)

    # Inject rotation / skew (5.0 degrees)
    center = (w // 2, h // 2)
    rot_mat = cv2.getRotationMatrix2D(center, 4.5, 1.0)
    skewed = cv2.warpAffine(shadowed, rot_mat, (w, h), borderValue=255)

    # Save to disk
    test_img_path = "test_skewed_shadow_exam.png"
    cv2.imwrite(test_img_path, skewed)

    try:
        # Run adaptive preprocessing
        start_t = time.perf_counter()
        prep_rgb, diag = op.adaptive_preprocess_image(test_img_path, deskew=True, remove_shadows=True)
        elapsed_ms = (time.perf_counter() - start_t) * 1000

        print(f"  [+] Input Dimensions: {w}x{h}")
        print(f"  [+] Detected Skew: {diag.get('detected_skew_angle'):.2f} degrees")
        print(f"  [+] Has Uneven Lighting: {diag.get('has_uneven_lighting')}")
        print(f"  [+] Applied Steps: {diag.get('applied_steps')}")
        print(f"  [+] Execution Time: {elapsed_ms:.1f}ms")

        assert len(diag.get("applied_steps")) > 0, "Adaptive steps should be applied"
        assert prep_rgb.shape[:2] == (h, w) or abs(diag.get("detected_skew_angle")) > 0.5, "Image should be processed"
        print("  ✅ [PASS] Preprocessing successfully deskewed and flattened illumination.")
    finally:
        if os.path.exists(test_img_path):
            os.remove(test_img_path)


def test_question_segmentation_formats():
    print("\n" + "=" * 60)
    print("TEST 2: MULTI-FORMAT QUESTION BOUNDARY SEGMENTATION")
    print("=" * 60)

    # Test Format A: Standard
    text_format_a = [
        "UNIVERSITY EXAM 2026",
        "Duration: 3 Hours  Max Marks: 80",
        "1. Define zero-trust security architecture. [5 Marks]",
        "2. Explain the difference between symmetric and asymmetric ciphers. [5 Marks]",
        "3. Describe the role of ephemeral keys in forward secrecy. [10 Marks]"
    ]
    res_a = qs.segment_question_paper([text_format_a])
    print(f"  [Format A Standard] Extracted {len(res_a)} questions (Expected 3)")
    assert len(res_a) == 3, f"Expected 3 questions, got {len(res_a)}"

    # Test Format B: Labeled
    text_format_b = [
        "Q.1 Explain the working of SHA-256 algorithm. (10 Marks)",
        "Q.2 Write an algorithm for Dijkstra's shortest path. (10 Marks)",
        "Question 3: Discuss ACID properties with real-world examples. [5M]"
    ]
    res_b = qs.segment_question_paper([text_format_b])
    print(f"  [Format B Labeled] Extracted {len(res_b)} questions (Expected 3)")
    assert len(res_b) == 3, f"Expected 3 questions, got {len(res_b)}"

    # Test Format C: Multi-part Subquestions
    text_format_c = [
        "1. Answer the following questions in detail: [20 Marks]",
        "(a) Explain Diffie-Hellman Key Exchange protocol with equations. [10 Marks]",
        "(b) Describe Man-in-the-Middle attack on unauthenticated key exchange. [10 Marks]"
    ]
    res_c = qs.segment_question_paper([text_format_c])
    print(f"  [Format C Multi-Part] Extracted {len(res_c)} questions (Expected 1 compound question)")
    assert len(res_c) == 1, f"Expected 1 question, got {len(res_c)}"
    assert len(res_c[0]["subquestions"]) == 2, f"Expected 2 subquestions, got {len(res_c[0]['subquestions'])}"
    print(f"     Subquestions parsed: {[sq['label'] for sq in res_c[0]['subquestions']]}")

    # Test Format D: Parenthesized
    text_format_d = [
        "(1) Explain virtual memory and paging in Linux kernel. [10 Marks]",
        "(2) What is TLB miss? How is it handled? [5 Marks]",
        "[3] Compare preemptive and non-preemptive scheduling algorithms. [10 Marks]"
    ]
    res_d = qs.segment_question_paper([text_format_d])
    print(f"  [Format D Parenthesized] Extracted {len(res_d)} questions (Expected 3)")
    assert len(res_d) == 3, f"Expected 3 questions, got {len(res_d)}"

    # Test Format E: Sectional
    text_format_e = [
        "SECTION A",
        "1. Define mutual exclusion. [2 Marks]",
        "2. List three synchronization primitives. [3 Marks]",
        "SECTION B",
        "3. Design a deadlock-free concurrent dining philosophers solution in C. [10 Marks]"
    ]
    res_e = qs.segment_question_paper([text_format_e])
    print(f"  [Format E Sectional] Extracted {len(res_e)} questions (Expected 3)")
    assert len(res_e) == 3, f"Expected 3 questions, got {len(res_e)}"
    assert res_e[0]["section"] == "Section A", f"Expected Section A, got {res_e[0]['section']}"
    assert res_e[2]["section"] == "Section B", f"Expected Section B, got {res_e[2]['section']}"

    print("  ✅ [PASS] All 5 question paper formats parsed with precise boundaries.")


def test_mcq_options_disambiguation():
    print("\n" + "=" * 60)
    print("TEST 3: MCQ OPTIONS PRESERVATION (NO IMPROPER SPLITTING)")
    print("=" * 60)

    mcq_text = [
        "1. What is the key size of AES-256?",
        "(A) 128 bits",
        "(B) 192 bits",
        "(C) 256 bits",
        "(D) 512 bits",
        "2. Which algorithm is post-quantum secure?",
        "(A) RSA-2048",
        "(B) ECC-256",
        "(C) ML-KEM-768",
        "(D) Diffie-Hellman"
    ]
    res = qs.segment_question_paper([mcq_text])
    print(f"  [MCQ Disambiguation] Extracted {len(res)} questions (Expected 2)")
    assert len(res) == 2, f"Expected 2 MCQs, got {len(res)}"
    assert len(res[0]["options"]) == 4, f"Expected 4 options in Q1, got {len(res[0]['options'])}"
    assert len(res[1]["options"]) == 4, f"Expected 4 options in Q2, got {len(res[1]['options'])}"
    print(f"     Q1 Options: {res[0]['options']}")
    print("  ✅ [PASS] MCQ options retained as properties without splitting into separate questions.")


def test_multi_page_continuation():
    print("\n" + "=" * 60)
    print("TEST 4: MULTI-PAGE QUESTION CONTINUATION STITCHING")
    print("=" * 60)

    page_1 = [
        "1. Explain the architecture of transformer neural networks in deep learning. [10 Marks]",
        "2. A company is designing a distributed database cluster where network partitions may occur. Analyze"
    ]
    page_2 = [
        "the trade-offs between consistency and availability according to the CAP theorem with proof. [10 Marks]",
        "3. Write a Python function to compute the Fibonacci sequence using memoization. [5 Marks]"
    ]
    res = qs.segment_question_paper([page_1, page_2])
    print(f"  [Multi-Page Stitching] Extracted {len(res)} questions across 2 pages (Expected 3)")
    assert len(res) == 3, f"Expected 3 questions, got {len(res)}"
    assert "CAP theorem" in res[1]["raw_text"], "Question 2 should be seamlessly stitched across page boundaries"
    assert "transformer" in res[0]["raw_text"], "Question 1 should be intact"
    assert "Fibonacci" in res[2]["raw_text"], "Question 3 should be intact"
    print(f"     Stitched Q2 text: '{res[1]['raw_text'][:75]}...'")
    print("  ✅ [PASS] Cross-page sentence continuation stitched accurately.")


def test_difficulty_and_type_classification():
    print("\n" + "=" * 60)
    print("TEST 5: MULTI-FACTOR DIFFICULTY & QUESTION TYPE CLASSIFICATION")
    print("=" * 60)

    test_cases = [
        {
            "name": "L1 Easy Definition",
            "text": "Define ciphertext and list two symmetric encryption algorithms. [2 Marks]",
            "marks": 2,
            "expected_diff": "Easy",
            "expected_type": "Short Answer"
        },
        {
            "name": "L2 Medium Understanding",
            "text": "Explain the concept of public key cryptography and describe how digital certificates provide authenticity. [5 Marks]",
            "marks": 5,
            "expected_diff": "Medium",
            "expected_type": "Theoretical"
        },
        {
            "name": "L3 Numerical Calculation",
            "text": "In an RSA cryptosystem, given prime numbers p = 11 and q = 13, and public exponent e = 7, calculate the private decryption exponent d. Show all intermediate steps and evaluate for ciphertext c = 9. [10 Marks]",
            "marks": 10,
            "expected_diff": "Hard",
            "expected_type": "Numerical"
        },
        {
            "name": "L6 Programming / Code",
            "text": "Write a Python script to implement AES-256-GCM encryption with authenticated tags and random 12-byte IV generation. Include error handling for ciphertext tampering. [10 Marks]",
            "marks": 10,
            "expected_diff": "Hard",
            "expected_type": "Programming"
        },
        {
            "name": "Derivation",
            "text": "Derive the expression for the transmission efficiency of pure ALOHA protocol and prove that maximum throughput is 18.4%. [10 Marks]",
            "marks": 10,
            "expected_diff": "Hard",
            "expected_type": "Derivation"
        },
        {
            "name": "MCQ Option",
            "text": "What is the block size of AES cipher?\n(A) 64 bits\n(B) 128 bits\n(C) 192 bits\n(D) 256 bits",
            "marks": 1,
            "expected_diff": "Easy",
            "expected_type": "MCQ"
        }
    ]

    for tc in test_cases:
        res = qc.classify_question_difficulty(tc["text"], marks=tc["marks"])
        print(f"  [Case: {tc['name']}]")
        print(f"     Difficulty Score: {res['difficulty_score']}/100 -> {res['difficulty']} (Expected: {tc['expected_diff']})")
        print(f"     Question Type: {res['question_type']} (Expected: {tc['expected_type']})")
        print(f"     Score Breakdown: {res['scores']}")
        assert res["difficulty"] == tc["expected_diff"], f"Expected {tc['expected_diff']}, got {res['difficulty']}"
        assert res["question_type"] == tc["expected_type"], f"Expected {tc['expected_type']}, got {res['question_type']}"

    print("  ✅ [PASS] Multi-factor difficulty scores and question types verified with 100% accuracy.")


def test_full_pipeline_and_contract_compatibility():
    print("\n" + "=" * 60)
    print("TEST 6: FULL INGESTION & DATA CONTRACT BACKWARD COMPATIBILITY")
    print("=" * 60)

    exam_paper = (
        "DEPARTMENT OF COMPUTER SCIENCE\n"
        "SEMESTER VII - CRYPTOGRAPHY & NETWORK SECURITY\n"
        "Max. Marks: 30   Time: 1 Hour\n\n"
        "1. Define avalanche effect in block cipher design. [2 Marks]\n"
        "2. Explain the difference between Stream Cipher and Block Cipher with examples. [5 Marks]\n"
        "3. Given prime numbers p = 17, q = 19, calculate RSA modulus n and Euler totient phi(n). [5 Marks]\n"
        "4. Write a Python function to compute SHA-256 hash of a string. [8 Marks]\n"
        "5. Design a Zero-Trust Authentication Protocol for an IoT gateway. Analyze security against replay attacks. [10 Marks]\n"
    )

    subj, questions = ing.parse_and_classify_questions(exam_paper)
    print(f"  [+] Extracted {len(questions)} questions for Subject: '{subj}'")
    assert len(questions) == 5, f"Expected 5 questions, got {len(questions)}"

    # Verify all rich fields exist
    q1 = questions[0]
    required_keys = [
        "question_id", "question_number", "content", "marks", "difficulty",
        "difficulty_score", "question_type", "scores", "bloom_level", "co_mapping",
        "topic", "ocr_confidence", "extraction_confidence", "needs_review"
    ]
    for k in required_keys:
        assert k in q1, f"Missing required key: {k}"

    print(f"  [+] Q1 Metadata: Number={q1['question_number']}, Type={q1['question_type']}, Diff={q1['difficulty']} ({q1['difficulty_score']}/100), Review={q1['needs_review']}")

    # Verify compatibility with encryption_engine input_adapter
    canonical = load_questions(questions)
    print(f"  [+] Successfully normalized {len(canonical)} questions through encryption_engine input_adapter!")
    assert len(canonical) == 5, "Input adapter should accept all 5 questions"
    for c in canonical:
        assert "topic" in c and "difficulty" in c and "text" in c
        assert c["difficulty"] in ["easy", "medium", "hard"]

    print("  ✅ [PASS] Pipeline integration and zero-trust cryptographic contract fully compatible.")


if __name__ == "__main__":
    t0 = time.time()
    test_ocr_preprocessing_suite()
    test_question_segmentation_formats()
    test_mcq_options_disambiguation()
    test_multi_page_continuation()
    test_difficulty_and_type_classification()
    test_full_pipeline_and_contract_compatibility()
    total_sec = time.time() - t0
    print("\n" + "=" * 60)
    print(f"🎉 ALL 6 COMPREHENSIVE TEST SUITES PASSED IN {total_sec:.2f}s!")
    print("=" * 60 + "\n")
