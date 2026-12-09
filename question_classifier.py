"""
Module: Question Classifier & Multi-Factor Difficulty Scorer (question_classifier.py)
Project SecureStamp - Pedagogical Assessment & Difficulty Evaluation Engine

Implements:
1. Multi-factor difficulty scoring on a calibrated 0-100 scale:
   - cognitive_score (0-30): Bloom's Taxonomy verbs and semantic depth
   - concept_score (0-25): Technical term density and domain depth
   - reasoning_score (0-20): Comparative, analytical, and evaluative requirements
   - calculation_score (0-15): Mathematical equations, symbols, formulas, and units
   - multi_step_score (0-10): Sub-parts, compound steps, and sequential dependencies
2. Exact mapping:
   - Easy: 0 - 35
   - Medium: 36 - 65
   - Hard: 66 - 100
3. Question type classification:
   - MCQ, Numerical, Programming, Derivation, Design, Diagram-based, Case Study, Short Answer, Long Answer, Theoretical
4. Confidence scores and transparent score breakdown.
"""

import re
from typing import Dict, Any, Tuple, List, Optional


# ── BLOOM TAXONOMY VERBS ──
BLOOM_LEVEL_DEFINITIONS = {
    "L1-Remember": {
        "difficulty": "Easy",
        "base_cognitive": 18,
        "verbs": {
            "define", "list", "name", "state", "what", "where", "who", "when",
            "label", "identify", "mention", "recall", "match", "quote", "tabulate"
        }
    },
    "L2-Understand": {
        "difficulty": "Medium",
        "base_cognitive": 40,
        "verbs": {
            "explain", "describe", "discuss", "summarize", "clarify", "paraphrase",
            "illustrate", "interpret", "classify", "outline", "differentiate", "distinguish"
        }
    },
    "L3-Apply": {
        "difficulty": "Medium",
        "base_cognitive": 52,
        "verbs": {
            "calculate", "solve", "apply", "demonstrate", "implement", "compute",
            "execute", "construct", "modify", "use", "determine", "employ", "operate"
        }
    },
    "L4-Analyze": {
        "difficulty": "Hard",
        "base_cognitive": 68,
        "verbs": {
            "analyze", "examine", "compare", "contrast", "break down", "categorize",
            "infer", "deconstruct", "investigate", "organize", "audit", "correlate",
            "differentiate between", "distinguish between"
        }
    },
    "L5-Evaluate": {
        "difficulty": "Hard",
        "base_cognitive": 78,
        "verbs": {
            "evaluate", "critique", "assess", "justify", "defend", "judge",
            "measure", "prioritize", "validate", "appraise", "recommend", "verify", "rate"
        }
    },
    "L6-Create": {
        "difficulty": "Hard",
        "base_cognitive": 86,
        "verbs": {
            "design", "formulate", "synthesize", "architect", "develop", "create",
            "compose", "devise", "plan", "build", "optimize", "generate", "derive"
        }
    }
}

# ── TECHNICAL DOMAIN KEYWORDS ──
TECHNICAL_KEYWORDS = {
    # Cryptography & Security
    "cryptography", "encryption", "decryption", "cipher", "ciphertext", "plaintext",
    "aes", "rsa", "ecc", "diffie-hellman", "hash", "sha-256", "signature", "zero-knowledge",
    "zk-snark", "elliptic", "discrete logarithm", "entropy", "nonce", "iv", "mac", "hmac",
    "authentication", "authorization", "mitm", "vulnerability", "exploit", "side-channel",
    "ml-kem", "kyber", "dilithium", "post-quantum",
    # Operating Systems & Systems
    "operating system", "process", "thread", "concurrency", "deadlock", "mutex",
    "semaphore", "virtual memory", "paging", "segmentation", "cache", "tlb",
    "scheduling", "kernel", "syscall", "page fault", "context switch", "file descriptor",
    # Networks
    "tcp", "udp", "ip", "dns", "http", "https", "socket", "packet", "routing",
    "protocol", "bandwidth", "latency", "throughput", "osi", "subnet", "cidr",
    "handshake", "congestion control", "bgp", "arp",
    # Data Structures & Algorithms
    "algorithm", "complexity", "asymptotic", "big-o", "np-complete", "graph", "tree",
    "binary search", "dijkstra", "bellman-ford", "dynamic programming", "recursion",
    "amortized", "hash table", "b-tree", "avl", "trie", "heapsort", "quicksort",
    # Databases & Big Data
    "relational", "normalization", "1nf", "2nf", "3nf", "bcnf", "acid", "transaction",
    "isolation", "indexing", "sql", "query plan", "mapreduce", "hadoop", "spark",
    "olap", "oltp", "data warehouse", "apriori", "k-means", "dbscan",
    # AI & Machine Learning
    "neural network", "backpropagation", "gradient descent", "convolutional",
    "transformer", "attention mechanism", "overfitting", "regularization",
    "hyperparameter", "supervised", "unsupervised", "reinforcement", "eigenvalue",
    # Mathematics & Engineering
    "differential", "integral", "matrix", "determinant", "vector space", "probability",
    "bayes", "markov", "fourier", "laplace", "eigenvector", "boolean algebra"
}

# ── UNITS AND MATH SYMBOLS ──
MATH_SYMBOLS = set("=≠≈≤≥<>±∑∏√∫∂∇∞∝∈∉⊂⊆∪∩×÷^")
UNIT_PATTERNS = re.compile(
    r'\b(?:\d+(?:\.\d+)?)\s*(?:khz|mhz|ghz|hz|kb|mb|gb|tb|bytes?|bits?|ms|ns|μs|sec|seconds?|km|m|cm|mm|kg|g|mg|volts?|v|mv|amperes?|a|ma|ohms?|ω|watts?|w|mw|db|bps|kbps|mbps|gbps|%)\b',
    re.IGNORECASE
)


def compute_cognitive_score(text: str) -> Tuple[int, str]:
    """
    Computes cognitive score (0-30) based on Bloom taxonomy verbs and phrasing.
    Returns (score, best_bloom_level).
    """
    clean = text.lower()
    # Programming code / script creation tasks represent Synthesis and Creation (L6-Create)
    if re.search(r'\b(?:write\s+(?:a\s+)?(?:(?:c|c\+\+|java|python|sql|bash)\s+)?(?:program|script|function|code))\b', clean):
        return 86, "L6-Create"

    words = set(re.findall(r'\b[a-z]{3,}\b', clean))

    matched_levels = {}
    for level, data in BLOOM_LEVEL_DEFINITIONS.items():
        matches = words.intersection(data["verbs"])
        if matches:
            matched_levels[level] = len(matches)

    if matched_levels:
        best_level = max(matched_levels.keys(), key=lambda k: int(k[1]))
        base = BLOOM_LEVEL_DEFINITIONS[best_level]["base_cognitive"]
        bonus = min(6, (matched_levels[best_level] - 1) * 2)
        score = base + bonus
        return score, best_level

    # Heuristic fallback if no explicit verb matched
    if any(q in clean for q in ["how does", "what are the reasons", "justify why"]):
        return 68, "L4-Analyze"
    elif any(q in clean for q in ["calculate", "find the value of", "solve for"]):
        return 52, "L3-Apply"
    elif any(q in clean for q in ["what is", "define", "give an example"]):
        return 18, "L1-Remember"
    elif len(clean) > 250:
        return 68, "L4-Analyze"
    elif len(clean) > 100:
        return 40, "L2-Understand"
    else:
        return 18, "L1-Remember"


def compute_concept_score(text: str) -> int:
    """Computes concept complexity score (0-10) based on technical term density and depth."""
    clean = text.lower()
    matches = 0
    for term in TECHNICAL_KEYWORDS:
        if " " in term:
            if term in clean:
                matches += 2
        else:
            if re.search(rf'\b{re.escape(term)}\b', clean):
                matches += 1

    word_count = len(re.findall(r'\b[a-zA-Z]+\b', clean))
    score = min(7, matches * 2)
    if word_count > 60:
        score += 3
    elif word_count > 30:
        score += 2
    elif word_count > 15:
        score += 1

    return min(10, score)


def compute_reasoning_score(text: str) -> int:
    """
    Computes reasoning complexity score (0-20) based on comparative,
    justificative, and critical evaluation demands.
    """
    clean = text.lower()
    score = 0

    reasoning_patterns = [
        (r'\b(?:compare\s+and\s+contrast|differentiate\s+between|distinguish\s+between)\b', 8),
        (r'\b(?:trade\-?offs?|pros\s+and\s+cons|advantages\s+and\s+disadvantages)\b', 7),
        (r'\b(?:justify\s+your\s+answer|give\s+reasons|support\s+with\s+arguments?)\b', 7),
        (r'\b(?:under\s+what\s+conditions?|under\s+which\s+circumstances?)\b', 6),
        (r'\b(?:what\s+happens\s+if|what\s+would\s+be\s+the\s+effect)\b', 6),
        (r'\b(?:why\s+is\s+|why\s+does\s+|explain\s+why)\b', 5),
        (r'\b(?:critique|appraise|evaluate\s+the\s+feasibility)\b', 8),
        (r'\b(?:with\s+respect\s+to|in\s+terms\s+of)\b', 3)
    ]

    for pat, pts in reasoning_patterns:
        if re.search(pat, clean):
            score += pts

    return min(8, score)


def compute_calculation_score(text: str) -> int:
    """
    Computes calculation complexity score (0-8) based on formulas,
    numerical data, units, and math operators.
    """
    score = 0
    clean = text.lower()

    sym_count = sum(1 for ch in text if ch in MATH_SYMBOLS)
    if sym_count >= 5:
        score += 4
    elif sym_count >= 2:
        score += 2
    elif sym_count >= 1:
        score += 1

    unit_matches = UNIT_PATTERNS.findall(text)
    if len(unit_matches) >= 3:
        score += 3
    elif len(unit_matches) >= 1:
        score += 2

    calc_keywords = [
        "calculate", "compute", "solve", "determine the value", "find the",
        "derive the formula", "evaluate the integral", "probability of", "given that"
    ]
    if any(k in clean for k in calc_keywords):
        score += 3

    nums = re.findall(r'\b\d+(?:\.\d+)?\b', text)
    if len(nums) >= 4:
        score += 2
    elif len(nums) >= 2:
        score += 1

    return min(8, score)


def compute_multi_step_score(text: str, subquestion_count: int = 0) -> int:
    """
    Computes multi-step complexity score (0-6) for compound requirements
    or multi-part subquestions.
    """
    score = 0
    clean = text.lower()

    if subquestion_count >= 3:
        score += 5
    elif subquestion_count >= 2:
        score += 3

    compound_phrases = [
        "hence find", "hence determine", "also calculate", "also explain",
        "first determine", "and show that", "step by step", "then find",
        "in addition to"
    ]
    for cp in compound_phrases:
        if cp in clean:
            score += 2

    return min(6, score)


def detect_question_type(text: str, marks: int = 5, has_options: bool = False, sub_count: int = 0) -> str:
    """
    Classifies question type:
    MCQ, Numerical, Programming, Derivation, Design, Diagram-based, Case Study, Short Answer, Long Answer, Theoretical.
    """
    clean = text.lower()

    # 1. Multiple Choice Question
    if has_options or bool(re.search(r'\([A-Da-d]\)\s+[A-Za-z0-9]', text) and re.search(r'\([B-Db-d]\)\s+[A-Za-z0-9]', text)):
        return "MCQ"

    # 2. Programming / Code
    code_indicators = [
        r'\b(?:write\s+(?:a\s+)?(?:(?:c|c\+\+|java|python|sql|bash|assembly)\s+)?(?:program|function|script|query|algorithm|code))\b',
        r'\b(?:def\s+[a-z_]|class\s+[A-Z]|#include|int\s+main|void\s+[a-z_])\b',
        r'\b(?:pseudo\-?code|time\s+complexity\s+of)\b',
        r'\b(?:SELECT\s+.*\s+FROM\s+.*|INSERT\s+INTO|CREATE\s+TABLE)\b'
    ]
    if any(re.search(pat, text, re.I) for pat in code_indicators):
        return "Programming"

    # 3. Derivation / Mathematical Proof
    derivation_patterns = [
        r'\b(?:derive\s+(?:the\s+)?(?:expression|equation|formula|relation))\b',
        r'\b(?:prove\s+that|show\s+that|mathematical\s+induction)\b',
        r'\b(?:obtain\s+the\s+expression\s+for)\b'
    ]
    if any(re.search(pat, clean) for pat in derivation_patterns):
        return "Derivation"

    # 4. Numerical Problem
    calc_score = compute_calculation_score(text)
    has_calc_intent = bool(re.search(r'\b(?:calculate|compute|solve|find\s+the\s+value|evaluate\s+for|given\s+that)\b', clean))
    has_numbers = bool(re.search(r'\b\d+\b', text))
    if calc_score >= 5 or (has_calc_intent and has_numbers):
        return "Numerical"

    # 5. Design / System Architecture
    design_patterns = [
        r'\b(?:design\s+(?:a|an)\s+(?:circuit|system|architecture|protocol|fsm|automaton|schema|pipeline))\b',
        r'\b(?:architect\s+(?:a|an)|construct\s+a\s+(?:circuit|state\s+diagram))\b'
    ]
    if any(re.search(pat, clean) for pat in design_patterns):
        return "Design"

    # 6. Diagram-based
    diagram_patterns = [
        r'\b(?:draw\s+(?:a\s+)?(?:neat\s+)?(?:labeled\s+)?(?:diagram|sketch|flowchart|circuit|block\s+diagram))\b',
        r'\b(?:with\s+(?:a\s+)?(?:neat\s+)?diagram\s+explain)\b'
    ]
    if any(re.search(pat, clean) for pat in diagram_patterns):
        return "Diagram-based"

    # 7. Case Study / Scenario Analysis
    case_patterns = [
        r'\b(?:case\s+study|consider\s+a\s+scenario|suppose\s+a\s+company|assume\s+an\s+organization)\b',
        r'\b(?:given\s+the\s+following\s+scenario)\b'
    ]
    if any(re.search(pat, clean) for pat in case_patterns):
        return "Case Study"

    # 8. Mark-based Length heuristics
    if marks <= 2 and len(text.split()) < 25:
        return "Short Answer"
    elif marks >= 10:
        return "Long Answer"

    # 9. Default Theoretical
    return "Theoretical"


def has_multipart_subclauses(text: str) -> bool:
    """Detect whether a prompt contains multi-part sub-clauses (e.g. a) ... b), (i) ... (ii))."""
    if not text:
        return False
    lettered = re.findall(r'(?:^|\n|\s)(?:\(?[a-e]\)|\(?[ivx]{1,4}\))\s+', text, re.IGNORECASE)
    if len(lettered) >= 2:
        return True
    if re.search(r'\n\s*[a-e]\)\s+', text, re.IGNORECASE) and re.search(r'\n\s*[b-e]\)\s+', text, re.IGNORECASE):
        return True
    numbered = re.findall(r'(?:^|\n)\s*\d+[\.\)]\s+', text)
    if len(numbered) >= 2:
        return True
    return False


_SHORT_NOTE_CUE_RE = re.compile(
    r'^\s*(?:write\s+(?:a\s+)?short\s+note(?:\s+on)?|short\s+note(?:\s+on)?|define\b|list\b|state\b|differentiate\s+briefly\b)',
    re.IGNORECASE,
)


def classify_short_note_type(
    text: str,
    marks: int = 5,
    subquestion_count: int = 0,
    has_options: bool = False,
) -> str:
    """
    Classify whether a normalized question is a concise 'short_note' prompt
    or a 'standard' question:
      - Rejects MCQs, sub-questioned blocks, or multi-part sub-clauses as 'standard'.
      - Accepts explicit short-note/definition cues or concise prompts (<= 150 chars, <= 2 sentences)
        as 'short_note' (excluding >= 8M long-answer items unless explicitly tagged as a short note).
    """
    clean = (text or "").strip()
    if not clean or has_options or subquestion_count > 0 or has_multipart_subclauses(clean):
        return "standard"

    sentences = [s for s in re.split(r'[.!?]+(?:\s+|$)', clean) if s.strip()]
    starts_with_explicit_note = bool(
        re.match(r'^\s*(?:write\s+(?:a\s+)?short\s+note\b|short\s+note\b)', clean, re.IGNORECASE)
    )
    if starts_with_explicit_note and len(clean) <= 220 and len(sentences) <= 2:
        return "short_note"

    if marks is not None and marks >= 8:
        return "standard"

    starts_with_cue = bool(_SHORT_NOTE_CUE_RE.match(clean))
    if starts_with_cue and len(clean) <= 200 and len(sentences) <= 2:
        return "short_note"

    if len(clean) <= 150 and len(sentences) <= 2:
        return "short_note"

    return "standard"


def classify_question_difficulty(
    text: str,
    marks: int = 5,
    subquestion_count: int = 0,
    has_options: bool = False
) -> Dict[str, Any]:
    """
    Master difficulty classification and pedagogical scoring:
    - Multi-factor score (0-100)
    - Calibrated difficulty ('Easy', 'Medium', 'Hard')
    - Detected question type
    - Bloom taxonomy level and confidence score
    """
    cog_score, bloom_level = compute_cognitive_score(text)
    con_score = compute_concept_score(text)
    reas_score = compute_reasoning_score(text)
    calc_score = compute_calculation_score(text)
    ms_score = compute_multi_step_score(text, subquestion_count)

    # Base total score (0 to 100)
    raw_total = cog_score + con_score + reas_score + calc_score + ms_score

    # Marks weight adjustment:
    # High marks (e.g. 10 or 15) slightly elevate score; low marks (1-2) slightly moderate it
    marks_adjustment = 0
    if marks >= 12:
        marks_adjustment = 6
    elif marks >= 10:
        marks_adjustment = 4
    elif marks <= 2:
        marks_adjustment = -8
    elif marks <= 4:
        marks_adjustment = -3

    total_score = max(0, min(100, raw_total + marks_adjustment))

    # Calibrate to Easy (0-35), Medium (36-65), Hard (66-100)
    if total_score <= 35:
        difficulty = "Easy"
    elif total_score <= 65:
        difficulty = "Medium"
    else:
        difficulty = "Hard"

    # Question Type
    q_type = detect_question_type(text, marks=marks, has_options=has_options, sub_count=subquestion_count)
    short_note_type = classify_short_note_type(
        text, marks=marks, subquestion_count=subquestion_count, has_options=has_options
    )

    # Difficulty Confidence Calculation
    # Questions near boundary (34-37, 64-67) have slightly lower confidence than clear instances
    distance_to_boundary = min(abs(total_score - 35), abs(total_score - 65))
    if distance_to_boundary >= 15:
        confidence = 0.95
    elif distance_to_boundary >= 8:
        confidence = 0.88
    elif distance_to_boundary >= 4:
        confidence = 0.78
    else:
        confidence = 0.68

    needs_review = confidence < 0.75 or (total_score in range(33, 38) or total_score in range(63, 68))

    return {
        "difficulty": difficulty,
        "difficulty_score": total_score,
        "bloom_level": bloom_level,
        "question_type": q_type,
        "short_note_flag": short_note_type == "short_note",
        "short_note_type": short_note_type,
        "confidence": confidence,
        "needs_review": needs_review,
        "scores": {
            "cognitive_score": cog_score,
            "concept_score": con_score,
            "reasoning_score": reas_score,
            "calculation_score": calc_score,
            "multi_step_score": ms_score,
            "marks_adjustment": marks_adjustment
        }
    }
