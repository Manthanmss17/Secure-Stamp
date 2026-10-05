"""
SecureStamp - Intelligent Academic & OCR Spell Corrector
Zero-dependency, fast dictionary-based and phonetic/distance typo corrector
for examination questions, OCR scans, and typed teacher inputs.
"""

import re
import difflib
from typing import Tuple, List, Dict, Any

# Common exam, OCR, academic and technical typo dictionary
COMMON_TYPO_MAP = {
    "quetion": "question",
    "quetions": "questions",
    "quesiton": "question",
    "quesitons": "questions",
    "qestion": "question",
    "qestions": "questions",
    "thir": "their",
    "thier": "their",
    "teh": "the",
    "waht": "what",
    "whch": "which",
    "wich": "which",
    "compalsury": "compulsory",
    "compulsary": "compulsory",
    "compulsery": "compulsory",
    "complsory": "compulsory",
    "attemp": "attempt",
    "attemped": "attempted",
    "attemting": "attempting",
    "explane": "explain",
    "explian": "explain",
    "explnation": "explanation",
    "describ": "describe",
    "descripe": "describe",
    "defination": "definition",
    "definaton": "definition",
    "diffrence": "difference",
    "diference": "difference",
    "diferent": "different",
    "diffrent": "different",
    "distingush": "distinguish",
    "distingish": "distinguish",
    "distributd": "distributed",
    "distribute": "distribute",
    "distibuted": "distributed",
    "seperate": "separate",
    "seperation": "separation",
    "paralel": "parallel",
    "parrallel": "parallel",
    "parralel": "parallel",
    "algoritm": "algorithm",
    "algoritms": "algorithms",
    "algortihm": "algorithm",
    "alogrithm": "algorithm",
    "protcol": "protocol",
    "protcols": "protocols",
    "protocal": "protocol",
    "encription": "encryption",
    "encrytion": "encryption",
    "decripshon": "decryption",
    "decrytion": "decryption",
    "cryptograhy": "cryptography",
    "cryptogaphy": "cryptography",
    "architechture": "architecture",
    "archtecture": "architecture",
    "systm": "system",
    "systms": "systems",
    "modle": "model",
    "modles": "models",
    "charateristics": "characteristics",
    "charactristics": "characteristics",
    "charcteristics": "characteristics",
    "databse": "database",
    "datbase": "database",
    "relasionship": "relationship",
    "comunication": "communication",
    "comunicaton": "communication",
    "asymetric": "asymmetric",
    "symetric": "symmetric",
    "authetication": "authentication",
    "authenticaion": "authentication",
    "authorizaton": "authorization",
    "implment": "implement",
    "impliment": "implement",
    "implmentation": "implementation",
    "desing": "design",
    "calulate": "calculate",
    "calculat": "calculate",
    "diagam": "diagram",
    "diagrame": "diagram",
    "transmision": "transmission",
    "hierarcy": "hierarchy",
    "occurance": "occurrence",
    "privilege": "privilege",
    "privelege": "privilege",
    "vulnerablity": "vulnerability",
    "vulnerabilites": "vulnerabilities",
    "funtion": "function",
    "funtions": "functions",
    "operatng": "operating",
    "procces": "process",
    "proccess": "process",
    "proccessor": "processor",
    "scheldue": "schedule",
    "schedulling": "scheduling",
    "memmory": "memory",
    "sandbok": "sandbox",
    "ephemaral": "ephemeral",
    "ephemerel": "ephemeral",
    "artifical": "artificial",
    "inteligence": "intelligence",
    "intellegence": "intelligence",
    "entrophy": "entropy",
    "entroy": "entropy",
    "signatue": "signature",
    "signatur": "signature",
    "certifcate": "certificate",
    "valdated": "validated",
    "verifcation": "verification",
    "verfy": "verify",
    "analize": "analyze",
    "evaluvate": "evaluate",
    "critisize": "criticize",
    "comapare": "compare",
    "clasify": "classify",
    "sumarize": "summarize",
    "illstrate": "illustrate",
    "catagorize": "categorize",
    "optmize": "optimize",
    "optmization": "optimization",
    "aplication": "application",
    "aplications": "applications",
}

# OCR-specific cleanup mappings
OCR_FIXES = [
    (r'\b0f\b', 'of'),
    (r'\b1n\b', 'in'),
    (r'\bth1s\b', 'this'),
    (r'\bth4t\b', 'that'),
    (r'\bwh1ch\b', 'which'),
    (r'([a-zA-Z])\s*,\s*([a-zA-Z])', r'\1, \2'),
    (r'([a-zA-Z])\s*\.\s*([A-Z])', r'\1. \2'),
    (r'\s{2,}', ' '),
]

def autocorrect_word(word: str) -> Tuple[str, bool]:
    """Corrects a single word if it matches a known typo."""
    lower = word.lower()
    
    # Preserve casing pattern (Title case, UPPERCASE, lowercase)
    if lower in COMMON_TYPO_MAP:
        corrected = COMMON_TYPO_MAP[lower]
        if word.isupper():
            return corrected.upper(), True
        elif word.istitle():
            return corrected.capitalize(), True
        else:
            return corrected, True

    return word, False


def autocorrect_text(text: str) -> Tuple[str, List[Dict[str, str]]]:
    """
    Performs full text auto-correction for questions:
    - Fixes common spelling mistakes.
    - Normalizes OCR spacing and punctuation.
    - Preserves mathematical symbols, acronyms, formulas, and CO/Bloom tags.
    Returns: (corrected_text, list_of_corrections)
    """
    if not text or not text.strip():
        return text, []

    corrections: List[Dict[str, str]] = []
    seen_corrections = set()

    # Step 1: Tokenize by word boundaries while preserving punctuation
    def replace_word(match):
        w = match.group(0)
        # Skip pure acronyms like AES, RSA, TCP, IP, CPU, etc.
        if len(w) <= 4 and w.isupper():
            return w
        corr, changed = autocorrect_word(w)
        if changed:
            key = (w.lower(), corr.lower())
            if key not in seen_corrections:
                seen_corrections.add(key)
                corrections.append({"original": w, "corrected": corr})
            return corr
        return w

    corrected_text = re.sub(r'\b[A-Za-z]+\b', replace_word, text)

    # Step 2: OCR and spacing fixes
    for pat, repl in OCR_FIXES:
        corrected_text = re.sub(pat, repl, corrected_text)

    return corrected_text.strip(), corrections


if __name__ == "__main__":
    sample = "Define quetions for CNS. Which algoritm is compalsury to explane in thir exam? Modle paralel systm."
    res, fixes = autocorrect_text(sample)
    print("Original:", sample)
    print("Corrected:", res)
    print("Fixes:", fixes)
