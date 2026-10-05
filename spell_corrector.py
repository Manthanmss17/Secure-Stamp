"""
SecureStamp - Intelligent Academic & OCR Spell Corrector
Zero-dependency, fast dictionary-based and phonetic/distance typo corrector
for examination questions, OCR scans, and typed teacher inputs.
"""

import re
import difflib
from typing import Tuple, List, Dict, Any

# Common exam, OCR, academic, teacher typing, and technical typo dictionary
COMMON_TYPO_MAP = {
    # User-reported typos
    "defeclt": "difficult",
    "dificult": "difficult",
    "diffcult": "difficult",
    "difficlt": "difficult",
    "dificulty": "difficulty",
    "defeclty": "difficulty",
    "diffclty": "difficulty",
    "comfortabe": "comfortable",
    "comfrtable": "comfortable",
    "comfortabl": "comfortable",
    "interseting": "interesting",
    "intresting": "interesting",
    "intersting": "interesting",
    "somthing": "something",
    "smthing": "something",
    "paer": "paper",
    "papr": "paper",
    "ths": "this",
    "thnk": "think",
    "thik": "think",
    "trs": "teachers",
    "tr": "teacher",
    "clg": "college",
    "devision": "division",
    "divison": "division",
    "multple": "multiple",
    "multipul": "multiple",
    "mutiple": "multiple",
    "ahowing": "showing",
    "termal": "thermal",
    "heder": "header",

    # Question & examination keywords
    "quetion": "question",
    "quetions": "questions",
    "quesiton": "question",
    "quesitons": "questions",
    "qestion": "question",
    "qestions": "questions",
    "qustn": "question",
    "qustns": "questions",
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
    "defin": "define",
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
    "clasification": "classification",
    "sumarize": "summarize",
    "illstrate": "illustrate",
    "catagorize": "categorize",
    "optmize": "optimize",
    "optmization": "optimization",
    "aplication": "application",
    "aplications": "applications",
    "stident": "student",
    "stidents": "students",
    "techer": "teacher",
    "techers": "teachers",
    "instrution": "instruction",
    "instructon": "instruction",
    "examinaiton": "examination",
    "examinaton": "examination",
    "semster": "semester",
    "seciton": "section",
    "secton": "section",
    "blck": "block",
    "blok": "block",
    "attainment": "attainment",
    "attainmnt": "attainment",
    "acreditation": "accreditation",
    "accredation": "accreditation",
    "autonomus": "autonomous",
    "autonamous": "autonomous",
    "univeristy": "university",
    "unversity": "university",
    "engeneering": "engineering",
    "enginering": "engineering",
    "computr": "computer",
    "compter": "computer",
    "scince": "science",
    "scinece": "science",
}

# Rich academic and curriculum vocabulary for fuzzy distance fallback
ACADEMIC_VOCABULARY = [
    "question", "questions", "difficult", "difficulty", "comfortable", "interesting",
    "something", "paper", "papers", "multiple", "division", "teachers", "teacher",
    "student", "students", "college", "university", "department", "examination",
    "explain", "describe", "definition", "define", "difference", "different",
    "distinguish", "distributed", "separate", "separation", "parallel", "algorithm",
    "algorithms", "protocol", "protocols", "encryption", "decryption", "cryptography",
    "architecture", "system", "systems", "model", "models", "characteristics",
    "database", "relationship", "communication", "asymmetric", "symmetric",
    "authentication", "authorization", "implement", "implementation", "design",
    "calculate", "diagram", "transmission", "hierarchy", "vulnerability",
    "function", "operating", "process", "processor", "schedule", "memory",
    "ephemeral", "artificial", "intelligence", "entropy", "signature", "certificate",
    "verification", "verify", "analyze", "evaluate", "compare", "classify",
    "classification", "summarize", "illustrate", "optimize", "application",
    "autonomous", "accreditation", "engineering", "computer", "science",
    "technology", "compulsory", "attempt", "following", "state", "figures",
    "marks", "points", "outcome", "outcomes", "attainment", "taxonomy",
    "understanding", "knowledge", "analysis", "synthesis", "evaluation"
]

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
    """Corrects a single word if it matches a known typo or close academic match."""
    lower = word.lower()
    
    # 1. Exact typo map check
    if lower in COMMON_TYPO_MAP:
        corrected = COMMON_TYPO_MAP[lower]
        if word.isupper():
            return corrected.upper(), True
        elif word.istitle():
            return corrected.capitalize(), True
        else:
            return corrected, True

    # 2. Fuzzy match against academic vocabulary (only for words >= 5 characters)
    if len(lower) >= 5 and lower not in ACADEMIC_VOCABULARY:
        matches = difflib.get_close_matches(lower, ACADEMIC_VOCABULARY, n=1, cutoff=0.82)
        if matches:
            corrected = matches[0]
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
        # Skip pure short acronyms like AES, RSA, TCP, IP, CPU, CO1, L2, etc.
        if len(w) <= 4 and w.isupper():
            return w
        corr, changed = autocorrect_word(w)
        if changed and corr.lower() != w.lower():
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
    sample = "Define quetions for CNS. Which algoritm is compalsury to explane in thir exam? It is defeclt for trs to add paer somthing comfortabe."
    res, fixes = autocorrect_text(sample)
    print("Original:", sample)
    print("Corrected:", res)
    print("Fixes:", fixes)
