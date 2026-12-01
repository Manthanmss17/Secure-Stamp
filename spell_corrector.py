"""
SecureStamp - Intelligent Academic & OCR Spell Corrector
High-speed dictionary-based typo corrector with strict morphological validation
to prevent false corrections on valid English and academic words.
"""

import re
import difflib
from typing import Tuple, List, Dict, Any, Set

# Comprehensive typo map for exam keywords, teacher typing, and OCR artifacts
COMMON_TYPO_MAP = {
    # Typos reported by user / screenshot
    "fbllowing": "following",
    "efine": "define",
    "pulsory": "compulsory",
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
    "opertaing": "operating",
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

# Rich set of base English, academic, technical, exam, and scientific words.
# Plurals, past tenses, and gerunds of these are automatically validated.
BASE_VOCABULARY: Set[str] = {
    # Core English function words
    "the", "of", "and", "a", "to", "in", "is", "you", "that", "it", "he", "was", "for", "on",
    "are", "as", "with", "his", "they", "i", "at", "be", "this", "have", "from", "or", "one",
    "had", "by", "word", "but", "not", "what", "all", "were", "we", "when", "your", "can",
    "said", "there", "use", "an", "each", "which", "she", "do", "how", "their", "if", "will",
    "up", "other", "about", "out", "many", "then", "them", "these", "so", "some", "her", "would",
    "make", "like", "him", "into", "time", "has", "look", "two", "more", "write", "go", "see",
    "number", "no", "way", "could", "people", "my", "than", "first", "water", "been", "call",
    "who", "oil", "its", "now", "find", "long", "down", "day", "did", "get", "come", "made",
    "may", "part", "such", "where", "much", "take", "well", "only", "also", "new", "give",
    "most", "very", "after", "through", "just", "form", "sentence", "great", "think", "say",
    "help", "low", "line", "differ", "turn", "cause", "mean", "before", "move", "right", "boy",
    "old", "too", "same", "tell", "does", "set", "three", "want", "air", "well", "also",

    # Academic, exam, and pedagogical vocabulary
    "operation", "operations", "operating", "operate", "operator", "operators",
    "difference", "differences", "different", "differentiate", "differ",
    "diagram", "diagrams", "figure", "figures", "illustration", "illustrations",
    "point", "points", "detail", "details", "brief", "briefly",
    "question", "questions", "answer", "answers", "solution", "solutions",
    "compulsory", "optional", "choice", "attempt", "attempts", "attempted",
    "following", "state", "states", "stated", "define", "defines", "definition", "definitions",
    "explain", "explains", "explained", "explanation", "explanations",
    "describe", "describes", "described", "description", "descriptions",
    "discuss", "discusses", "discussed", "discussion",
    "distinguish", "distinguishes", "compare", "compares", "compared", "comparison",
    "contrast", "contrasts", "illustrate", "illustrates", "illustrated",
    "evaluate", "evaluates", "evaluated", "evaluation",
    "analyze", "analyzes", "analyzed", "analysis", "analytical",
    "calculate", "calculates", "calculated", "calculation", "calculations",
    "design", "designs", "designed", "designer",
    "implement", "implements", "implemented", "implementation", "implementations",
    "structure", "structures", "structured", "component", "components",
    "function", "functions", "functional", "method", "methods",
    "procedure", "procedures", "process", "processes", "processing", "processor", "processors",
    "system", "systems", "subsystem", "subsystems", "architecture", "architectures",
    "model", "models", "modeling", "modeled", "schema", "schemas",
    "level", "levels", "marks", "mark", "grade", "grades",
    "examination", "examinations", "exam", "exams", "paper", "papers",
    "semester", "semesters", "academic", "syllabus", "course", "courses",
    "outcome", "outcomes", "attainment", "taxonomy", "bloom",
    "student", "students", "teacher", "teachers", "faculty", "faculties",
    "college", "colleges", "university", "universities", "institute", "institutes",
    "section", "sections", "part", "parts", "unit", "units", "module", "modules",
    "note", "notes", "step", "steps", "principle", "principles", "concept", "concepts",
    "theory", "theories", "theorem", "theorems", "formula", "formulas", "formulae",

    # Computing, IT, Engineering & Cryptography terms
    "symmetric", "asymmetric", "cipher", "ciphers", "ciphertext", "plaintext",
    "encryption", "decryption", "cryptography", "cryptographic", "cryptosystem",
    "algorithm", "algorithms", "algorithmic", "complexity", "time", "space",
    "protocol", "protocols", "network", "networks", "networking",
    "database", "databases", "relational", "query", "queries", "table", "tables",
    "hardware", "software", "firmware", "device", "devices", "interface", "interfaces",
    "memory", "memories", "storage", "disk", "cache", "buffer", "buffers",
    "thread", "threads", "deadlock", "deadlocks", "synchronization", "semaphore", "semaphores",
    "key", "keys", "public", "private", "secret", "session", "digital", "signature", "signatures",
    "authentication", "authorization", "integrity", "confidentiality", "availability",
    "security", "secure", "vulnerability", "vulnerabilities", "attack", "attacks", "threat", "threats",
    "firewall", "firewalls", "packet", "packets", "routing", "router", "routers", "switch", "switches",
    "client", "clients", "server", "servers", "distributed", "parallel", "computing",
    "variable", "variables", "constant", "constants", "parameter", "parameters", "argument", "arguments",
    "class", "classes", "object", "objects", "inheritance", "polymorphism", "encapsulation",
    "array", "arrays", "stack", "stacks", "queue", "queues", "tree", "trees", "graph", "graphs",
    "search", "searches", "sorting", "sort", "binary", "linear", "hash", "hashing", "table", "tables",
    "matrix", "matrices", "vector", "vectors", "scalar", "scalars",
    "input", "inputs", "output", "outputs", "signal", "signals", "circuit", "circuits",
    "frequency", "bandwidth", "channel", "channels", "transmission", "receiver", "transmitter"
}

# Cache for word validations and corrections for microsecond lookup
_WORD_CACHE: Dict[str, Tuple[str, bool]] = {}


def is_valid_word(word: str) -> bool:
    """Checks if a word is a valid English, academic, or inflected word."""
    w = word.lower()
    if len(w) <= 3:
        return True
    if w in BASE_VOCABULARY:
        return True
    # Plural with -s (e.g. diagrams, operations, differences, points)
    if w.endswith('s') and (w[:-1] in BASE_VOCABULARY or w[:-1] in COMMON_TYPO_MAP.values()):
        return True
    # Plural with -es (e.g. classes, processes, boxes)
    if w.endswith('es') and (w[:-2] in BASE_VOCABULARY or w[:-2] in COMMON_TYPO_MAP.values()):
        return True
    # Past tense with -ed (e.g. operated, calculated, defined)
    if w.endswith('ed') and (w[:-1] in BASE_VOCABULARY or w[:-2] in BASE_VOCABULARY):
        return True
    # Gerund with -ing (e.g. operating, computing, solving)
    if w.endswith('ing') and (w[:-3] in BASE_VOCABULARY or (w[:-3] + 'e') in BASE_VOCABULARY):
        return True
    # Adverb with -ly (e.g. differently, briefly)
    if w.endswith('ly') and (w[:-2] in BASE_VOCABULARY or (w[:-2] + 'e') in BASE_VOCABULARY):
        return True
    # Noun forms with -tion / -tions / -ment / -ments
    if (w.endswith('tion') or w.endswith('tions') or w.endswith('ment') or w.endswith('ments')) and len(w) >= 6:
        return True
    return False


# Target academic candidates for safe fuzzy matching of misspelled unknown words
FUZZY_TARGETS = [w for w in BASE_VOCABULARY if len(w) >= 5]


def autocorrect_word(word: str) -> Tuple[str, bool]:
    """
    Corrects a single word:
    1. Known typo map check (O(1) dictionary hash)
    2. Valid word check: If it's already a valid English / academic word, NEVER change it!
    3. Strict fuzzy match: Only for unknown words with length >= 6, same starting character,
       and edit distance ratio >= 0.90.
    """
    if word in _WORD_CACHE:
        return _WORD_CACHE[word]

    lower = word.lower()

    # 1. Exact typo dictionary match
    if lower in COMMON_TYPO_MAP:
        corrected = COMMON_TYPO_MAP[lower]
        if word.isupper():
            res = (corrected.upper(), True)
        elif word.istitle():
            res = (corrected.capitalize(), True)
        else:
            res = (corrected, True)
        _WORD_CACHE[word] = res
        return res

    # 2. Strict valid word check: If already valid, DO NOT MODIFY
    if is_valid_word(lower):
        res = (word, False)
        _WORD_CACHE[word] = res
        return res

    # 3. Controlled fuzzy matching for non-words (length >= 6, same starting char)
    if len(lower) >= 6:
        first_letter = lower[0]
        candidates = [c for c in FUZZY_TARGETS if c[0] == first_letter and abs(len(c) - len(lower)) <= 1]
        if candidates:
            matches = difflib.get_close_matches(lower, candidates, n=1, cutoff=0.90)
            if matches:
                candidate = matches[0]
                # Avoid switching between singular and plural or vice versa
                if not ((lower.endswith('s') and not candidate.endswith('s')) or (not lower.endswith('s') and candidate.endswith('s'))):
                    corrected = candidate
                    if word.isupper():
                        res = (corrected.upper(), True)
                    elif word.istitle():
                        res = (corrected.capitalize(), True)
                    else:
                        res = (corrected, True)
                    _WORD_CACHE[word] = res
                    return res

    res = (word, False)
    _WORD_CACHE[word] = res
    return res


# OCR-specific cleanup mappings
OCR_FIXES = [
    # Remove hex security watermarks and Mumbai University diagonal barcodes
    (r'[A-F0-9]{16,}', ''),
    (r'XS2SY[A-Z0-9]+|96DB[A-Z0-9]+', ''),
    # Remove leaked instruction footers
    (r'(?i)(?:Page\s*\d+\s*of\.?.*|Time:?\.?\s*Hours.*|Max\.?\s*Marks:?.*|Draw neat diagrams.*|Question 1 is compulsory.*)', ''),
    # Strip trailing marks numbers at end of questions (e.g. '. 10', '. 6', '. 05')
    (r'\.\s*\d{1,2}\s*$', '.'),
    (r'\s+\d{1,2}\s*$', ''),
    # Common OCR typo corrections
    (r'\b0f\b', 'of'),
    (r'\b1n\b', 'in'),
    (r'\bt0\b', 'to'),
    (r'\b0n\b', 'on'),
    (r'\b0r\b', 'or'),
    (r'\btWo\b', 'two'),
    (r'\bth1s\b', 'this'),
    (r'\bth4t\b', 'that'),
    (r'\bwh1ch\b', 'which'),
    (r'\bcxamples_?\b', 'examples'),
    (r'\bbetwccn\b', 'between'),
    (r'\bscts\b', 'sets'),
    (r'\bde,\s*aling\b', 'dealing'),
    (r'\bAdaBoost\.i\b', 'AdaBoost.'),
    (r'\bIJesign\b', 'Design'),
    (r'\bardaptability\b', 'adaptability'),
    (r'\ba architectures\b', 'architectures'),
    (r'[\'"]\.of\b', ' of'),
    (r'a[-_\'\s]+$', ''),
    # Light OCR noise, speckle, and word-boundary artifact corrections
    (r'\b([a-zA-Z]{3,})\.[nN]\b', r'\1.'),                     # Fixes 'brief.n' -> 'brief.'
    (r'\s+\.[a-zA-Z0-9]{1,2}(?=\s|$)', '.'),                  # Fixes 'clustering .l' -> 'clustering.'
    (r'(?<=\w)\s+\.([a-zA-Z])', r' \1'),                       # Fixes 'Decision .support' -> 'Decision support'
    (r'(?i)\*ittt\b', 'with'),                                 # Fixes '*ittt' -> 'with'
    (r'(?i)\bop6rationt?\b', 'operations'),                    # Fixes 'op6rationt' -> 'operations'
    (r"\b([a-zA-Z]{3,})'(\s|$)", r"\1\2"),                     # Fixes 'with\' example' -> 'with example'
    (r'\s+([,.:;?!])', r'\1'),                                 # Fixes 'example .' -> 'example.'
    (r'([,;:])(?=[a-zA-Z])', r'\1 '),                          # Ensures space after punctuation
    (r'\.{2,}', '.'),                                          # Collapse duplicate periods '..' -> '.'
    (r'\s*[;:]\s*$', '.'),                                     # Clean trailing stray semicolons / colons
    (r'([a-zA-Z])\s*,\s*([a-zA-Z])', r'\1, \2'),
    (r'([a-zA-Z])\s*\.\s*([A-Z])', r'\1. \2'),
    (r'\s{2,}', ' '),
]


def autocorrect_text(text: str) -> Tuple[str, List[Dict[str, str]]]:
    """
    High-speed text auto-correction:
    - Runs in sub-millisecond time (<1ms)
    - Fixes verified spelling & OCR mistakes
    - Preserves mathematical formulas, acronyms, and CO/Bloom tags
    - NEVER corrupts valid words like 'operations', 'differences', 'diagrams', 'point'
    Returns: (corrected_text, list_of_corrections)
    """
    if not text or not text.strip():
        return text, []

    corrections: List[Dict[str, str]] = []
    seen_corrections = set()

    def replace_word(match):
        w = match.group(0)
        # Fix accidental mid-word capitalization e.g. 'claSsification' -> 'classification'
        if len(w) >= 5 and sum(1 for c in w if c.isupper()) == 1 and not w[0].isupper():
            w = w.lower()

        # Skip acronyms like RSA, AES, TCP, IP, CO1, L2, etc.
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

    for pat, repl in OCR_FIXES:
        corrected_text = re.sub(pat, repl, corrected_text)

    return corrected_text.strip(), corrections


if __name__ == "__main__":
    test_input = (
        "What are the operations and differences between symmetric and asymmetric ciphers? "
        "Show with diagrams and point by point explanation. fbllowing are efine pulsory quetions. "
        "It is defeclt for trs to add paer somthing comfortabe."
    )
    res, fixes = autocorrect_text(test_input)
    print("--- TEST RESULT ---")
    print("Original:", test_input)
    print("Corrected:", res)
    print("Fixes:", fixes)
