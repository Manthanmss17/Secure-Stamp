"""
Module: Question Boundary Segmenter & Multi-Format Extractor (question_segmenter.py)
Project SecureStamp - Robust Exam Boundary Parser & Structure Synthesizer

Features:
1. Multi-format boundary recognition (Formats A through E):
   - Format A: Standard ('1. ', '2. ')
   - Format B: Labeled ('Q.1', 'Q1', 'Question 1:', 'Que. 1')
   - Format C: Multi-part ('1. (a) ... (b) ...' or 'Q1. a) ... b) ...')
   - Format D: Parenthesized ('(1)', '(2)', '[1]', '[2]')
   - Format E: Sectional ('SECTION A', 'PART I', 'MODULE 1')
2. Disambiguates MCQ Options ((A), (B), (C), (D)) from multi-part subquestions.
3. Multi-page continuation stitching (merges questions spanning across page breaks).
4. Cleans boilerplate, instructions, headers, and OCR confusion artifacts.
"""

import re
from typing import List, Dict, Any, Tuple, Optional


# ── BOILERPLATE / INSTRUCTION PATTERNS TO DISCARD ──
BOILERPLATE_PATTERNS = [
    r'(?i)^(?:N\.B\.|Note|Instructions?|General\s*Instructions?|Note\s*to\s*Candidates)[\s\:\.\-]*',
    r'(?i)^(?:Duration|Time\s*Allowed|Time)[\s\:\.\-]*\d+.*',
    r'(?i)^(?:Max(?:\.|\s*)Marks|Total\s*Marks|Maximum\s*Marks)[\s\:\.\-]*\d+.*',
    r'(?i)^(?:Subject\s*Code|Paper\s*Code|Course\s*Code|QP\s*Code)[\s\:\.\-]*',
    r'(?i)^(?:Page\s*\d+\s*(?:of\s*\d+)?|P\.?\s*T\.?\s*O\.?|Turn\s*Over)[\s\:\.\-]*$',
    r'(?i)^(?:department\s*of|faculty\s*of|university\s*of|college\s*of|institute\s*of|school\s*of)\b.*',
    r'(?i)^(?:semester\s+[ivx0-9]+|branch|b\.?tech|m\.?tech|examination|exam\s+\d{4})\b.*',
    r'(?i)^(?:paper|subject)[\s\:\-]+.*',
    r'(?i)^\s*(?:\d+[\.\)]\s*)?figures?\s*to\s*(?:the\s*)?right\s*indicate\s*full\s*marks.*',
    r'(?i)^\s*(?:\d+[\.\)]\s*)?all\s*questions\s*carry\s*equal\s*marks.*',
    r'(?i)^\s*(?:\d+[\.\)]\s*)?assume\s*suitable\s*data.*',
    r'(?i)^\s*(?:\d+[\.\)]\s*)?question\s*(?:no\.?\s*)?1\s*(?:is\s*)?compulsory.*',
    r'(?i)^\s*(?:\d+[\.\)]\s*)?attempt\s*any\s*(?:two|three|four|five|\d+)\s*questions.*',
    r'(?i)^\s*(?:Q(?:ue(?:stion)?)?[\.\:\s\-_]*\d+[\.\:\s\-_]*)?(?:solve|answer|attempt)\s*any\b.*',
    r'(?i)^\s*(?:solve|answer|attempt)\s*any\b.*',
    r'(?i)^\s*(?:paper\s*[\/\-]?\s*subject\s*code|qp\s*code|paper\s*code)[\s\:\.\-]*.*',
    r'(?i)^\s*\(?(?:0?[1-4]|[1-4])\s*(?:hours|hrs|hours\))\)?.*',
    r'(?i)^\s*\(?(?:max(?:\.|\:)?\s*marks|total\s*marks).*',
    r'(?i)^\s*(?:\d+X\d+|XS25)[A-Z0-9]+.*',
    r'(?i)^\s*\d+\s+0\s+Page\s+\d+.*',
    r'(?i)^\s*(?:[A-Za-z]+\s+\d{1,2},\s*\d{4}|\d{1,2}[\/\-]\d{1,2}[\/\-]\d{2,4}).*',
    r'(?i)^\s*\d{1,2}\:\d{2}\s*(?:am|pm)?\s*[\-\–]\s*\d{1,2}\:\d{2}\s*(?:am|pm)?.*',
    r'(?i)^\s*[0-9A-Z]{5,10}\s*[\-\–]\s*(?:B\.?E\.?|B\.?Tech).*',
    r'(?i).*\b(?:Grading\s*System|Choice\s*Base|Choice\s*Based|C[\s\-]*Scheme|REV[\s\-]*20\d{2})\b.*',
    r'(?i).*\bQP\s*CODE[\:\s]*\d+.*',
    r'(?i).*\bPaper\s*[\/\-]?\s*Subject\s*Code\b.*',
    r'(?i)^[\s\_\-\=\*\#\+\~]{3,}$'
]

# Common OCR confusion fixes for question markers
OCR_NUMBER_CONFUSION = [
    (r'^[lI]\.\s+', '1. '),
    (r'^Z\.\s+', '2. '),
    (r'^S\.\s+(?=[A-Z])', '5. '),
    (r'^B\.\s+(?=[A-Z])', '8. '),
    (r'^\(l\)\s+', '(1) '),
    (r'^\(I\)\s+', '(1) '),
    (r'^\(Z\)\s+', '(2) ')
]


def clean_line_noise(line: str) -> str:
    """Corrects known OCR character confusions on line starts, word-boundary speckles, and trailing line noise."""
    l = line.strip()
    for pat, repl in OCR_NUMBER_CONFUSION:
        if re.search(pat, l):
            l = re.sub(pat, repl, l)
            break
    # Strip trailing page margin digits or noise e.g. '_ 1 3 0'
    l = re.sub(r'[\_\s]+[0-9]+(?:\s+[0-9]+)*\s*$', '', l)
    # Fix word.n speckle/newline artifact (e.g. 'brief.n' -> 'brief.')
    l = re.sub(r'\b([a-zA-Z]{3,})\.[nN]\b', r'\1.', l)
    # Fix trailing stray period+character (e.g. 'clustering .l' -> 'clustering.')
    l = re.sub(r'\s+\.[a-zA-Z0-9]{1,2}(?=\s|$)', '.', l)
    # Fix stray dots before lowercase letters (e.g. 'Decision .support' -> 'Decision support')
    l = re.sub(r'(?<=\w)\s+\.([a-zA-Z])', r' \1', l)
    # Fix common OCR typos
    l = re.sub(r'(?i)\*ittt\b', 'with', l)
    l = re.sub(r'(?i)\bop6rationt?\b', 'operations', l)
    # Fix space before punctuation
    l = re.sub(r'\s+([,.:;?!])', r'\1', l)
    return l.strip()


def is_boilerplate_or_header(line: str) -> bool:
    """Returns True if the line contains exam administrative text rather than a question."""
    clean = line.strip()
    if not clean:
        return True
    # Never treat question labels like 'Q1', 'Q2', or subpart markers like 'a)', '1.' as boilerplate
    if re.match(r'^(?:Q\d+|Question\s*\d+|Que\.?\s*\d+|[A-Za-z0-9][\.\)])$', clean, re.I):
        return False
    if len(clean) < 3:
        return True
    for pat in BOILERPLATE_PATTERNS:
        if re.match(pat, clean):
            return True
    return False


def detect_marks_from_header_or_text(text: str) -> Optional[int]:
    """
    Extracts per-question marks value from a section header, pool title, filename, or instruction line.
    Handles:
      - '2 Marks Question Pool', '5 Marks Questions', '2 Mark Questions'
      - '[2 Marks]', '(5M)', '[02]', '(2)'
      - 'carries 2 marks', 'carrying 5 marks'
      - '2M Question Pool', '5M'
    Rejects:
      - Exam total marks like 'Max Marks: 80', 'Total Marks: 80', 'Marks: 80' (which are paper totals, not question marks)
      - Any value > 20 (single question marks in university exams never exceed 20).
    """
    clean = text.strip()
    if not clean:
        return None

    # Ignore total examination paper marks headers (e.g. 'Max Marks: 80', 'Total Marks: 100')
    if re.search(r'(?i)\b(?:max(?:\.|\:)?\s*marks|total\s*marks|maximum\s*marks)\b', clean):
        return None
    
    # 1. Pool / section header patterns: '2 Marks Question Pool', '5 Marks Questions', '2 Mark Questions'
    m = re.search(r'(?i)\b(\d{1,2})\s*(?:marks?|pts?|अंक)\s*(?:question\s*pool|questions?|each)?\b', clean)
    if m:
        try:
            val = int(m.group(1))
            if 1 <= val <= 20:
                return val
        except ValueError:
            pass

    # 2. Bracketed patterns: (2 Marks), [5M], (2)
    m = re.search(r'[\(\[]\s*(\d{1,2})\s*(?:marks?|m|pts?|अंक)?\s*[\)\]]', clean, re.IGNORECASE)
    if m:
        try:
            val = int(m.group(1))
            if 1 <= val <= 20:
                return val
        except ValueError:
            pass

    # 3. 'carries X marks', 'carry X marks', 'carrying X marks'
    m = re.search(r'(?i)\bcarri(?:es|ed|ing|y)?\s*(\d{1,2})\s*marks?\b', clean)
    if m:
        try:
            val = int(m.group(1))
            if 1 <= val <= 20:
                return val
        except ValueError:
            pass

    # 4. 'Marks: X' or 'Marks - X' (only if <= 20)
    m = re.search(r'(?i)\bmarks?[\s\:\-_]+(\d{1,2})\b', clean)
    if m:
        try:
            val = int(m.group(1))
            if 1 <= val <= 20:
                return val
        except ValueError:
            pass

    # 5. Short notation: '2M Question Pool', '5M Questions', '2M'
    m = re.search(r'(?i)\b(\d{1,2})\s*M\b(?:\s*(?:question|pool|each))?', clean)
    if m:
        try:
            val = int(m.group(1))
            if 1 <= val <= 20:
                return val
        except ValueError:
            pass

    return None


def detect_section_header(line: str) -> Optional[str]:
    """Detects section / part / pool declarations e.g. 'SECTION - A', 'PART II', 'MODULE 1', '2 Marks Question Pool'."""
    clean = line.strip()
    m = re.match(r'(?i)^\s*(?:SECTION|PART|MODULE|GROUP)[\s\:\-_]+([A-Z0-9]+)\b.*', clean)
    if m:
        return f"Section {m.group(1).upper()}"
    m2 = re.match(r'(?i)^\s*(\d{1,2})\s*(?:marks?|m)\s*(?:question\s*pool|questions?|pool)\b.*', clean)
    if m2:
        return f"{m2.group(1)} Marks Pool"
    if re.search(r'(?i)\bquestion\s*pool\b', clean):
        parts = clean.split('–')[0].split('-')[0].strip()
        return parts if len(parts) <= 30 else "Question Pool"
    return None


def extract_marks_from_text(text: str, fallback_marks: Optional[int] = None) -> Tuple[int, str]:
    """
    Extracts explicit marks tag from question text (e.g. '[10 Marks]', '(5M)', '[05]', '10 marks', '1 10 marks.').
    Cleans the matched marks tag and any trailing OCR margin/column noise digits/letters from the text.
    Returns (marks, cleaned_text).
    Sanity bound: Single question marks are bounded between 1 and 20 (never paper totals like 80).
    """
    # 1. Trailing marks pattern with potential OCR margin/table noise:
    # e.g. '... 0 8 E 6 7 6 1 10 marks.' or '... 1 7 10 marks.' or '... 10 marks.'
    trailing_m = re.search(r'(?:(?:\b[0-9A-Za-z]\s+){1,10})?(\d{1,2})\s*marks?[\.\:]*\s*$', text, re.IGNORECASE)
    if trailing_m:
        try:
            val = int(trailing_m.group(1))
            if 1 <= val <= 20:
                cleaned = text[:trailing_m.start()].strip()
                # Strip any trailing isolated letters or digits left behind by OCR columns
                cleaned = re.sub(r'(?:\s+[0-9A-Za-z]\b)+$', '', cleaned).strip()
                cleaned = re.sub(r'[\s\.\:\-\–]+$', '', cleaned).strip()
                if cleaned and cleaned[-1] not in ('.', '?', '!'):
                    cleaned += '.'
                return val, cleaned
        except (ValueError, IndexError):
            pass

    patterns = [
        # Bracketed marks: [10 Marks], (5M), [05], (2)
        r'[\(\[]\s*(\d{1,2})\s*(?:marks?|m|pts?|अंक)?\s*[\)\]]',
        # '- 5 Marks', '– 10 Marks'
        r'[\-\–]\s*(\d{1,2})\s*(?:marks?|m)\b',
        # 'carries 5 marks', 'carrying 10 marks'
        r'(?i)\bcarri(?:es|ed|ing|y)?\s*(\d{1,2})\s*marks?\b',
        # Word 'marks' with number: '5 marks', '10 marks'
        r'(?i)\b(\d{1,2})\s*marks?\b',
        # 'Marks: 10'
        r'(?i)\bmarks?\s*[\:\-]\s*(\d{1,2})\b',
        # Trailing marks at end of line: '... 2M' or '... 5m' or '... 10m'
        r'(?i)\b(\d{1,2})\s*m[\.\s]*$'
    ]
    for pat in patterns:
        m = re.search(pat, text, re.IGNORECASE)
        if m:
            # Skip if preceded by max/total/maximum (e.g. 'Max Marks: 80')
            prefix = text[max(0, m.start() - 15):m.start()].lower()
            if any(k in prefix for k in ("max", "total", "maximum")):
                continue
            try:
                val = int(m.group(1))
                if 1 <= val <= 20:
                    cleaned = re.sub(pat, '', text, count=1, flags=re.IGNORECASE).strip()
                    # Strip any trailing single letter/digit noise tokens
                    cleaned = re.sub(r'(?:\s+[0-9A-Za-z]\b)+$', '', cleaned).strip()
                    cleaned = re.sub(r'[\s\.\:\-\–]+$', '', cleaned).strip()
                    if cleaned and cleaned[-1] not in ('.', '?', '!'):
                        cleaned += '.'
                    return val, cleaned
            except (ValueError, IndexError):
                pass

    # Ensure fallback marks is bounded between 1 and 20 (never allows 80)
    default_val = fallback_marks if (fallback_marks is not None and 1 <= fallback_marks <= 20) else 5
    return default_val, text


def extract_mcq_options(text: str) -> Tuple[List[str], str]:
    """
    Detects if question contains multiple-choice options (A), (B), (C), (D).
    Returns (options_list, text_without_options).
    """
    # 1. Reject if subparts have their own explicit marks allocations e.g. [10 Marks]
    if re.search(r'\([a-hA-H]\)[^\n]+\[\d+\s*marks?\]', text, re.IGNORECASE):
        return [], text

    # Look for standard option patterns
    opt_pattern = r'(?:^|\s|\n)(?:\(?([A-Da-d])[\.\)]\s+)([^\n\(\)]+)'
    matches = list(re.finditer(opt_pattern, text))

    if len(matches) >= 2:
        # Check if items contain action question verbs -> if so, they are subquestions, not choices
        action_verbs = {"explain", "describe", "define", "what", "state", "calculate", "derive", "prove", "design", "discuss", "differentiate", "compare"}
        bodies = [m.group(2).strip().lower() for m in matches]
        first_words = [b.split()[0] if b.split() else "" for b in bodies]
        if any(w in action_verbs for w in first_words):
            return [], text

        labels = [m.group(1).upper() for m in matches]
        if labels[:2] == ['A', 'B'] or ('A' in labels and 'B' in labels):
            options = []
            for m in matches:
                options.append(f"({m.group(1).upper()}) {m.group(2).strip()}")
            first_opt_start = matches[0].start()
            stem = text[:first_opt_start].strip()
            return options, stem

    return [], text


def extract_subquestions(text: str) -> Tuple[List[Dict[str, str]], str]:
    """
    Extracts multi-part subquestions: (a) ..., (b) ..., (c) ... or i., ii. ...
    Only treats as subquestions if they are descriptive questions, not MCQ options.
    Returns (subquestions_list, lead_stem).
    """
    sub_pattern = r'(?:^|\n|\s{2,})(?:\(?([a-hA-H]|[ivxIVX]{1,4})\)[\.\:\s]+|\b([a-hA-H])\.\s+)(.+?)(?=(?:(?:\n|\s{2,})(?:\(?[a-hA-HivxIVX]{1,4}\)[\.\:\s]+|[a-hA-H]\.\s+))|$)'
    matches = list(re.finditer(sub_pattern, text, re.DOTALL))

    if len(matches) >= 2:
        subquestions = []
        for m in matches:
            lbl = (m.group(1) or m.group(2)).lower()
            sub_body = m.group(3).strip()
            sub_m, clean_sub = extract_marks_from_text(sub_body)
            subquestions.append({
                "label": lbl,
                "text": clean_sub,
                "marks": sub_m
            })
        first_start = matches[0].start()
        lead = text[:first_start].strip()
        return subquestions, lead

    return [], text


def is_continuation_line(prev_text: str, next_line: str) -> bool:
    """
    Detects whether next_line is a continuation of the previous question
    rather than a new question.
    """
    if not prev_text:
        return False
    prev_stripped = prev_text.strip()
    next_stripped = next_line.strip()

    # If previous line ends without sentence punctuation, it continues
    if prev_stripped[-1] not in ('.', '?', '!', ':', ';'):
        return True

    # If previous line ends with dangling connectives
    dangling = ["and", "or", "such that", "where", "with respect to", "whose", "which is", "given by", "in terms of", "also"]
    last_word = prev_stripped.split()[-1].lower() if prev_stripped.split() else ""
    if any(prev_stripped.lower().endswith(d) for d in dangling):
        return True

    # If next line starts with lowercase letter
    if next_stripped and next_stripped[0].islower():
        return True

    return False


def is_mumbai_university_paper(pages_lines: List[List[str]]) -> bool:
    """Detects whether document text follows the Mumbai University exam format."""
    flat_sample = "\n".join([line for page in pages_lines[:2] for line in page])
    patterns = [
        r'(?i)\b(?:University\s*of\s*Mumbai|Mumbai\s*University)\b',
        r'(?i)\bQP\s*CODE\b',
        r'(?i)\bPaper\s*[\/\-]?\s*Subject\s*Code\b',
        r'(?i)\b(?:B\.?E\.?|T\.?E\.?|S\.?E\.?|F\.?E\.?)\b.*SEM\s*[\-\s]*[IVX0-9]+',
        r'(?i)\b(?:C[\s\-]*SCHEME|CBCGS|CHOICE\s*BASED|REV[\s\-]*20\d{2}|Choice\s*Base)\b',
        r'(?i)(?:Question|Q\.?)\s*(?:No\.?)?\s*1\s*(?:is\s*)?compulsory',
        r'(?i)(?:Attempt|Answer|Solve)\s*any\s*(?:two|three|four|five|\d+)',
        r'(?i)Figures\s*to\s*(?:the\s*)?right\s*indicate\s*full\s*marks',
        r'(?i)Assume\s*suitable\s*data\s*(?:wherever\s*necessary|where\s*required|if\s*required)',
        r'(?i)\b(?:\d+X\d+|XS25)[A-Z0-9]+\b',
        r'(?i)Time\s*:\s*[0-9\.]+\s*(?:hrs?|hours?).*Marks\s*:\s*\d+'
    ]
    matches = sum(1 for p in patterns if re.search(p, flat_sample))
    return matches >= 1


def clean_mumbai_university_text(text: str) -> str:
    """Cleans OCR artifacts, margin numbers, scrambled clauses, and trailing punctuation."""
    t = text.strip()
    if not t:
        return ""
    # Strip watermarks and footer hashes
    if re.search(r'(?i)\bXS25[A-Z0-9]+\b', t) or re.search(r'(?i)\bPage\s+\d+\s+of\b', t):
        return ""
    # Strip trailing right margin OCR noise like '0 L', 'O 8 \'', '8`', '7o^', '1 J'
    t = re.sub(r'(?:\s+[0-9OBL][\s\.\`\^\'\~]*)+$', '', t)
    # Strip stray line prefix numbers like '1 ' or '0 ' or '8` '
    t = re.sub(r'^(?:[0-9]\`?|[0-9][A-Za-z]\^?)\s+', '', t)
    # Reassemble scrambled OCR wrapping lines if secondary clause ended up before primary action verb
    m = re.search(r'\b(Explain|Discuss|Describe|Define|State|Compare|Differentiate|What|How|Write|Illustrate|Derive|Calculate)\b', t)
    if m and m.start() > 15:
        prefix = t[:m.start()].strip()
        main_part = t[m.start():].strip()
        last_word = main_part.rstrip('.?,;').split()[-1].lower() if main_part.split() else ""
        if last_word in ['how', 'and', 'or', 'where', 'with', 'whose', 'in', 'of', 'for', 'by', 'that', 'which', 'to']:
            t = f"{main_part} {prefix}"

    # Fix common typos and OCR speckles
    t = re.sub(r'\bfuuzzy\b', 'fuzzy', t)
    t = re.sub(r'\s+8\`\s*', ' ', t)
    t = re.sub(r'\s+7o\^\s*', ' an ', t)
    t = re.sub(r'\s+[0-9]+[\`\^\'\~]+', '', t)
    t = re.sub(r'\s+([,.:;?!])', r'\1', t)
    # Fix odd punctuation pairs like ')?' or ':.'
    t = re.sub(r'\)\?$', '?', t)
    t = re.sub(r'[\:\;]\s*\.$', '.', t)
    # Clean trailing hanging characters
    t = re.sub(r'[\s\_\-\~]+$', '', t)
    if t and t[-1] not in ('.', '?', '!'):
        t += "."
    return t.strip()


def segment_mumbai_university_paper(
    pages_lines: List[List[str]],
    default_marks_hint: Optional[int] = None
) -> List[Dict[str, Any]]:
    """
    Dedicated segmentation engine for Mumbai University question papers:
    - Parses Q.1 subquestions (a)-(f), assigning standard 5 marks each (4x5M=20M).
    - Parses Q.2 to Q.6 subquestions (a)-(c), assigning standard 10 marks (or explicit marks).
    - Handles EasyOCR single-line compound starters (e.g. 'Q.2 a Explain...') and subquestion prefixes.
    - Filters administrative headers, N.B. instructions, DEPDS watermarks, and margin digit clutter.
    - Flattens subparts into atomic question cards ready for vaulting and blueprint generation.
    """
    flat_lines = []
    page_map = []
    for p_idx, page in enumerate(pages_lines, start=1):
        for line in page:
            flat_lines.append(line)
            page_map.append(p_idx)

    # Detect max marks
    full_sample = "\n".join(flat_lines[:40])
    max_marks = 80
    mm_match = re.search(r'(?i)MAX(?:\.|\:)?\s*MARKS[^\d]*(\d+)', full_sample)
    if mm_match:
        try:
            max_marks = int(mm_match.group(1))
        except ValueError:
            pass

    # Filter boilerplate lines
    clean_items = []
    for line, p_num in zip(flat_lines, page_map):
        l = line.strip()
        if not l or len(l) < 2:
            continue
        if re.search(r'(?i)XS25Y|\d+\s+0\s+Page|Page\s*\d+\s*of', l):
            continue
        if is_boilerplate_or_header(l):
            continue
        # Skip isolated stray margin digits (e.g. '8', '3', '1')
        if re.match(r'^[0-9\_\-\`\^\'\~]{1,3}$', l):
            continue
        clean_items.append((l, p_num))

    questions = []
    current_main_q = 1
    current_sub_letter = None
    current_q_lines = []
    current_page = 1
    current_marks = 5

    def flush_sub_question():
        nonlocal current_q_lines, current_main_q, current_sub_letter, current_marks, current_page
        if not current_q_lines or not current_sub_letter:
            return
        body = " ".join(current_q_lines).strip()
        cleaned_body = clean_mumbai_university_text(body)
        # Filter out standalone instruction boilerplate lines
        if re.search(r'(?i)^\s*(?:(?:solve|answer|attempt|write\s+short\s+notes?\s+on|note\s*:)\s*(?:any|all|\d+|the|two|three|four|five)|question\s*no\.?\s*\d+\s*is\s*compulsory|figures\s*to\s*the\s*right)\b', cleaned_body):
            current_q_lines = []
            return

        if len(cleaned_body) >= 8:
            q_num_str = f"Q{current_main_q}({current_sub_letter})"
            # Use extract_marks_from_text to accurately find marks and remove trailing OCR noise/marks
            m_val, cleaned_body = extract_marks_from_text(cleaned_body, fallback_marks=current_marks)
            if m_val > 20:
                m_val = 5 if current_main_q == 1 else 10

            questions.append({
                "question_number": q_num_str,
                "section": f"Question {current_main_q}",
                "page": current_page,
                "raw_text": cleaned_body,
                "marks": m_val,
                "subquestions": [],
                "options": []
            })
        current_q_lines = []

    # Subquestion regex: requires delimiter or parentheses so sentences starting with 'A' (e.g. 'A distributed system...') are NOT split!
    sub_q_pat = re.compile(
        r'^(?:[0-9]+\s+)?(?:\(([a-fA-F])\)|([a-fA-F])[\)\.\_\:\-])\s*(?:[0-9]+\s+)?(.*)',
        re.IGNORECASE
    )

    for line, p_num in clean_items:
        line_clean = line.strip()

        # Check for Main Question starter: Q.1, Q.2, Q Answer..., Q1, Question 2
        m_main = re.match(r'^(?:Q(?:ue(?:stion)?)?[\.\:\s\-_]*(\d+)|Question\s*(\d+)|Que\.?\s*(\d+)|Q\s+(\d+))(.*)', line_clean, re.I)
        if m_main:
            flush_sub_question()
            q_num_cand = m_main.group(1) or m_main.group(2) or m_main.group(3) or m_main.group(4)

            if q_num_cand and q_num_cand.isdigit():
                current_main_q = int(q_num_cand)
            else:
                current_main_q += 1

            current_sub_letter = None
            current_page = p_num
            # Marks calibration for Mumbai University:
            # Q.1 carries 5 marks per subquestion (Answer any 4/3)
            # Q.2-Q.6 carries 10 marks per subquestion (2 parts each)
            valid_hint = default_marks_hint if (default_marks_hint and 1 <= default_marks_hint <= 20) else None
            current_marks = 5 if current_main_q == 1 else (valid_hint or 10)

            rest = m_main.group(5).strip()
            # If rest contains section instruction, discard rest
            if re.search(r'(?i)^(?:solve|answer|attempt|write\s+short\s+notes?\s+on)\s*(?:any|all|\d+|the|two|three|four|five)\b', rest):
                rest = ""

            # Check if rest starts subquestion immediately e.g. 'a Explain...'
            if rest:
                rest_stripped = re.sub(r'^[0-9\s]+', '', rest).strip()
                m_sub_in_main = sub_q_pat.match(rest_stripped)
                if m_sub_in_main:
                    current_sub_letter = (m_sub_in_main.group(1) or m_sub_in_main.group(2)).lower()
                    body = m_sub_in_main.group(3).strip()
                    if body:
                        current_q_lines.append(body)
                elif not re.search(r'(?i)(?:Answer\s+the\s+following|Attempt\s+any|Solve\s+any|Write\s+short\s+note)', rest):
                    current_sub_letter = 'a'
                    clean_rest = re.sub(r'^[0-9\s]+', '', rest).strip()
                    if clean_rest:
                        current_q_lines.append(clean_rest)
            continue

        # Skip isolated section instructions (e.g. 'Solve any 4', 'Solve any 2', 'Attempt any three')
        if re.search(r'(?i)^\s*(?:(?:solve|answer|attempt|write\s+short\s+notes?\s+on|note\s*:)\s*(?:any|all|\d+|the|two|three|four|five)|question\s*no\.?\s*\d+\s*is\s*compulsory|figures\s*to\s*the\s*right)\b', line_clean):
            continue

        # Check for isolated standalone marks line (e.g. '5', '10', '[10]', '(5)')
        m_isolated = re.match(r'^[\(\[]?\s*(\d{1,2})\s*(?:marks?|m|pts?)?[\)\]]?\s*$', line_clean, re.I)
        if m_isolated:
            val = int(m_isolated.group(1))
            if 1 <= val <= 20:
                current_marks = val
                continue

        # Check for subquestion line: (a), a., a), a_, a:
        m_sub = sub_q_pat.match(line_clean)
        if m_sub:
            cand_letter = (m_sub.group(1) or m_sub.group(2)).lower()
            cand_body = m_sub.group(3).strip()
            flush_sub_question()
            current_sub_letter = cand_letter
            current_page = p_num
            valid_hint = default_marks_hint if (default_marks_hint and 1 <= default_marks_hint <= 20) else None
            current_marks = 5 if current_main_q == 1 else (valid_hint or 10)
            if cand_body:
                current_q_lines.append(cand_body)
            continue

        # Continuation line for the active subquestion (stitches wrapped paragraphs seamlessly)
        if current_sub_letter:
            current_q_lines.append(line_clean)

    flush_sub_question()
    return questions


def segment_mcq_paper(
    pages_lines: List[List[str]],
    default_marks_hint: Optional[int] = 1
) -> List[Dict[str, Any]]:
    """
    Dedicated Objective & Multiple-Choice Question (MCQ) Parser:
    - Segments question stems, multiple options (A, B, C, D), and Answer Keys.
    - Handles single-line horizontal options (A) ... (B) ... (C) ... (D) ... and vertical lines.
    - Captures inline answer indicators ('Ans: B', 'Answer: (C)', 'Key: A') and bottom answer key tables.
    - Strips isolated marks noise and tags each card as question_type='MCQ'.
    """
    flat_lines = []
    page_map = []
    for p_idx, page in enumerate(pages_lines, start=1):
        for line in page:
            flat_lines.append(line.strip())
            page_map.append(p_idx)

    # Filter boilerplate lines
    clean_items = []
    for line, p_num in zip(flat_lines, page_map):
        if not line or len(line) < 2:
            continue
        if is_boilerplate_or_header(line):
            continue
        clean_items.append((line, p_num))

    q_start_pat = re.compile(r'^(?:(?:Q(?:ue(?:stion)?)?[\.\:\s\-_]*|Question\s*)?(\d+)[\.\)\:\s]+)(.*)', re.I)
    opt_start_pat = re.compile(r'^(?:\(?([A-Da-d])[\.\)]|\b([A-Da-d])\.)\s*(.*)')
    ans_pat = re.compile(r'(?i)^(?:ans(?:wer)?|key|correct\s*option)[\s\:\.\-]+(?:\(?([A-Da-d])\)?)?')

    # Check for bottom answer key block (e.g. 'Answer Key: 1-A, 2-B, 3-C')
    bottom_keys = {}
    for line, _ in clean_items:
        m_bottom = re.search(r'(?i)\b(?:ans(?:wer)?\s*key|solutions?)\b[\s\:\-]+(.*)', line)
        if m_bottom:
            pairs = re.findall(r'(\d+)[\.\:\-\s]+(?:\(?([A-Da-d])\)?)', m_bottom.group(1))
            for q_idx_str, ans_opt in pairs:
                bottom_keys[int(q_idx_str)] = ans_opt.upper()

    questions = []
    curr_num = None
    curr_stem_lines = []
    curr_options = []
    curr_ans = None
    curr_page = 1
    curr_marks = default_marks_hint or 1

    def flush_mcq():
        nonlocal curr_num, curr_stem_lines, curr_options, curr_ans, curr_page, curr_marks
        if not curr_stem_lines and not curr_options:
            return
        stem = " ".join(curr_stem_lines).strip()
        # Clean marks from stem or options
        m_match = re.search(r'[\(\[]\s*(\d{1,2})\s*(?:marks?|m|pts?)?[\)\]]', stem, re.I)
        m_val = curr_marks
        if m_match:
            try:
                m_val = int(m_match.group(1))
                stem = re.sub(r'[\(\[]\s*(\d{1,2})\s*(?:marks?|m|pts?)?[\)\]]', '', stem).strip()
            except ValueError:
                pass

        # Clean trailing marks from options
        cleaned_opts = []
        for opt in curr_options:
            clean_opt = re.sub(r'[\(\[]\s*(\d{1,2})\s*(?:marks?|m|pts?)?[\)\]]', '', opt).strip()
            cleaned_opts.append(clean_opt)

        q_idx_final = curr_num if curr_num else (len(questions) + 1)
        final_ans = curr_ans or bottom_keys.get(q_idx_final)

        if len(stem) >= 3 or cleaned_opts:
            questions.append({
                "question_number": str(q_idx_final),
                "section": "Multiple Choice Questions (MCQ)",
                "page": curr_page,
                "raw_text": stem,
                "content": stem,
                "stem": stem,
                "options": cleaned_opts,
                "correct_answer": final_ans,
                "marks": m_val,
                "question_type": "MCQ",
                "subquestions": []
            })

        curr_num = None
        curr_stem_lines = []
        curr_options = []
        curr_ans = None
        curr_marks = default_marks_hint or 1

    for line, p_num in clean_items:
        # Check Answer Key line
        m_ans = ans_pat.match(line)
        if m_ans:
            val = m_ans.group(1)
            if not val:
                rem = re.sub(r'(?i)^(?:ans(?:wer)?|key|correct\s*option)[\s\:\.\-]+', '', line).strip()
                m_sub = re.search(r'\b([A-Da-d])\b', rem)
                val = m_sub.group(1) if m_sub else None
            if val:
                curr_ans = val.upper()
            continue

        # Check Horizontal options on single line: 'A) 433 MHz   B) 868 MHz   C) 2.4 GHz   D) 5 GHz'
        horiz_opts = list(re.finditer(r'(?:^|\s{2,}|\t)(?:\(?([A-Da-d])[\.\)]|\b([A-Da-d])\.)\s+([^\t]+?)(?=(?:(?:\s{2,}|\t)(?:\(?[A-Da-d][\.\)]|[A-Da-d]\.))|$)', line))
        if len(horiz_opts) >= 2:
            for ho in horiz_opts:
                lbl = (ho.group(1) or ho.group(2)).upper()
                txt = ho.group(3).strip()
                curr_options.append(f"({lbl}) {txt}")
            continue

        is_opt = opt_start_pat.match(line)
        m_q = q_start_pat.match(line)

        if m_q and not is_opt:
            flush_mcq()
            curr_num = int(m_q.group(1))
            curr_page = p_num
            body = m_q.group(2).strip()
            if body:
                # Check if body contains inline options
                sub_opts = list(re.finditer(r'(?:\(?([A-Da-d])[\.\)]|\b([A-Da-d])\.)\s+([^\(]+?)(?=(?:\(?[A-Da-d][\.\)]|[A-Da-d]\.)|$)', body))
                if len(sub_opts) >= 2:
                    first_pos = sub_opts[0].start()
                    curr_stem_lines.append(body[:first_pos].strip())
                    for so in sub_opts:
                        lbl = (so.group(1) or so.group(2)).upper()
                        curr_options.append(f"({lbl}) {so.group(3).strip()}")
                else:
                    curr_stem_lines.append(body)
            continue

        if is_opt:
            lbl = (is_opt.group(1) or is_opt.group(2)).upper()
            body = is_opt.group(3).strip()
            curr_options.append(f"({lbl}) {body}")
            continue

        if curr_options:
            curr_options[-1] = curr_options[-1] + " " + line
        else:
            curr_stem_lines.append(line)

    flush_mcq()
    return questions


def segment_question_paper(
    pages_lines: List[List[str]],
    subject: str = "Computer Science",
    default_marks_hint: Optional[int] = None,
    paper_mode: str = "theory"
) -> List[Dict[str, Any]]:
    """
    Segments full multi-page question paper lines into structured question blocks.
    - paper_mode='mcq': Uses dedicated Objective & MCQ parsing engine
    - paper_mode='theory': Handles descriptive essay questions and native Mumbai University exam formats
    """
    # ── SPECIALIZED MCQ / OBJECTIVE ENGINE ──
    if paper_mode and paper_mode.lower() == "mcq":
        mcq_questions = segment_mcq_paper(pages_lines, default_marks_hint=default_marks_hint or 1)
        if mcq_questions:
            print(f"  [🔘 MCQ ENGINE] Successfully segmented {len(mcq_questions)} objective MCQ cards.")
            return mcq_questions

    # ── SPECIALIZED MUMBAI UNIVERSITY PAPERS HANDLER (THEORY) ──
    if is_mumbai_university_paper(pages_lines):
        mu_questions = segment_mumbai_university_paper(pages_lines, default_marks_hint=default_marks_hint)
        if mu_questions:
            print(f"  [🏛️ MUMBAI UNIVERSITY ENGINE] Successfully segmented {len(mu_questions)} atomic subquestions.")
            return mu_questions

    raw_questions = []
    current_section = None
    valid_hint = default_marks_hint if (default_marks_hint and 1 <= default_marks_hint <= 20) else None
    current_section_marks = valid_hint
    current_q_num = None
    current_lines = []
    current_page = 1

    # Main question start regex:
    # 1. 'Q.1', 'Q1', 'Question 1', 'Que 1', 'Q1.'
    # 2. '1.', '2)', '[1]', '(1)'
    q_start_regex = re.compile(
        r'^(?:'
        r'(?:Q(?:ue(?:stion)?)?[\.\:\s\-_]*(\d+)[A-Za-z]?[\.\:\s\-_]*)'  # Q.1, Question 2
        r'|'
        r'(?:\[(\d+)\][\.\:\s\-_]*)'                                      # [1]
        r'|'
        r'(?:\((\d+)\)[\.\:\s\-_]*)'                                      # (1)
        r'|'
        r'(?:(\d+)[\.\)]\s+(?=[A-Za-z]))'                                 # 1. Explain...
        r')',
        re.IGNORECASE
    )

    def flush_current_question():
        nonlocal current_lines, current_q_num, current_page
        if not current_lines:
            return
        full_text = "\n".join(current_lines).strip()
        if len(full_text) < 6:
            current_lines = []
            return

        # Check for MCQ options
        options, text_after_options = extract_mcq_options(full_text)

        # Check for subquestions if not MCQ
        subquestions = []
        if not options:
            subquestions, text_after_subs = extract_subquestions(full_text)

        # Discard standalone instruction text (e.g. 'Solve any 4', 'Attempt any 3', 'Answer any two')
        if not subquestions and re.search(r'(?i)^\s*(?:(?:solve|answer|attempt|write\s+short\s+notes?\s+on|note\s*:)\s*(?:any|all|\d+|the|two|three|four|five)|question\s*no\.?\s*\d+\s*is\s*compulsory|figures\s*to\s*the\s*right)\b', full_text.strip()):
            current_lines = []
            return

        # If subquestions are detected, unpack each into an individual atomic question card
        if subquestions:
            base_q_num = str(current_q_num) if current_q_num else str(len(raw_questions) + 1)
            for sq in subquestions:
                sub_label = sq.get("label", "a")
                sub_text = sq.get("text", "")
                sub_marks = sq.get("marks") or current_section_marks or 5
                if sub_marks > 20:
                    sub_marks = 5
                # Skip subquestions that are purely instructions
                if re.search(r'(?i)^\s*(?:(?:solve|answer|attempt|write\s+short\s+notes?\s+on|note\s*:)\s*(?:any|all|\d+|the|two|three|four|five)|question\s*no\.?\s*\d+\s*is\s*compulsory)\b', sub_text.strip()):
                    continue
                if len(sub_text.strip()) >= 5:
                    raw_questions.append({
                        "question_number": f"Q{base_q_num}({sub_label})",
                        "section": current_section or f"Question {base_q_num}",
                        "page": current_page,
                        "raw_text": sub_text,
                        "marks": sub_marks,
                        "subquestions": [],
                        "options": []
                    })
            current_lines = []
            return

        final_text = full_text

        # Extract marks using contextual section/pool marks as fallback
        marks_val, text_no_marks = extract_marks_from_text(final_text, fallback_marks=current_section_marks)
        if marks_val > 20:
            marks_val = 10 if (current_q_num and str(current_q_num) != '1') else 5

        raw_questions.append({
            "question_number": str(current_q_num) if current_q_num else str(len(raw_questions) + 1),
            "section": current_section,
            "page": current_page,
            "raw_text": text_no_marks if (text_no_marks and len(text_no_marks) >= 5) else final_text,
            "marks": marks_val,
            "subquestions": subquestions,
            "options": options
        })
        current_lines = []

    for p_idx, page in enumerate(pages_lines, start=1):
        for line in page:
            clean = clean_line_noise(line)
            if not clean:
                continue

            # Check for Section or Pool header FIRST
            sec_header = detect_section_header(clean)
            if sec_header:
                flush_current_question()
                current_section = sec_header
                hdr_m = detect_marks_from_header_or_text(clean)
                if hdr_m:
                    current_section_marks = hdr_m
                continue

            m_q_cand = q_start_regex.match(clean)
            hdr_m = None if m_q_cand else detect_marks_from_header_or_text(clean)
            if hdr_m and len(clean) <= 80 and any(k in clean.lower() for k in ("pool", "marks", "questions", "part", "section", "carries", "each")):
                flush_current_question()
                clean_title = clean.split('–')[0].split('-')[0].strip()
                current_section = clean_title if len(clean_title) <= 30 else f"{hdr_m} Marks Pool"
                current_section_marks = hdr_m
                continue

            # Ignore instructions and headers
            if is_boilerplate_or_header(clean):
                continue

            # Check if line starts a new question
            m = q_start_regex.match(clean)
            if m:
                # Flush existing question
                flush_current_question()
                # Find matching question number group
                q_num = m.group(1) or m.group(2) or m.group(3) or m.group(4)
                current_q_num = q_num
                current_page = p_idx
                # Strip marker prefix
                stripped = clean[m.end():].strip()
                if stripped:
                    current_lines.append(stripped)
            else:
                # Append to current question or check continuation
                if current_lines:
                    current_lines.append(clean)
                else:
                    # Might be question 1 without explicit marker (e.g. at beginning of paper)
                    first_word = clean.split()[0].lower() if clean.split() else ""
                    action_verbs = {"explain", "describe", "define", "what", "state", "calculate", "derive", "prove", "design", "discuss", "differentiate", "compare", "write", "how", "why"}
                    if len(clean) > 15 and (first_word in action_verbs or clean.endswith("?")):
                        current_q_num = str(len(raw_questions) + 1)
                        current_page = p_idx
                        current_lines.append(clean)

    flush_current_question()
    return raw_questions
