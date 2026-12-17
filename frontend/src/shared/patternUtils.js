export const MAX_PHOTO_BYTES = 200 * 1024;
export const MAX_WATERMARK_BYTES = 150 * 1024;
export const SUB_LABELS = 'abcdefghijklmnopqrstuvwxyz'.split('');
export const UPPER_SUB_LABELS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'.split('');

export const QUICK_INSTRUCTION_CHIPS = [
  'Question No. 1 is compulsory.',
  'Answer any three questions out of the remaining four questions.',
  'Figures to the right indicate full marks.',
  'Assumptions should be made clearly and stated wherever necessary.',
  'Illustrate answers with neat labelled diagrams wherever necessary.',
];

export const BUILTIN_PATTERN_PRESETS = [
  {
    pattern_id: 'pat_ia_20m',
    name: 'Internal Assessment (20M)',
    exam_type: 'INTERNAL_ASSESSMENT',
    is_system_preset: true,
    header_photo_base64: null,
    exam_metadata: {
      paper_layout_standard: 'Official Autonomous Paper (A4 Standard)',
      institute_name: "Vasantdada Patil Pratishthan's College of Engineering & Visual Arts",
      exam_title: 'INTERNAL ASSESSMENT - I (IA-I) EXAMINATION SH-2026',
      duration: '1 Hour',
      department: 'Information Technology',
      class_semester: 'BE / VII',
      course_code: 'CHC701',
      division: 'A/B',
      exam_date: '19/08/2025',
      time_slot: '10:00 to 11:00',
      instructions_heading: 'N.B.:',
      show_question_paper_code_label: false,
      document_control_code: '',
      center_watermark_base64: null,
      max_marks: 20,
    },
    instructions: [
      'All questions are compulsory.',
      'Assume suitable data wherever necessary.',
      'Draw neat diagrams wherever applicable.',
    ],
    layout_options: {
      border_style: 'TABLE_GRID',
      show_blooms_column: true,
      show_co_column: true,
      sub_question_label_style: 'LOWER_PAREN',
      bl_display_format: 'NUMERIC',
    },
    difficulty_distribution: { easy_pct: 30, medium_pct: 50, hard_pct: 20 },
    sections: [
      {
        id: 'sec_q1',
        question_no: 'Q.1',
        title: 'Answer the following:',
        block_type: 'SUB_QUESTIONS',
        attempt_rule: '',
        short_note_count: 1,
        allocated_marks: 5,
        attempt_count: 3,
        attempt_label: 'Attempt All 3 Questions',
        sub_questions: [
          { label: 'a', marks: 2 },
          { label: 'b', marks: 2 },
          { label: 'c', marks: 1 },
        ],
      },
      {
        id: 'sec_q2',
        question_no: 'Q.2',
        title: 'Standalone Question:',
        block_type: 'SINGLE_QUESTION',
        attempt_rule: '',
        short_note_count: 1,
        allocated_marks: 5,
        attempt_count: 1,
        attempt_label: 'Compulsory Question',
        sub_questions: [],
      },
      {
        id: 'sec_q3',
        question_no: 'Q.3',
        title: 'Standalone Question:',
        block_type: 'SINGLE_QUESTION',
        attempt_rule: '',
        short_note_count: 1,
        allocated_marks: 5,
        attempt_count: 1,
        attempt_label: 'Compulsory Question',
        sub_questions: [],
      },
      {
        id: 'sec_q4',
        question_no: 'Q.4',
        title: 'Standalone Question:',
        block_type: 'SINGLE_QUESTION',
        attempt_rule: '',
        short_note_count: 1,
        allocated_marks: 5,
        attempt_count: 1,
        attempt_label: 'Compulsory Question',
        sub_questions: [],
      },
      {
        id: 'sec_q5',
        question_no: 'Q.5',
        title: 'Write short note on anyone:',
        block_type: 'SHORT_NOTE_GROUP',
        attempt_rule: 'Any 1 of 2',
        short_note_count: 2,
        allocated_marks: 5,
        attempt_count: 1,
        attempt_label: 'Write short note on anyone',
        sub_questions: [
          { label: '1', marks: 5 },
          { label: '2', marks: 5 },
        ],
      },
    ],
  },
  {
    pattern_id: 'pat_midterm_30m',
    name: 'Mid-Term Test (30M)',
    exam_type: 'MID_TERM',
    is_system_preset: true,
    header_photo_base64: null,
    exam_metadata: {
      paper_layout_standard: 'Official Autonomous Paper (A4 Standard)',
      institute_name: "Vasantdada Patil Pratishthan's College of Engineering & Visual Arts",
      exam_title: 'MID-TERM AUTONOMOUS TEST (2026)',
      duration: '1.5 Hours (90 Mins)',
      department: 'Information Technology',
      class_semester: 'BE / VII',
      course_code: 'ITC701',
      division: '',
      exam_date: '',
      time_slot: '',
      instructions_heading: 'Note :-',
      show_question_paper_code_label: false,
      document_control_code: '',
      center_watermark_base64: null,
      max_marks: 30,
    },
    instructions: [
      'Question No. 1 is compulsory.',
      'Attempt sub-questions as indicated in Q.2 and Q.3.',
      'Figures to the right indicate full marks.',
      'Assume suitable data wherever necessary and state it clearly.',
    ],
    layout_options: {
      border_style: 'TABLE_GRID',
      show_blooms_column: true,
      show_co_column: true,
      sub_question_label_style: 'LOWER_PAREN',
      bl_display_format: 'L_PREFIX',
    },
    difficulty_distribution: { easy_pct: 30, medium_pct: 50, hard_pct: 20 },
    sections: [
      {
        id: 'sec_q1',
        question_no: 'Q.1',
        title: 'Solve any TWO of the following:',
        block_type: 'SUB_QUESTIONS',
        attempt_rule: 'Any 2 of 3 Questions',
        short_note_count: 1,
        allocated_marks: 10,
        attempt_count: 2,
        attempt_label: 'Any 2 of 3 Questions',
        sub_questions: [
          { label: 'a', marks: 5 },
          { label: 'b', marks: 5 },
          { label: 'c', marks: 5 },
        ],
      },
      {
        id: 'sec_q2',
        question_no: 'Q.2',
        title: 'Solve any TWO of the following:',
        block_type: 'SUB_QUESTIONS',
        attempt_rule: 'Any 2 of 3 Questions',
        short_note_count: 1,
        allocated_marks: 10,
        attempt_count: 2,
        attempt_label: 'Any 2 of 3 Questions',
        sub_questions: [
          { label: 'a', marks: 5 },
          { label: 'b', marks: 5 },
          { label: 'c', marks: 5 },
        ],
      },
      {
        id: 'sec_q3',
        question_no: 'Q.3',
        title: 'Solve any TWO of the following:',
        block_type: 'SUB_QUESTIONS',
        attempt_rule: 'Any 2 of 3 Questions',
        short_note_count: 1,
        allocated_marks: 10,
        attempt_count: 2,
        attempt_label: 'Any 2 of 3 Questions',
        sub_questions: [
          { label: 'a', marks: 5 },
          { label: 'b', marks: 5 },
          { label: 'c', marks: 5 },
        ],
      },
    ],
  },
  {
    pattern_id: 'pat_endsem_80m',
    name: 'End Semester Exam (80M)',
    exam_type: 'END_SEM',
    is_system_preset: true,
    header_photo_base64: null,
    exam_metadata: {
      paper_layout_standard: 'Official Autonomous Paper (A4 Standard)',
      institute_name: "Vasantdada Patil Pratishthan's College of Engineering & Visual Arts",
      exam_title: 'END SEMESTER EXAMINATION (NOV/DEC 2026)',
      duration: '3 Hours (180 Mins)',
      department: 'Information Technology',
      class_semester: 'BE / VII',
      course_code: 'ILO7013',
      division: '',
      exam_date: '',
      time_slot: '',
      instructions_heading: 'Note :-',
      show_question_paper_code_label: true,
      document_control_code: 'VPPCOE&VA-DM-ES-FF-34-00-29/12/23',
      center_watermark_base64: null,
      max_marks: 80,
    },
    instructions: [
      'Question No. 1 is compulsory.',
      'Attempt any THREE questions out of remaining FOUR questions (Q.2 - Q.5).',
      'Figures to the right indicate full marks.',
      'Assumptions should be made clearly and stated wherever necessary.',
    ],
    layout_options: {
      border_style: 'TABLE_GRID',
      show_blooms_column: true,
      show_co_column: true,
      sub_question_label_style: 'UPPER_SPLIT_COL',
      bl_display_format: 'L_PREFIX',
    },
    difficulty_distribution: { easy_pct: 30, medium_pct: 50, hard_pct: 20 },
    sections: [
      {
        id: 'sec_q1',
        question_no: 'Q.1',
        title: 'Solve any four',
        block_type: 'SUB_QUESTIONS',
        attempt_rule: 'Solve any four',
        short_note_count: 1,
        allocated_marks: 20,
        attempt_count: 4,
        attempt_label: 'Any 4 of 5 Questions',
        sub_questions: [
          { label: 'A', marks: 5 },
          { label: 'B', marks: 5 },
          { label: 'C', marks: 5 },
          { label: 'D', marks: 5 },
          { label: 'E', marks: 5 },
        ],
      },
      {
        id: 'sec_q2',
        question_no: 'Q.2',
        title: 'Answer the following:',
        block_type: 'SUB_QUESTIONS',
        attempt_rule: '',
        short_note_count: 1,
        allocated_marks: 20,
        attempt_count: 3,
        attempt_label: 'Attempt All 3 Questions',
        sub_questions: [
          { label: 'A', marks: 5 },
          { label: 'B', marks: 5 },
          { label: 'C', marks: 10 },
        ],
      },
      {
        id: 'sec_q3',
        question_no: 'Q.3',
        title: 'Answer the following:',
        block_type: 'SUB_QUESTIONS',
        attempt_rule: '',
        short_note_count: 1,
        allocated_marks: 20,
        attempt_count: 3,
        attempt_label: 'Attempt All 3 Questions',
        sub_questions: [
          { label: 'A', marks: 5 },
          { label: 'B', marks: 5 },
          { label: 'C', marks: 10 },
        ],
      },
      {
        id: 'sec_q4',
        question_no: 'Q.4',
        title: 'Answer the following:',
        block_type: 'SUB_QUESTIONS',
        attempt_rule: '',
        short_note_count: 1,
        allocated_marks: 20,
        attempt_count: 3,
        attempt_label: 'Attempt All 3 Questions',
        sub_questions: [
          { label: 'A', marks: 5 },
          { label: 'B', marks: 5 },
          { label: 'C', marks: 10 },
        ],
      },
      {
        id: 'sec_q5',
        question_no: 'Q.5',
        title: 'Answer the following:',
        block_type: 'SUB_QUESTIONS',
        attempt_rule: '',
        short_note_count: 1,
        allocated_marks: 20,
        attempt_count: 3,
        attempt_label: 'Attempt All 3 Questions',
        sub_questions: [
          { label: 'A', marks: 5 },
          { label: 'B', marks: 5 },
          { label: 'C', marks: 10 },
        ],
      },
    ],
  },
];

export const getSectionQuestionCount = (sec) => {
  if (!sec || typeof sec !== 'object') return 0;
  const btype = String(sec.block_type || 'SUB_QUESTIONS').toUpperCase();
  const subs = Array.isArray(sec.sub_questions) ? sec.sub_questions : [];
  if (btype === 'SINGLE_QUESTION') return 1;
  if (btype === 'SHORT_NOTE_GROUP') {
    return Math.max(subs.length, Number(sec.short_note_count) || 2, 1);
  }
  return subs.length || Math.max(0, Number(sec.count) || 0);
};

export const getPatternTotalSubquestions = (pattern) => {
  const secs = Array.isArray(pattern?.sections) ? pattern.sections : [];
  return secs.reduce((sum, s) => sum + getSectionQuestionCount(s), 0);
};

export const getPatternMaxMarks = (pattern) => {
  const secs = Array.isArray(pattern?.sections) ? pattern.sections : [];
  return secs.reduce((sum, s) => sum + (Number(s.allocated_marks) || 0), 0);
};

export const formatPatternSummaryChip = (pattern) => {
  const p = pattern?.blueprint || pattern;
  const name = p?.name || 'Pattern';
  const qs = getPatternTotalSubquestions(p);
  const border = String(p?.layout_options?.border_style || 'TABLE_GRID').toUpperCase() === 'NO_BORDER'
    ? 'No Border'
    : 'Table Grid';
  const showCo = Boolean(p?.layout_options?.show_co_column);
  const showBloom = Boolean(p?.layout_options?.show_blooms_column);
  const cols = showCo && showBloom
    ? 'CO + BL'
    : showCo
    ? 'CO Only'
    : showBloom
    ? 'BL Only'
    : 'No Extra Columns';
  return `${name} • ${qs} Qs • ${border} • ${cols}`;
};

export const normalizePaperSizeUi = (raw) => {
  const s = String(raw || 'A4').trim().toLowerCase();
  if (s.includes('letter')) return 'Letter';
  if (s.includes('legal')) return 'Legal';
  return 'A4';
};

export const normalizeDuplexModeUi = (raw) => {
  const s = String(raw || 'simplex').trim().toLowerCase();
  if (s.includes('long') || s === 'vertical') return 'long';
  if (s.includes('short') || s === 'horizontal') return 'short';
  return 'simplex';
};

export const normalizePatternShape = (raw, fallbackSubject = 'General') => {
  const src = raw && typeof raw === 'object' ? raw : {};
  const fallback = JSON.parse(JSON.stringify(BUILTIN_PATTERN_PRESETS[0]));
  const layoutSrc = src.layout_options || {};
  const splitSubCol = String(layoutSrc.sub_question_label_style || 'LOWER_PAREN').toUpperCase() === 'UPPER_SPLIT_COL';
  const labelPool = splitSubCol ? UPPER_SUB_LABELS : SUB_LABELS;
  const secsRaw = Array.isArray(src.sections) && src.sections.length > 0 ? src.sections : fallback.sections;
  const sections = secsRaw.map((sec, idx) => {
    let btype = String(sec.block_type || 'SUB_QUESTIONS').toUpperCase();
    if (!['SUB_QUESTIONS', 'SINGLE_QUESTION', 'SHORT_NOTE_GROUP'].includes(btype)) {
      btype = 'SUB_QUESTIONS';
    }
    const rawSubsList = Array.isArray(sec.sub_questions)
      ? sec.sub_questions
      : Array.isArray(sec.subparts)
      ? sec.subparts
      : [];
    let sub_questions;
    if (btype === 'SINGLE_QUESTION') {
      sub_questions = [];
    } else if (btype === 'SHORT_NOTE_GROUP') {
      const snCount = Math.max(rawSubsList.length, Number(sec.short_note_count) || 2, 1);
      sub_questions = Array.from({ length: snCount }, (_, spIdx) => ({
        label: String(rawSubsList[spIdx]?.label || String(spIdx + 1)),
        marks: Math.max(1, Number(sec.allocated_marks || rawSubsList[spIdx]?.marks || 5)),
      }));
    } else {
      const populated = rawSubsList.length > 0
        ? rawSubsList
        : Array.from({ length: Math.max(1, Number(sec.count || sec.total_questions || 1)) }, (_, spIdx) => ({
            label: labelPool[spIdx % labelPool.length],
            marks: Math.max(1, Number(sec.marks_per_question) || 5),
          }));
      sub_questions = populated.map((sp, spIdx) => ({
        label: String(sp.label || labelPool[spIdx % labelPool.length]).trim() || labelPool[spIdx % labelPool.length],
        marks: Math.max(1, Number(sp.marks) || 5),
      }));
    }
    const slotCount = btype === 'SINGLE_QUESTION' ? 1 : sub_questions.length;
    const attemptCount = Math.max(1, Math.min(slotCount, Number(sec.attempt_count || sec.attempt_questions || slotCount)));
    const defaultAlloc = btype === 'SUB_QUESTIONS'
      ? sub_questions.slice(0, attemptCount).reduce((s, sp) => s + sp.marks, 0)
      : 5;
    return {
      id: String(sec.id || sec.section_id || `sec_q${idx + 1}`),
      question_no: String(sec.question_no || sec.name || `Q.${idx + 1}`),
      title: String(sec.title || sec.instructions || (btype === 'SHORT_NOTE_GROUP' ? 'Write short note on anyone:' : 'Answer the following:')),
      block_type: btype,
      attempt_rule: String(sec.attempt_rule || '').trim(),
      short_note_count: btype === 'SHORT_NOTE_GROUP' ? Math.max(sub_questions.length, Number(sec.short_note_count) || 2, 1) : 1,
      allocated_marks: Math.max(1, Number(sec.allocated_marks || defaultAlloc || 5)),
      attempt_count: attemptCount,
      attempt_label:
        String(sec.attempt_label || '').trim() ||
        (btype === 'SINGLE_QUESTION'
          ? 'Compulsory Question'
          : btype === 'SHORT_NOTE_GROUP'
          ? 'Write short note on anyone'
          : attemptCount >= sub_questions.length
          ? `Attempt All ${sub_questions.length} Questions`
          : `Any ${attemptCount} of ${sub_questions.length} Questions`),
      sub_questions,
      ...(sec.topic ? { topic: String(sec.topic) } : {}),
    };
  });

  const calcMax = sections.reduce((sum, s) => sum + s.allocated_marks, 0);
  const metaSrc = src.exam_metadata || {};
  const distSrc = src.difficulty_distribution || {};
  const easyPct = Number.isFinite(Number(distSrc.easy_pct)) ? Number(distSrc.easy_pct) : 30;
  const medPct = Number.isFinite(Number(distSrc.medium_pct)) ? Number(distSrc.medium_pct) : 50;
  const hardPct = Number.isFinite(Number(distSrc.hard_pct)) ? Number(distSrc.hard_pct) : Math.max(0, 100 - easyPct - medPct);

  const instrList = Array.isArray(src.instructions)
    ? src.instructions.map(x => String(x).trim()).filter(Boolean)
    : typeof src.instructions === 'string'
    ? src.instructions.split('\n').map(x => x.trim()).filter(Boolean)
    : fallback.instructions;

  const instrHeadingRaw = String(metaSrc.instructions_heading || 'Note :-').trim();
  const instrHeading = ['N.B.:', 'Note :-', 'Instructions to Candidates:'].includes(instrHeadingRaw)
    ? instrHeadingRaw
    : 'Note :-';

  const hasInst = metaSrc.institute_name !== undefined && metaSrc.institute_name !== null;
  const hasTitle = metaSrc.exam_title !== undefined && metaSrc.exam_title !== null;
  const hasClosingText = metaSrc.closing_text !== undefined && metaSrc.closing_text !== null;
  const rawMax = metaSrc.max_marks;
  const parsedMax = rawMax === '' ? '' : (Number.isFinite(Number(rawMax)) && Number(rawMax) >= 1 ? Number(rawMax) : (calcMax || 20));

  return {
    pattern_id: String(src.pattern_id || 'pat_custom_1'),
    name: String(src.name || 'Custom Pattern'),
    exam_type: String(src.exam_type || 'CUSTOM'),
    is_system_preset: Boolean(src.is_system_preset),
    header_photo_base64: src.header_photo_base64 || null,
    exam_metadata: {
      paper_layout_standard: normalizePaperSizeUi(metaSrc.paper_layout_standard || src.paper_layout_standard),
      duplex_mode: normalizeDuplexModeUi(metaSrc.duplex_mode || src.duplex_mode),
      institute_name: hasInst ? String(metaSrc.institute_name) : (src.institute !== undefined ? String(src.institute) : fallback.exam_metadata.institute_name),
      exam_title: hasTitle ? String(metaSrc.exam_title) : (src.exam_title !== undefined ? String(src.exam_title) : fallback.exam_metadata.exam_title),
      duration: String(metaSrc.duration || src.duration || fallback.exam_metadata.duration),
      department: String(metaSrc.department || src.department || 'Information Technology'),
      class_semester: String(metaSrc.class_semester || src.class_semester || 'BE / VII'),
      course_code: String(metaSrc.course_code || src.course_code || ''),
      division: String(metaSrc.division || src.division || ''),
      exam_date: String(metaSrc.exam_date || src.exam_date || ''),
      time_slot: String(metaSrc.time_slot || src.time_slot || ''),
      instructions_heading: instrHeading,
      show_question_paper_code_label: Boolean(metaSrc.show_question_paper_code_label),
      document_control_code: String(metaSrc.document_control_code || ''),
      closing_text: hasClosingText
        ? String(metaSrc.closing_text)
        : (src.closing_text !== undefined && src.closing_text !== null ? String(src.closing_text) : '-- ALL THE BEST --'),
      center_watermark_base64: metaSrc.center_watermark_base64 || src.center_watermark_base64 || null,
      max_marks: parsedMax,
      subject: metaSrc.subject || src.subject || fallbackSubject,
    },
    instructions: instrList,
    layout_options: {
      border_style: String(layoutSrc.border_style || 'TABLE_GRID').toUpperCase() === 'NO_BORDER' ? 'NO_BORDER' : 'TABLE_GRID',
      show_blooms_column: layoutSrc.show_blooms_column !== undefined ? Boolean(layoutSrc.show_blooms_column) : true,
      show_co_column: layoutSrc.show_co_column !== undefined ? Boolean(layoutSrc.show_co_column) : true,
      sub_question_label_style: splitSubCol ? 'UPPER_SPLIT_COL' : 'LOWER_PAREN',
      bl_display_format: String(layoutSrc.bl_display_format || 'L_PREFIX').toUpperCase() === 'NUMERIC' ? 'NUMERIC' : 'L_PREFIX',
    },
    difficulty_distribution: {
      easy_pct: easyPct,
      medium_pct: medPct,
      hard_pct: hardPct,
    },
    sections,
  };
};

export const estimateBase64Bytes = (dataUri) => {
  if (!dataUri || !dataUri.includes(',')) return 0;
  const b64 = dataUri.split(',')[1].replace(/\s+/g, '');
  const pad = b64.endsWith('==') ? 2 : b64.endsWith('=') ? 1 : 0;
  return Math.max(0, Math.floor((b64.length * 3) / 4) - pad);
};

export const compressImageFileToBase64 = (file, maxBytes = MAX_PHOTO_BYTES) =>
  new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onerror = () => reject(new Error('Failed to read selected image file'));
    reader.onload = () => {
      const img = new Image();
      img.onerror = () => reject(new Error('Unsupported or corrupted image file'));
      img.onload = () => {
        const canvas = document.createElement('canvas');
        const ctx = canvas.getContext('2d');
        let maxDim = 900;
        let quality = 0.86;
        let resultUri = '';

        for (let attempt = 0; attempt < 10; attempt++) {
          const scale = Math.min(1, maxDim / Math.max(img.width, img.height, 1));
          canvas.width = Math.max(1, Math.round(img.width * scale));
          canvas.height = Math.max(1, Math.round(img.height * scale));
          ctx.fillStyle = '#FFFFFF';
          ctx.fillRect(0, 0, canvas.width, canvas.height);
          ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
          resultUri = canvas.toDataURL('image/jpeg', quality);
          if (estimateBase64Bytes(resultUri) <= maxBytes) {
            resolve({ dataUri: resultUri, bytes: estimateBase64Bytes(resultUri) });
            return;
          }
          quality = Math.max(0.35, quality - 0.1);
          maxDim = Math.max(240, Math.round(maxDim * 0.8));
        }

        if (estimateBase64Bytes(resultUri) <= maxBytes) {
          resolve({ dataUri: resultUri, bytes: estimateBase64Bytes(resultUri) });
        } else {
          reject(new Error(`Unable to compress image under ${Math.round(maxBytes / 1024)} KB. Please choose a smaller image.`));
        }
      };
      img.src = String(reader.result || '');
    };
    reader.readAsDataURL(file);
  });

export const validatePatternClient = (p) => {
  if (!p || typeof p !== 'object') return 'Blueprint must be a JSON object.';
  if (!Array.isArray(p.sections) || p.sections.length === 0) return 'Blueprint must contain at least one question block.';
  for (let i = 0; i < p.sections.length; i++) {
    const s = p.sections[i];
    const btype = String(s.block_type || 'SUB_QUESTIONS').toUpperCase();
    if (btype === 'SUB_QUESTIONS') {
      if (!Array.isArray(s.sub_questions) || s.sub_questions.length === 0) {
        return `Block ${s.question_no || `Q.${i + 1}`} must have at least one sub-question.`;
      }
      for (const sp of s.sub_questions) {
        if (!Number.isFinite(Number(sp.marks)) || Number(sp.marks) < 1) {
          return `Invalid marks in ${s.question_no}(${sp.label}): must be >= 1.`;
        }
      }
    } else if (btype === 'SHORT_NOTE_GROUP') {
      if (Math.max(Number(s.short_note_count) || 0, (s.sub_questions || []).length) < 1) {
        return `Short Note block ${s.question_no || `Q.${i + 1}`} must have at least 1 item.`;
      }
    }
  }
  const dist = p.difficulty_distribution || {};
  const pctSum = Number(dist.easy_pct || 0) + Number(dist.medium_pct || 0) + Number(dist.hard_pct || 0);
  if (pctSum !== 100) {
    return `Difficulty percentages must sum to 100% (currently ${pctSum}%).`;
  }
  if (p.header_photo_base64 && estimateBase64Bytes(p.header_photo_base64) > MAX_PHOTO_BYTES) {
    return 'Custom header photo exceeds 200 KB limit.';
  }
  if (p.exam_metadata?.center_watermark_base64 && estimateBase64Bytes(p.exam_metadata.center_watermark_base64) > MAX_WATERMARK_BYTES) {
    return 'Center watermark emblem exceeds 150 KB limit.';
  }
  const mm = Number(p.exam_metadata?.max_marks);
  if (!Number.isFinite(mm) || mm < 1) {
    return 'Max Marks must be a positive integer >= 1.';
  }
  return null;
};

export const recalculateSubQuestionMarks = (section, splitSubCol = false) => {
  const btype = String(section?.block_type || 'SUB_QUESTIONS').toUpperCase();
  const labelPool = splitSubCol ? UPPER_SUB_LABELS : SUB_LABELS;
  const alloc = Math.max(1, parseInt(section?.allocated_marks, 10) || 1);

  if (btype === 'SINGLE_QUESTION') {
    return {
      ...section,
      allocated_marks: alloc,
      attempt_count: 1,
      attempt_label: 'Standalone Question',
      sub_questions: [],
    };
  }
  if (btype === 'SHORT_NOTE_GROUP') {
    const snCount = Math.max(1, Number(section?.short_note_count) || (section?.sub_questions || []).length || 2);
    return {
      ...section,
      allocated_marks: alloc,
      short_note_count: snCount,
      attempt_count: Math.min(snCount, Math.max(1, Number(section?.attempt_count) || 1)),
      sub_questions: Array.from({ length: snCount }, (_, i) => ({
        label: String(i + 1),
        marks: alloc,
      })),
    };
  }

  const rawSubs = Array.isArray(section?.sub_questions) && section.sub_questions.length > 0
    ? section.sub_questions
    : [{ label: labelPool[0], marks: alloc }];
  const effectiveAttempt = Math.max(1, Math.min(rawSubs.length, parseInt(section?.attempt_count, 10) || rawSubs.length));
  const baseMarks = Math.floor(alloc / effectiveAttempt);
  const remainder = alloc % effectiveAttempt;
  const relabeledSubs = rawSubs.map((sp, index) => ({
    ...sp,
    label: labelPool[index % labelPool.length] + (index >= 26 ? Math.floor(index / 26) : ''),
    marks: Math.max(1, baseMarks + (index < remainder ? 1 : 0)),
  }));
  return {
    ...section,
    allocated_marks: alloc,
    attempt_count: effectiveAttempt,
    attempt_label:
      effectiveAttempt >= relabeledSubs.length
        ? `Attempt All ${relabeledSubs.length} Questions`
        : `Any ${effectiveAttempt} of ${relabeledSubs.length} Questions`,
    sub_questions: relabeledSubs,
  };
};
