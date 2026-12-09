import React, { useState, useEffect, useCallback, useMemo } from 'react';
import toast from 'react-hot-toast';
import { api } from '../lib/api';

const MAX_PHOTO_BYTES = 200 * 1024;
const MAX_WATERMARK_BYTES = 150 * 1024;
const SUB_LABELS = 'abcdefghijklmnopqrstuvwxyz'.split('');
const UPPER_SUB_LABELS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'.split('');

const QUICK_INSTRUCTION_CHIPS = [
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
      paper_layout_standard: String(metaSrc.paper_layout_standard || 'Official Autonomous Paper (A4 Standard)'),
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

const estimateBase64Bytes = (dataUri) => {
  if (!dataUri || !dataUri.includes(',')) return 0;
  const b64 = dataUri.split(',')[1].replace(/\s+/g, '');
  const pad = b64.endsWith('==') ? 2 : b64.endsWith('=') ? 1 : 0;
  return Math.max(0, Math.floor((b64.length * 3) / 4) - pad);
};

const compressImageFileToBase64 = (file, maxBytes = MAX_PHOTO_BYTES) =>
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

const validatePatternClient = (p) => {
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

const recalculateSubQuestionMarks = (section, splitSubCol = false) => {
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

export default function CoePatternBuilder({
  pattern,
  onChange,
  subject = 'General',
  serverOnline = true,
  adminPassword = '1234',
  addLog = null,
  onPatternSaved = null,
  vaultStats = null,
}) {
  const [presets, setPresets] = useState(BUILTIN_PATTERN_PRESETS.map(p => ({ ...p, blueprint: p })));
  const [presetsBackend, setPresetsBackend] = useState('local');
  const [customPresetName, setCustomPresetName] = useState('');
  const [savingPreset, setSavingPreset] = useState(false);
  const [savingSubjectBp, setSavingSubjectBp] = useState(false);
  const [editorMode, setEditorMode] = useState('interactive'); // 'interactive' | 'json'
  const [rawJsonText, setRawJsonText] = useState('');
  const [jsonError, setJsonError] = useState('');
  const [dragIdx, setDragIdx] = useState(null);

  const safePattern = useMemo(() => normalizePatternShape(pattern, subject), [pattern, subject]);

  const loadPresets = useCallback(async () => {
    if (!serverOnline) return;
    try {
      const res = await api.getPatterns();
      if (Array.isArray(res.presets) && res.presets.length > 0) {
        setPresets(res.presets);
        setPresetsBackend(res.storage_backend || 'local_sqlite');
      }
    } catch {
      // Keep built-in presets if backend unreachable
    }
  }, [serverOnline]);

  useEffect(() => {
    loadPresets();
  }, [loadPresets]);

  useEffect(() => {
    if (editorMode === 'json') {
      setRawJsonText(JSON.stringify(safePattern, null, 2));
      setJsonError('');
    }
  }, [editorMode, safePattern]);

  const commitPattern = (updater) => {
    const nextRaw = typeof updater === 'function' ? updater(safePattern) : updater;
    const normalized = normalizePatternShape(nextRaw, subject);
    onChange(normalized);
  };

  const applyPreset = (presetObj) => {
    const bp = normalizePatternShape(presetObj.blueprint || presetObj, subject);
    bp.exam_metadata = {
      ...bp.exam_metadata,
      subject: subject || bp.exam_metadata.subject,
    };
    onChange(bp);
    toast.success(`Loaded preset: ${bp.name}`);
  };

  const handleSaveCustomPreset = async () => {
    const title = customPresetName.trim();
    if (!title) {
      toast.error('Enter a custom preset name first');
      return;
    }
    const err = validatePatternClient(safePattern);
    if (err) {
      toast.error(err);
      return;
    }
    setSavingPreset(true);
    try {
      const slug = title.toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_|_$/g, '') || 'custom';
      const payloadBp = {
        ...safePattern,
        pattern_id: `pat_custom_${slug}_${Date.now().toString(36).slice(-4)}`,
        name: title,
        exam_type: 'CUSTOM',
        is_system_preset: false,
      };
      const res = await api.saveBlueprintPreset(subject, payloadBp, adminPassword);
      const savedBp = normalizePatternShape(res?.preset?.blueprint || res?.preset?.pattern_json || payloadBp, subject);
      onChange(savedBp);
      try {
        await api.saveBlueprint(subject || 'General', savedBp);
      } catch {
        // Non-fatal if subject blueprint sync fails; custom preset is already persisted
      }
      toast.success(`Saved & activated preset "${title}" (${res.storage_backend === 'supabase' ? 'Synced to Cloud' : 'Local'})`);
      if (addLog) addLog('SYSTEM', `Saved custom exam pattern preset '${title}' for ${subject}.`);
      setCustomPresetName('');
      await loadPresets();
      onPatternSaved?.(savedBp);
    } catch (e) {
      toast.error(e.message || 'Failed to save custom preset');
    } finally {
      setSavingPreset(false);
    }
  };

  const handleDeletePreset = async (patternId, presetName) => {
    try {
      await api.deleteBlueprintPreset(patternId, adminPassword);
      toast.success(`Deleted custom preset "${presetName}"`);
      await loadPresets();
    } catch (e) {
      toast.error(e.message || 'Failed to delete preset');
    }
  };

  const handleSaveSubjectBlueprint = async () => {
    const err = validatePatternClient(safePattern);
    if (err) {
      toast.error(err);
      return;
    }
    setSavingSubjectBp(true);
    try {
      const res = await api.saveBlueprint(subject || 'General', safePattern);
      const savedBp = normalizePatternShape(res?.blueprint || safePattern, subject);
      onChange(savedBp);
      toast.success(`Saved pattern for ${subject || 'General'} (${res.storage_backend === 'supabase' ? 'Cloud' : 'Local'})`);
      if (addLog) addLog('SYSTEM', `Saved examination pattern blueprint for '${subject || 'General'}'.`);
      onPatternSaved?.(savedBp);
    } catch (e) {
      toast.error(e.message || 'Failed to save blueprint');
    } finally {
      setSavingSubjectBp(false);
    }
  };

  const handlePhotoUpload = async (e) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    if (!/^image\/(png|jpeg|jpg|webp)$/i.test(file.type)) {
      toast.error('Please upload a PNG, JPG, or WebP image.');
      return;
    }
    try {
      const { dataUri, bytes } = await compressImageFileToBase64(file, MAX_PHOTO_BYTES);
      commitPattern(prev => ({ ...prev, header_photo_base64: dataUri }));
      toast.success(`Header photo attached in RAM (${(bytes / 1024).toFixed(1)} KB <= 200 KB)`);
    } catch (err) {
      toast.error(err.message || 'Header photo processing failed');
    }
  };

  const handleWatermarkUpload = async (e) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    if (!/^image\/(png|jpeg|jpg|webp)$/i.test(file.type)) {
      toast.error('Please upload a PNG, JPG, or WebP image.');
      return;
    }
    try {
      const { dataUri, bytes } = await compressImageFileToBase64(file, MAX_WATERMARK_BYTES);
      commitPattern(prev => ({
        ...prev,
        exam_metadata: { ...prev.exam_metadata, center_watermark_base64: dataUri },
      }));
      toast.success(`Center emblem attached in RAM (${(bytes / 1024).toFixed(1)} KB <= 150 KB)`);
    } catch (err) {
      toast.error(err.message || 'Watermark upload failed');
    }
  };

  const addQuestionBlock = () => {
    commitPattern(prev => {
      const n = prev.sections.length + 1;
      const splitCol = prev.layout_options?.sub_question_label_style === 'UPPER_SPLIT_COL';
      const lPool = splitCol ? UPPER_SUB_LABELS : SUB_LABELS;
      const newSec = {
        id: `sec_q${n}_${Date.now().toString(36).slice(-3)}`,
        question_no: `Q.${n}`,
        title: 'Solve any TWO of the following:',
        block_type: 'SUB_QUESTIONS',
        attempt_rule: '',
        short_note_count: 1,
        allocated_marks: 10,
        attempt_count: 2,
        attempt_label: 'Any 2 of 2 Questions',
        sub_questions: [
          { label: lPool[0], marks: 5 },
          { label: lPool[1], marks: 5 },
        ],
      };
      return { ...prev, sections: [...prev.sections, newSec] };
    });
  };

  const deleteQuestionBlock = (idx) => {
    if (safePattern.sections.length <= 1) {
      toast.error('At least one question block is required.');
      return;
    }
    commitPattern(prev => {
      const nextSecs = prev.sections
        .filter((_, i) => i !== idx)
        .map((s, i) => ({ ...s, question_no: `Q.${i + 1}` }));
      return { ...prev, sections: nextSecs };
    });
  };

  const reorderBlocks = (fromIdx, toIdx) => {
    if (fromIdx === null || fromIdx === toIdx || toIdx < 0 || toIdx >= safePattern.sections.length) return;
    commitPattern(prev => {
      const list = [...prev.sections];
      const [moved] = list.splice(fromIdx, 1);
      list.splice(toIdx, 0, moved);
      const renumbered = list.map((s, i) => ({ ...s, question_no: `Q.${i + 1}` }));
      return { ...prev, sections: renumbered };
    });
  };

  const updateBlockField = (idx, field, val) => {
    commitPattern(prev => {
      const splitCol = prev.layout_options?.sub_question_label_style === 'UPPER_SPLIT_COL';
      const lPool = splitCol ? UPPER_SUB_LABELS : SUB_LABELS;
      const nextSecs = prev.sections.map((s, i) => {
        if (i !== idx) return s;
        const updated = { ...s, [field]: val };
        if (field === 'block_type') {
          const btype = String(val || 'SUB_QUESTIONS').toUpperCase();
          updated.block_type = btype;
          if (btype === 'SINGLE_QUESTION') {
            updated.sub_questions = [];
            updated.short_note_count = 1;
            updated.attempt_count = 1;
            updated.attempt_label = 'Compulsory Question';
          } else if (btype === 'SHORT_NOTE_GROUP') {
            const snCnt = Math.max(2, Number(s.short_note_count) || 2);
            updated.short_note_count = snCnt;
            updated.title = s.title === 'Answer the following:' ? 'Write short note on anyone:' : s.title;
            updated.sub_questions = Array.from({ length: snCnt }, (_, k) => ({
              label: String(k + 1),
              marks: Math.max(1, Number(s.allocated_marks) || 5),
            }));
            updated.attempt_count = 1;
            updated.attempt_label = 'Write short note on anyone';
          } else {
            const subs = s.sub_questions && s.sub_questions.length > 0
              ? s.sub_questions
              : [{ label: lPool[0], marks: 5 }, { label: lPool[1], marks: 5 }];
            updated.sub_questions = subs;
            updated.short_note_count = 1;
            updated.attempt_count = subs.length;
            updated.attempt_label = `Attempt All ${subs.length} Questions`;
          }
        } else if (field === 'short_note_count') {
          const snCnt = Math.max(1, Math.min(8, Number(val) || 2));
          updated.short_note_count = snCnt;
          return recalculateSubQuestionMarks(updated, splitCol);
        } else if (field === 'allocated_marks') {
          updated.allocated_marks = Math.max(1, parseInt(val, 10) || 1);
          return recalculateSubQuestionMarks(updated, splitCol);
        } else if (field === 'attempt_count') {
          const maxAtt = Math.max(1, s.sub_questions.length);
          updated.attempt_count = Math.max(1, Math.min(maxAtt, parseInt(val, 10) || 1));
          return recalculateSubQuestionMarks(updated, splitCol);
        }
        return updated;
      });
      return { ...prev, sections: nextSecs };
    });
  };

  const addSubQuestion = (secIdx) => {
    commitPattern(prev => {
      const splitCol = prev.layout_options?.sub_question_label_style === 'UPPER_SPLIT_COL';
      const lPool = splitCol ? UPPER_SUB_LABELS : SUB_LABELS;
      const nextSecs = prev.sections.map((s, i) => {
        if (i !== secIdx) return s;
        const nextIdx = s.sub_questions.length;
        const nextLbl = lPool[nextIdx % lPool.length] + (nextIdx >= 26 ? Math.floor(nextIdx / 26) : '');
        const nextSubs = [...s.sub_questions, { label: nextLbl, marks: 5 }];
        return recalculateSubQuestionMarks({ ...s, sub_questions: nextSubs }, splitCol);
      });
      return { ...prev, sections: nextSecs };
    });
  };

  const updateSubQuestionMarks = (secIdx, spIdx, marksVal) => {
    commitPattern(prev => {
      const nextSecs = prev.sections.map((s, i) => {
        if (i !== secIdx) return s;
        const nextSubs = s.sub_questions.map((sp, j) =>
          j === spIdx ? { ...sp, marks: Math.max(1, parseInt(marksVal, 10) || 1) } : sp
        );
        const effAtt = Math.max(1, Math.min(nextSubs.length, Number(s.attempt_count) || nextSubs.length));
        const nextAlloc = nextSubs.slice(0, effAtt).reduce((sum, sp) => sum + (Number(sp.marks) || 0), 0);
        return { ...s, sub_questions: nextSubs, allocated_marks: Math.max(1, nextAlloc) };
      });
      return { ...prev, sections: nextSecs };
    });
  };

  const deleteSubQuestion = (secIdx, spIdx) => {
    commitPattern(prev => {
      const splitCol = prev.layout_options?.sub_question_label_style === 'UPPER_SPLIT_COL';
      const sec = prev.sections[secIdx];
      if (!sec || sec.sub_questions.length <= 1) {
        toast.error('Each question block must keep at least 1 sub-question.');
        return prev;
      }
      const remaining = sec.sub_questions.filter((_, j) => j !== spIdx);
      const nextSecs = prev.sections.map((s, i) =>
        i === secIdx
          ? recalculateSubQuestionMarks({ ...s, sub_questions: remaining }, splitCol)
          : s
      );
      return { ...prev, sections: nextSecs };
    });
  };

  const appendInstructionChip = (line) => {
    commitPattern(prev => {
      const exists = prev.instructions.some(x => x.toLowerCase() === line.toLowerCase());
      if (exists) return prev;
      return { ...prev, instructions: [...prev.instructions, line] };
    });
  };

  const validateJsonSchemaText = () => {
    try {
      const parsed = JSON.parse(rawJsonText);
      const normalized = normalizePatternShape(parsed, subject);
      const err = validatePatternClient(normalized);
      if (err) {
        setJsonError(err);
        toast.error(err);
        return;
      }
      setJsonError('');
      onChange(normalized);
      toast.success('JSON Schema validated & synced!');
    } catch (e) {
      const msg = `Invalid JSON syntax: ${e.message}`;
      setJsonError(msg);
      toast.error(msg);
    }
  };

  const handleRawJsonChange = (txt) => {
    setRawJsonText(txt);
    try {
      const parsed = JSON.parse(txt);
      const normalized = normalizePatternShape(parsed, subject);
      const valErr = validatePatternClient(normalized);
      if (valErr) {
        setJsonError(valErr);
        return;
      }
      setJsonError('');
      onChange(normalized);
    } catch (e) {
      setJsonError(`Invalid JSON: ${e.message}`);
    }
  };

  const handleExportJson = () => {
    const blob = new Blob([JSON.stringify(safePattern, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${safePattern.pattern_id || 'exam_pattern'}.json`;
    a.click();
    URL.revokeObjectURL(url);
    toast.success('Exported pattern blueprint JSON');
  };

  const handleImportJson = (e) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      try {
        const parsed = JSON.parse(String(reader.result || '{}'));
        const normalized = normalizePatternShape(parsed, subject);
        const valErr = validatePatternClient(normalized);
        if (valErr) {
          toast.error(valErr);
          return;
        }
        onChange(normalized);
        setRawJsonText(JSON.stringify(normalized, null, 2));
        setJsonError('');
        toast.success(`Imported pattern "${normalized.name}"`);
      } catch (err) {
        toast.error(`JSON Import failed: ${err.message}`);
      }
    };
    reader.readAsText(file);
  };

  const handleDifficultyChange = (tier, rawVal) => {
    const clamped = Math.max(0, Math.min(100, parseInt(rawVal, 10) || 0));
    const others = ['easy_pct', 'medium_pct', 'hard_pct'].filter(k => k !== tier);
    const rem = 100 - clamped;
    const d = safePattern.difficulty_distribution;
    const otherSum = Number(d[others[0]]) + Number(d[others[1]]);
    let v0, v1;
    if (otherSum <= 0) {
      v0 = Math.floor(rem / 2);
      v1 = rem - v0;
    } else {
      v0 = Math.round((rem * Number(d[others[0]])) / otherSum);
      v1 = rem - v0;
    }
    commitPattern(prev => ({
      ...prev,
      difficulty_distribution: {
        ...prev.difficulty_distribution,
        [tier]: clamped,
        [others[0]]: v0,
        [others[1]]: v1,
      },
    }));
  };

  const totalSubQs = getPatternTotalSubquestions(safePattern);
  const totalMarks = getPatternMaxMarks(safePattern);
  const validationErr = validatePatternClient(safePattern);
  const showCoCol = Boolean(safePattern.layout_options.show_co_column);
  const showBloomCol = Boolean(safePattern.layout_options.show_blooms_column);
  const splitSubCol = safePattern.layout_options.sub_question_label_style === 'UPPER_SPLIT_COL';
  const numericBlFmt = safePattern.layout_options.bl_display_format === 'NUMERIC';
  const coSampleTags = ['CO1', 'CO2', 'CO3', 'CO4'];
  const bloomSampleTags = numericBlFmt ? ['1', '2', '3', '4', '5', '6'] : ['L1', 'L2', 'L3', 'L4', 'L5', 'L6'];
  const subjectSnAvail = vaultStats?.short_note_by_subject?.[subject];
  const shortNoteAvailableCount = typeof subjectSnAvail === 'number'
    ? subjectSnAvail
    : (typeof vaultStats?.short_note_count === 'number' ? vaultStats.short_note_count : null);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      {/* ── TOP SELECT PRESET BAR ─────────────────────────────────────────── */}
      <div style={{
        background: '#FFFFFF',
        border: '1.5px solid #E2E8F0',
        borderRadius: 14,
        padding: '14px 16px',
        display: 'flex',
        flexDirection: 'column',
        gap: 12,
      }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
            <span style={{ fontSize: 12.5, fontWeight: 800, color: '#0F172A', textTransform: 'uppercase', letterSpacing: '0.04em' }}>
              Select Preset
            </span>
            <span style={{
              fontSize: 11,
              fontWeight: 700,
              padding: '2px 8px',
              borderRadius: 999,
              background: presetsBackend === 'supabase' ? '#ECFDF5' : '#FEF3C7',
              color: presetsBackend === 'supabase' ? '#047857' : '#92400E',
              border: `1px solid ${presetsBackend === 'supabase' ? '#6EE7B7' : '#FCD34D'}`,
            }}>
              {presetsBackend === 'supabase' ? '☁️ Cloud Presets Synced' : '💾 Local Presets'}
            </span>
            <span style={{ fontSize: 11.5, fontWeight: 700, color: '#1D4ED8', background: '#EFF6FF', padding: '3px 10px', borderRadius: 999, border: '1px solid #BFDBFE' }}>
              {formatPatternSummaryChip(safePattern)}
            </span>
            {shortNoteAvailableCount !== null && (
              <span
                style={{
                  fontSize: 11.5,
                  fontWeight: 700,
                  color: shortNoteAvailableCount > 0 ? '#065F46' : '#991B1B',
                  background: shortNoteAvailableCount > 0 ? '#ECFDF5' : '#FEF2F2',
                  padding: '3px 10px',
                  borderRadius: 999,
                  border: `1px solid ${shortNoteAvailableCount > 0 ? '#A7F3D0' : '#FECACA'}`,
                }}
                title="Short-note tagged questions available in Vault for SHORT_NOTE_GROUP sections"
              >
                Short Notes Available: {shortNoteAvailableCount}
              </span>
            )}
          </div>

          <button
            type="button"
            onClick={handleSaveSubjectBlueprint}
            disabled={savingSubjectBp}
            className="btn btn-primary"
            style={{ padding: '7px 14px', fontSize: 12, fontWeight: 800, borderRadius: 8 }}
          >
            {savingSubjectBp ? 'Saving...' : `💾 Save Blueprint (${subject || 'Subject'})`}
          </button>
        </div>

        {/* Preset Pills */}
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
          {presets.map((item) => {
            const bp = item.blueprint || item;
            const isActive = safePattern.pattern_id === bp.pattern_id;
            const isSys = Boolean(item.is_system_preset || bp.is_system_preset);
            return (
              <div
                key={bp.pattern_id}
                style={{
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: 6,
                  padding: '6px 11px',
                  borderRadius: 10,
                  border: isActive ? '2px solid #2563EB' : '1px solid #CBD5E1',
                  background: isActive ? '#EFF6FF' : '#F8FAFC',
                  cursor: 'pointer',
                }}
                onClick={() => applyPreset(item)}
              >
                <span style={{ fontSize: 12, fontWeight: 800, color: isActive ? '#1D4ED8' : '#0F172A' }}>
                  {isSys ? '⚡' : '⭐'} {bp.name}
                </span>
                <span style={{ fontSize: 10.5, fontWeight: 700, color: '#64748B', background: '#FFFFFF', padding: '1px 6px', borderRadius: 5, border: '1px solid #E2E8F0' }}>
                  {getPatternMaxMarks(bp)}M · {getPatternTotalSubquestions(bp)} Qs
                </span>
                {!isSys && (
                  <button
                    type="button"
                    onClick={(ev) => {
                      ev.stopPropagation();
                      handleDeletePreset(bp.pattern_id, bp.name);
                    }}
                    style={{
                      border: 'none',
                      background: 'transparent',
                      color: '#DC2626',
                      fontWeight: 800,
                      fontSize: 12,
                      cursor: 'pointer',
                      padding: '0 3px',
                    }}
                    title="Delete custom preset"
                  >
                    ✕
                  </button>
                )}
              </div>
            );
          })}
        </div>

        {/* Save New Custom Preset */}
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
          <input
            type="text"
            className="inp"
            value={customPresetName}
            onChange={e => setCustomPresetName(e.target.value)}
            placeholder="Custom preset name (e.g. Lab Assessment 50M)"
            style={{ flex: 1, minWidth: 220, fontSize: 12, padding: '6px 10px', background: '#F8FAFC', border: '1px solid #CBD5E1', borderRadius: 8 }}
          />
          <button
            type="button"
            onClick={handleSaveCustomPreset}
            disabled={savingPreset}
            style={{
              padding: '6px 14px',
              fontSize: 12,
              fontWeight: 800,
              borderRadius: 8,
              border: '1px solid #2563EB',
              background: '#EFF6FF',
              color: '#1D4ED8',
              cursor: 'pointer',
            }}
          >
            {savingPreset ? 'Saving...' : '+ Save Custom Preset'}
          </button>
        </div>
      </div>

      {/* ── TWO-COLUMN DESIGNER + LIVE PRINT-READY PAPER PREVIEW ──────────── */}
      <div style={{
        display: 'grid',
        gridTemplateColumns: 'repeat(auto-fit, minmax(400px, 1fr))',
        gap: 18,
        alignItems: 'start',
      }}>
        {/* ══ LEFT COLUMN: PATTERN CONFIGURATION & BLUEPRINT BUILDER ══════ */}
        <div style={{
          background: '#FFFFFF',
          border: '1.5px solid #E2E8F0',
          borderRadius: 16,
          padding: '16px 18px',
          display: 'flex',
          flexDirection: 'column',
          gap: 14,
        }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 8, borderBottom: '1px solid #F1F5F9', paddingBottom: 10 }}>
            <div>
              <h3 style={{ margin: 0, fontSize: 15, fontWeight: 800, color: '#0F172A' }}>
                Pattern Configuration &amp; Blueprint Builder
              </h3>
              <p style={{ margin: '2px 0 0', fontSize: 11.5, color: '#64748B' }}>
                Blind Zero-Trust Design — COE sets structure and quotas only; Vault questions stay sealed until print time.
              </p>
            </div>
            <span style={{ fontSize: 11.5, fontWeight: 800, color: '#0F172A', background: '#E0F2FE', padding: '4px 10px', borderRadius: 8 }}>
              {safePattern.sections.length} Blocks · {totalSubQs} Qs · {totalMarks} Marks
            </span>
          </div>

          {/* Exam Metadata */}
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(175px, 1fr))', gap: 10 }}>
            {[
              { label: 'Institute Name', key: 'institute_name', clearable: true, hint: 'Leave blank if header image already has it' },
              { label: 'Examination Title', key: 'exam_title', clearable: true, hint: 'Leave blank if header image already has it' },
              { label: 'Course Code', key: 'course_code', placeholder: 'e.g. CHC701' },
              { label: 'Division (Optional)', key: 'division', placeholder: 'e.g. A/B' },
              { label: 'Exam Date (Optional)', key: 'exam_date', placeholder: 'e.g. 19/08/2025' },
              { label: 'Time Slot (Optional)', key: 'time_slot', placeholder: 'e.g. 10:00 to 11:00' },
              { label: 'Duration', key: 'duration' },
              { label: 'Department / Branch', key: 'department' },
              { label: 'Class / Semester', key: 'class_semester' },
              { label: 'Doc Control Code (Footer)', key: 'document_control_code', placeholder: 'VPPCOE&VA-DM-ES-FF-...' },
              { label: 'Closing Text (End of Paper)', key: 'closing_text', clearable: true, placeholder: 'Optional — clear to hide closing line', hint: 'Default: -- ALL THE BEST -- (Clear to hide)' },
            ].map(f => (
              <div key={f.key}>
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 6 }}>
                  <label className="input-label" style={{ fontSize: 11, fontWeight: 700, color: '#475569', margin: 0 }}>{f.label}</label>
                  {f.clearable && Boolean(safePattern.exam_metadata[f.key]) && (
                    <button
                      type="button"
                      onClick={() =>
                        commitPattern(prev => ({
                          ...prev,
                          exam_metadata: { ...prev.exam_metadata, [f.key]: '' },
                        }))
                      }
                      style={{
                        border: 'none',
                        background: 'transparent',
                        color: '#DC2626',
                        fontSize: 10.5,
                        fontWeight: 700,
                        cursor: 'pointer',
                        padding: 0,
                      }}
                    >
                      Clear
                    </button>
                  )}
                </div>
                <input
                  className="inp"
                  placeholder={f.placeholder || (f.clearable ? 'Optional — leave empty if on banner' : '')}
                  value={safePattern.exam_metadata[f.key] ?? ''}
                  onChange={e =>
                    commitPattern(prev => ({
                      ...prev,
                      exam_metadata: { ...prev.exam_metadata, [f.key]: e.target.value },
                    }))
                  }
                  style={{ width: '100%', fontSize: 12, padding: '6px 10px', background: '#F8FAFC', border: '1px solid #CBD5E1', borderRadius: 8 }}
                />
                {f.hint && (
                  <div style={{ fontSize: 10, color: '#64748B', marginTop: 2 }}>{f.hint}</div>
                )}
              </div>
            ))}
            <div>
              <label className="input-label" style={{ fontSize: 11, fontWeight: 700, color: '#475569' }}>Instructions Heading</label>
              <select
                value={safePattern.exam_metadata.instructions_heading || 'Note :-'}
                onChange={e =>
                  commitPattern(prev => ({
                    ...prev,
                    exam_metadata: { ...prev.exam_metadata, instructions_heading: e.target.value },
                  }))
                }
                style={{ width: '100%', fontSize: 12, fontWeight: 700, padding: '6px 10px', background: '#F8FAFC', border: '1px solid #CBD5E1', borderRadius: 8 }}
              >
                <option value="N.B.:">N.B.:</option>
                <option value="Note :-">Note :-</option>
                <option value="Instructions to Candidates:">Instructions to Candidates:</option>
              </select>
            </div>
            <div>
              <label className="input-label" style={{ fontSize: 11, fontWeight: 700, color: '#475569' }}>Max Marks</label>
              <input
                type="number"
                min={1}
                className="inp"
                value={safePattern.exam_metadata.max_marks ?? ''}
                onChange={e => {
                  const raw = e.target.value;
                  const parsed = raw === '' ? '' : Math.max(1, parseInt(raw, 10) || 1);
                  commitPattern(prev => ({
                    ...prev,
                    exam_metadata: { ...prev.exam_metadata, max_marks: parsed },
                  }));
                }}
                onBlur={() => {
                  const cur = Number(safePattern.exam_metadata.max_marks);
                  if (!Number.isFinite(cur) || cur < 1) {
                    commitPattern(prev => ({
                      ...prev,
                      exam_metadata: { ...prev.exam_metadata, max_marks: totalMarks || 1 },
                    }));
                  }
                }}
                style={{ width: '100%', fontSize: 12, fontWeight: 800, padding: '6px 10px', background: '#FFFFFF', border: '1px solid #CBD5E1', borderRadius: 8 }}
              />
              {(() => {
                const mmVal = Number(safePattern.exam_metadata.max_marks) || 0;
                const matched = mmVal > 0 && totalMarks === mmVal;
                return (
                  <div style={{
                    marginTop: 4,
                    display: 'inline-block',
                    fontSize: 10.5,
                    fontWeight: 700,
                    padding: '2px 7px',
                    borderRadius: 6,
                    background: matched ? '#ECFDF5' : '#FFFBEB',
                    color: matched ? '#047857' : '#B45309',
                    border: matched ? '1px solid #A7F3D0' : '1px solid #FDE68A',
                  }}>
                    Blueprint Total: {totalMarks} / Max Marks: {mmVal || '—'}{matched ? ' ✓' : ''}
                  </div>
                );
              })()}
            </div>
          </div>

          <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 11.5, fontWeight: 700, color: '#334155', cursor: 'pointer' }}>
            <input
              type="checkbox"
              checked={Boolean(safePattern.exam_metadata.show_question_paper_code_label)}
              onChange={e =>
                commitPattern(prev => ({
                  ...prev,
                  exam_metadata: { ...prev.exam_metadata, show_question_paper_code_label: e.target.checked },
                }))
              }
            />
            <span>Show &quot;Question Paper Code&quot; Bottom-Left Footer Label</span>
          </label>

          {/* CUSTOM PAPER HEADER PHOTO & BORDER LAYOUT */}
          <div style={{ background: '#F8FAFC', border: '1px solid #E2E8F0', borderRadius: 12, padding: '12px 14px', display: 'flex', flexDirection: 'column', gap: 12 }}>
            <div style={{ fontSize: 11.5, fontWeight: 800, color: '#1E293B', letterSpacing: '0.04em', textTransform: 'uppercase' }}>
              Custom Paper Header Photo &amp; Border Layout
            </div>

            {/* Header Photo */}
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
                <label style={{
                  padding: '6px 12px',
                  fontSize: 11.5,
                  fontWeight: 700,
                  borderRadius: 8,
                  border: '1px dashed #2563EB',
                  background: '#EFF6FF',
                  color: '#1D4ED8',
                  cursor: 'pointer',
                }}>
                  📷 Upload Header Photo (&le; 200 KB)
                  <input type="file" accept="image/png,image/jpeg,image/webp" onChange={handlePhotoUpload} style={{ display: 'none' }} />
                </label>
                {safePattern.header_photo_base64 ? (
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                    <img
                      src={safePattern.header_photo_base64}
                      alt="Header Banner"
                      style={{ height: 30, maxWidth: 110, objectFit: 'contain', borderRadius: 4, border: '1px solid #CBD5E1', background: '#FFFFFF' }}
                    />
                    <span style={{ fontSize: 11, fontWeight: 700, color: '#059669' }}>
                      {(estimateBase64Bytes(safePattern.header_photo_base64) / 1024).toFixed(1)} KB
                    </span>
                    <button
                      type="button"
                      onClick={() => commitPattern(prev => ({ ...prev, header_photo_base64: null }))}
                      style={{ border: 'none', background: 'transparent', color: '#DC2626', fontSize: 11.5, fontWeight: 700, cursor: 'pointer' }}
                    >
                      Remove
                    </button>
                  </div>
                ) : (
                  <span style={{ fontSize: 11, color: '#64748B' }}>PNG/JPG/WebP, RAM-only, below QR zone</span>
                )}
              </div>
            </div>

            {/* Center Emblem Watermark (<= 150 KB) */}
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
                <label style={{
                  padding: '6px 12px',
                  fontSize: 11.5,
                  fontWeight: 700,
                  borderRadius: 8,
                  border: '1px dashed #6366F1',
                  background: '#EEF2FF',
                  color: '#4338CA',
                  cursor: 'pointer',
                }}>
                  🏛️ Upload Center Emblem (&le; 150 KB)
                  <input type="file" accept="image/png,image/jpeg,image/webp" onChange={handleWatermarkUpload} style={{ display: 'none' }} />
                </label>
                {safePattern.exam_metadata.center_watermark_base64 ? (
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                    <img
                      src={safePattern.exam_metadata.center_watermark_base64}
                      alt="Center Watermark"
                      style={{ height: 30, width: 30, objectFit: 'contain', borderRadius: 4, border: '1px solid #CBD5E1', background: '#FFFFFF', opacity: 0.35 }}
                    />
                    <span style={{ fontSize: 11, fontWeight: 700, color: '#059669' }}>
                      {(estimateBase64Bytes(safePattern.exam_metadata.center_watermark_base64) / 1024).toFixed(1)} KB
                    </span>
                    <button
                      type="button"
                      onClick={() =>
                        commitPattern(prev => ({
                          ...prev,
                          exam_metadata: { ...prev.exam_metadata, center_watermark_base64: null },
                        }))
                      }
                      style={{ border: 'none', background: 'transparent', color: '#DC2626', fontSize: 11.5, fontWeight: 700, cursor: 'pointer' }}
                    >
                      Remove
                    </button>
                  </div>
                ) : (
                  <span style={{ fontSize: 11, color: '#64748B' }}>Faint ~9% opacity college crest centered in RAM</span>
                )}
              </div>
            </div>

            {/* LAYOUT CONTROLS */}
            <div style={{ borderTop: '1px solid #E2E8F0', paddingTop: 10, display: 'flex', flexDirection: 'column', gap: 8 }}>
              <div style={{ fontSize: 11, fontWeight: 800, color: '#475569', textTransform: 'uppercase', letterSpacing: '0.04em' }}>
                Layout Controls
              </div>
              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                {[
                  { id: 'TABLE_GRID', label: 'Table Grid Border' },
                  { id: 'NO_BORDER', label: 'No Border (Standard)' },
                ].map(opt => {
                  const active = safePattern.layout_options.border_style === opt.id;
                  return (
                    <button
                      key={opt.id}
                      type="button"
                      onClick={() =>
                        commitPattern(prev => ({
                          ...prev,
                          layout_options: { ...prev.layout_options, border_style: opt.id },
                        }))
                      }
                      style={{
                        flex: 1,
                        minWidth: 150,
                        padding: '6px 10px',
                        fontSize: 11.5,
                        fontWeight: 700,
                        borderRadius: 8,
                        cursor: 'pointer',
                        border: active ? '1.5px solid #2563EB' : '1px solid #CBD5E1',
                        background: active ? '#EFF6FF' : '#FFFFFF',
                        color: active ? '#1D4ED8' : '#334155',
                      }}
                    >
                      {opt.label}
                    </button>
                  );
                })}
              </div>

              {/* Sub-Question Column Style & BL Format */}
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(170px, 1fr))', gap: 8 }}>
                <div>
                  <div style={{ fontSize: 10.5, fontWeight: 700, color: '#475569', marginBottom: 4 }}>Sub-Question Label Style</div>
                  <select
                    value={safePattern.layout_options.sub_question_label_style || 'LOWER_PAREN'}
                    onChange={e =>
                      commitPattern(prev => ({
                        ...prev,
                        layout_options: { ...prev.layout_options, sub_question_label_style: e.target.value },
                      }))
                    }
                    style={{ width: '100%', fontSize: 11.5, fontWeight: 700, padding: '5px 8px', borderRadius: 7, border: '1px solid #CBD5E1', background: '#FFFFFF' }}
                  >
                    <option value="LOWER_PAREN">a), b), c) Inline (IA Style)</option>
                    <option value="UPPER_SPLIT_COL">Merged Q.n + Split A | B | C (End-Sem)</option>
                  </select>
                </div>
                <div>
                  <div style={{ fontSize: 10.5, fontWeight: 700, color: '#475569', marginBottom: 4 }}>BL Column Display Format</div>
                  <select
                    value={safePattern.layout_options.bl_display_format || 'L_PREFIX'}
                    onChange={e =>
                      commitPattern(prev => ({
                        ...prev,
                        layout_options: { ...prev.layout_options, bl_display_format: e.target.value },
                      }))
                    }
                    style={{ width: '100%', fontSize: 11.5, fontWeight: 700, padding: '5px 8px', borderRadius: 7, border: '1px solid #CBD5E1', background: '#FFFFFF' }}
                  >
                    <option value="L_PREFIX">L1 – L6 (End-Sem BL)</option>
                    <option value="NUMERIC">1 – 6 Numeric (IA BL)</option>
                  </select>
                </div>
              </div>

              {/* Two Independent Column Checkboxes */}
              <div style={{ display: 'flex', flexDirection: 'column', gap: 6, marginTop: 2 }}>
                <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 12, fontWeight: 700, color: '#1E293B', cursor: 'pointer' }}>
                  <input
                    type="checkbox"
                    checked={showBloomCol}
                    onChange={e =>
                      commitPattern(prev => ({
                        ...prev,
                        layout_options: { ...prev.layout_options, show_blooms_column: e.target.checked },
                      }))
                    }
                  />
                  <span>Include Bloom&apos;s Taxonomy Column (BL: {numericBlFmt ? '1 - 6' : 'L1 - L6'})</span>
                </label>
                <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 12, fontWeight: 700, color: '#1E293B', cursor: 'pointer' }}>
                  <input
                    type="checkbox"
                    checked={showCoCol}
                    onChange={e =>
                      commitPattern(prev => ({
                        ...prev,
                        layout_options: { ...prev.layout_options, show_co_column: e.target.checked },
                      }))
                    }
                  />
                  <span>Include CO Mapping Column (CO1 - COn)</span>
                </label>
              </div>
            </div>
          </div>

          {/* Instructions & Quick Chips */}
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
              {QUICK_INSTRUCTION_CHIPS.map((chip, idx) => (
                <button
                  key={idx}
                  type="button"
                  onClick={() => appendInstructionChip(chip)}
                  style={{
                    padding: '3px 8px',
                    fontSize: 10.5,
                    fontWeight: 600,
                    borderRadius: 999,
                    border: '1px solid #CBD5E1',
                    background: '#F8FAFC',
                    color: '#334155',
                    cursor: 'pointer',
                  }}
                >
                  + {chip}
                </button>
              ))}
            </div>
            <textarea
              className="inp"
              rows={2}
              value={safePattern.instructions.join('\n')}
              onChange={e =>
                commitPattern(prev => ({
                  ...prev,
                  instructions: e.target.value.split('\n'),
                }))
              }
              placeholder="One examination instruction per line..."
              style={{ width: '100%', fontSize: 12, padding: '6px 10px', background: '#F8FAFC', border: '1px solid #CBD5E1', borderRadius: 8 }}
            />
          </div>

          {/* Global Difficulty Distribution (100% Auto-Balanced) */}
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
            {[
              { key: 'easy_pct', label: 'Easy %', color: '#16A34A' },
              { key: 'medium_pct', label: 'Medium %', color: '#D97706' },
              { key: 'hard_pct', label: 'Hard %', color: '#DC2626' },
            ].map(t => (
              <div key={t.key} style={{ flex: 1, minWidth: 140, background: '#F8FAFC', border: '1px solid #E2E8F0', borderRadius: 8, padding: '6px 10px', display: 'flex', alignItems: 'center', gap: 6 }}>
                <span style={{ fontSize: 11, fontWeight: 800, color: t.color }}>{t.label}</span>
                <input
                  type="range"
                  min={0}
                  max={100}
                  value={safePattern.difficulty_distribution[t.key]}
                  onChange={e => handleDifficultyChange(t.key, e.target.value)}
                  style={{ flex: 1, accentColor: t.color }}
                />
                <span style={{ fontSize: 11.5, fontWeight: 800 }}>{safePattern.difficulty_distribution[t.key]}%</span>
              </div>
            ))}
          </div>

          {/* Mode Toggle: Interactive Blueprint vs Custom JSON Editor */}
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 8 }}>
            <div style={{ display: 'inline-flex', background: '#F1F5F9', padding: 3, borderRadius: 10, border: '1px solid #CBD5E1' }}>
              {[
                { id: 'interactive', label: '🧩 Interactive Blueprint' },
                { id: 'json', label: '{ } Custom JSON Editor' },
              ].map(tab => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setEditorMode(tab.id)}
                  style={{
                    padding: '6px 11px',
                    fontSize: 11.5,
                    fontWeight: 800,
                    borderRadius: 8,
                    border: 'none',
                    cursor: 'pointer',
                    background: editorMode === tab.id ? '#2563EB' : 'transparent',
                    color: editorMode === tab.id ? '#FFFFFF' : '#334155',
                  }}
                >
                  {tab.label}
                </button>
              ))}
            </div>

            <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
              <label style={{
                padding: '5px 9px',
                fontSize: 11,
                fontWeight: 700,
                borderRadius: 7,
                border: '1px solid #CBD5E1',
                background: '#FFFFFF',
                color: '#334155',
                cursor: 'pointer',
              }}>
                📥 Import JSON
                <input type="file" accept="application/json,.json" onChange={handleImportJson} style={{ display: 'none' }} />
              </label>
              <button
                type="button"
                onClick={handleExportJson}
                style={{
                  padding: '5px 9px',
                  fontSize: 11,
                  fontWeight: 700,
                  borderRadius: 7,
                  border: '1px solid #CBD5E1',
                  background: '#FFFFFF',
                  color: '#334155',
                  cursor: 'pointer',
                }}
              >
                📤 Export JSON
              </button>
            </div>
          </div>

          {validationErr && (
            <div style={{ padding: '7px 10px', borderRadius: 8, background: '#FFF1F2', border: '1px solid #FDA4AF', color: '#BE123C', fontSize: 11.5, fontWeight: 700 }}>
              ⚠️ {validationErr}
            </div>
          )}

          {/* Question Blocks (Interactive) or Raw JSON Editor */}
          {editorMode === 'interactive' ? (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                <span style={{ fontSize: 12, fontWeight: 800, color: '#0F172A' }}>
                  Question Blocks (Drag &amp; Drop to Reorder)
                </span>
                <button
                  type="button"
                  onClick={addQuestionBlock}
                  style={{
                    padding: '5px 11px',
                    fontSize: 11.5,
                    fontWeight: 800,
                    borderRadius: 8,
                    border: '1px solid #2563EB',
                    background: '#EFF6FF',
                    color: '#1D4ED8',
                    cursor: 'pointer',
                  }}
                >
                  + Add Question Block
                </button>
              </div>

              {safePattern.sections.map((sec, idx) => (
                <div
                  key={sec.id || idx}
                  draggable
                  onDragStart={() => setDragIdx(idx)}
                  onDragOver={(e) => e.preventDefault()}
                  onDrop={() => {
                    reorderBlocks(dragIdx, idx);
                    setDragIdx(null);
                  }}
                  onDragEnd={() => setDragIdx(null)}
                  style={{
                    background: '#F8FAFC',
                    border: dragIdx === idx ? '2px dashed #2563EB' : '1px solid #CBD5E1',
                    borderRadius: 12,
                    padding: '10px 12px',
                    display: 'flex',
                    flexDirection: 'column',
                    gap: 8,
                  }}
                >
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 6, flex: 1, minWidth: 180 }}>
                      <span title="Drag block to reorder" style={{ cursor: 'grab', fontSize: 14, color: '#64748B', userSelect: 'none' }}>⋮⋮</span>
                      <span style={{ background: '#1E40AF', color: '#FFFFFF', fontWeight: 800, fontSize: 11.5, padding: '2px 7px', borderRadius: 6 }}>
                        {sec.question_no}
                      </span>
                      <input
                        className="inp"
                        value={sec.title}
                        onChange={e => updateBlockField(idx, 'title', e.target.value)}
                        style={{ flex: 1, fontSize: 11.5, fontWeight: 700, padding: '4px 8px', background: '#FFFFFF', border: '1px solid #CBD5E1', borderRadius: 6 }}
                      />
                    </div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 4 }}>
                      <button
                        type="button"
                        disabled={idx === 0}
                        onClick={() => reorderBlocks(idx, idx - 1)}
                        style={{ padding: '2px 6px', fontSize: 10.5, borderRadius: 5, border: '1px solid #CBD5E1', background: '#FFFFFF', cursor: idx === 0 ? 'not-allowed' : 'pointer' }}
                      >
                        ↑
                      </button>
                      <button
                        type="button"
                        disabled={idx === safePattern.sections.length - 1}
                        onClick={() => reorderBlocks(idx, idx + 1)}
                        style={{ padding: '2px 6px', fontSize: 10.5, borderRadius: 5, border: '1px solid #CBD5E1', background: '#FFFFFF', cursor: idx === safePattern.sections.length - 1 ? 'not-allowed' : 'pointer' }}
                      >
                        ↓
                      </button>
                      <button
                        type="button"
                        onClick={() => deleteQuestionBlock(idx)}
                        style={{ padding: '2px 7px', fontSize: 10.5, fontWeight: 700, borderRadius: 6, border: '1px solid #FECDD3', background: '#FFF1F2', color: '#BE123C', cursor: 'pointer' }}
                      >
                        Delete
                      </button>
                    </div>
                  </div>

                  <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap', fontSize: 11.5 }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 5 }}>
                      <span style={{ fontWeight: 700, color: '#475569' }}>Mode:</span>
                      <select
                        value={sec.block_type || 'SUB_QUESTIONS'}
                        onChange={e => updateBlockField(idx, 'block_type', e.target.value)}
                        style={{ fontSize: 11.5, fontWeight: 700, padding: '2px 6px', background: '#FFFFFF', border: '1px solid #CBD5E1', borderRadius: 6 }}
                      >
                        <option value="SUB_QUESTIONS">Sub-Questions</option>
                        <option value="SINGLE_QUESTION">Single Question</option>
                        <option value="SHORT_NOTE_GROUP">Short Note Group</option>
                      </select>
                    </div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 5 }}>
                      <span style={{ fontWeight: 700, color: '#475569' }}>Allocated Marks:</span>
                      <input
                        type="number"
                        min={1}
                        className="inp"
                        value={sec.allocated_marks}
                        onChange={e => updateBlockField(idx, 'allocated_marks', Math.max(1, parseInt(e.target.value, 10) || 1))}
                        style={{ width: 52, textAlign: 'center', fontSize: 11.5, fontWeight: 800, padding: '2px 4px', background: '#FFFFFF', border: '1px solid #CBD5E1', borderRadius: 6 }}
                      />
                    </div>
                    {(sec.block_type || 'SUB_QUESTIONS') === 'SUB_QUESTIONS' && (
                      <>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 5 }}>
                          <span style={{ fontWeight: 700, color: '#475569' }}>Attempt:</span>
                          <input
                            type="number"
                            min={1}
                            max={Math.max(1, sec.sub_questions.length)}
                            className="inp"
                            value={sec.attempt_count}
                            onChange={e => updateBlockField(idx, 'attempt_count', e.target.value)}
                            style={{ width: 48, textAlign: 'center', fontSize: 11.5, fontWeight: 800, padding: '2px 4px', background: '#FFFFFF', border: '1px solid #CBD5E1', borderRadius: 6 }}
                          />
                          <span style={{ fontWeight: 700, color: '#1E40AF' }}>({sec.attempt_label})</span>
                        </div>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 5 }}>
                          <span style={{ fontWeight: 700, color: '#475569' }}>Attempt Banner:</span>
                          <input
                            className="inp"
                            placeholder="Optional (e.g. Solve any four)"
                            value={sec.attempt_rule || ''}
                            onChange={e => updateBlockField(idx, 'attempt_rule', e.target.value)}
                            style={{ width: 150, fontSize: 11, padding: '2px 6px', background: '#FFFFFF', border: '1px solid #CBD5E1', borderRadius: 6 }}
                          />
                        </div>
                      </>
                    )}
                    {sec.block_type === 'SHORT_NOTE_GROUP' && (
                      <div style={{ display: 'flex', alignItems: 'center', gap: 5 }}>
                        <span style={{ fontWeight: 700, color: '#475569' }}>Short Note Items:</span>
                        <input
                          type="number"
                          min={1}
                          max={8}
                          className="inp"
                          value={sec.short_note_count || 2}
                          onChange={e => updateBlockField(idx, 'short_note_count', e.target.value)}
                          style={{ width: 48, textAlign: 'center', fontSize: 11.5, fontWeight: 800, padding: '2px 4px', background: '#FFFFFF', border: '1px solid #CBD5E1', borderRadius: 6 }}
                        />
                      </div>
                    )}
                  </div>

                  {/* Strict Zero-Trust Sub-Question Rows */}
                  {(sec.block_type || 'SUB_QUESTIONS') === 'SINGLE_QUESTION' ? (
                    <div style={{ background: '#FFFFFF', border: '1px solid #E2E8F0', borderRadius: 7, padding: '6px 10px', fontSize: 11.5, color: '#475569', fontStyle: 'italic' }}>
                      Standalone Vault Question ({sec.question_no}): pulls 1 random encrypted question ({sec.allocated_marks} Marks)
                    </div>
                  ) : sec.block_type === 'SHORT_NOTE_GROUP' ? (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 4, paddingLeft: 6 }}>
                      {Array.from({ length: Math.max(1, sec.short_note_count || 2) }, (_, snIdx) => (
                        <div key={`${sec.id}-sn-${snIdx}`} style={{ background: '#FFFFFF', border: '1px solid #E2E8F0', borderRadius: 7, padding: '4px 9px', fontSize: 11.5, color: '#475569' }}>
                          <strong style={{ color: '#1E40AF' }}>{snIdx + 1})</strong> Short Note Prompt from Vault &mdash; Random Selection
                        </div>
                      ))}
                    </div>
                  ) : (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 5, paddingLeft: 6 }}>
                      {sec.sub_questions.map((sp, spIdx) => (
                        <div
                          key={`${sec.id}-${spIdx}`}
                          style={{
                            display: 'flex',
                            alignItems: 'center',
                            gap: 8,
                            background: '#FFFFFF',
                            border: '1px solid #E2E8F0',
                            borderRadius: 7,
                            padding: '4px 9px',
                          }}
                        >
                          <span style={{ fontWeight: 800, fontSize: 12, color: '#1E40AF', minWidth: 48 }}>
                            {sec.question_no.replace('.', '')}({sp.label}):
                          </span>
                          <input
                            type="number"
                            min={1}
                            className="inp"
                            value={sp.marks}
                            onChange={e => updateSubQuestionMarks(idx, spIdx, e.target.value)}
                            style={{ width: 52, textAlign: 'center', fontSize: 12, fontWeight: 800, padding: '2px 4px', background: '#F8FAFC', border: '1px solid #CBD5E1', borderRadius: 6 }}
                          />
                          <span style={{ fontSize: 11.5, fontWeight: 600, color: '#475569', flex: 1 }}>Marks</span>
                          <button
                            type="button"
                            onClick={() => deleteSubQuestion(idx, spIdx)}
                            style={{ padding: '2px 8px', fontSize: 11, fontWeight: 700, borderRadius: 6, border: '1px solid #CBD5E1', background: '#FFFFFF', color: '#DC2626', cursor: 'pointer' }}
                          >
                            Delete
                          </button>
                        </div>
                      ))}
                      <div>
                        <button
                          type="button"
                          onClick={() => addSubQuestion(idx)}
                          style={{
                            padding: '4px 10px',
                            fontSize: 11,
                            fontWeight: 700,
                            borderRadius: 6,
                            border: '1px dashed #2563EB',
                            background: '#EFF6FF',
                            color: '#1D4ED8',
                            cursor: 'pointer',
                          }}
                        >
                          + Add Sub-question
                        </button>
                      </div>
                    </div>
                  )}
                </div>
              ))}
            </div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
                <span style={{ fontSize: 11.5, fontWeight: 700, color: '#334155' }}>
                  Edit raw JSON schema below:
                </span>
                <button
                  type="button"
                  onClick={validateJsonSchemaText}
                  style={{
                    padding: '5px 12px',
                    fontSize: 11.5,
                    fontWeight: 800,
                    borderRadius: 8,
                    border: '1px solid #059669',
                    background: '#ECFDF5',
                    color: '#047857',
                    cursor: 'pointer',
                  }}
                >
                  ✓ Validate JSON Schema
                </button>
              </div>
              {jsonError && (
                <div style={{ padding: '6px 10px', borderRadius: 8, background: '#FFF1F2', border: '1px solid #FDA4AF', color: '#BE123C', fontSize: 11.5, fontWeight: 700 }}>
                  {jsonError}
                </div>
              )}
              <textarea
                value={rawJsonText}
                onChange={e => handleRawJsonChange(e.target.value)}
                rows={22}
                spellCheck={false}
                style={{
                  width: '100%',
                  fontFamily: 'Consolas, Monaco, monospace',
                  fontSize: 11.5,
                  lineHeight: 1.45,
                  padding: 12,
                  background: '#0F172A',
                  color: '#E2E8F0',
                  borderRadius: 10,
                  border: '1px solid #334155',
                }}
              />
            </div>
          )}
        </div>

        {/* ══ RIGHT COLUMN: LIVE PRINT-READY PAPER PREVIEW ═══════════════════ */}
        <div style={{
          background: '#FFFFFF',
          border: '1.5px solid #CBD5E1',
          borderRadius: 16,
          padding: '20px 22px',
          boxShadow: '0 8px 24px -6px rgba(15, 23, 42, 0.12)',
          position: 'relative',
          color: '#0F172A',
          fontFamily: 'Georgia, "Times New Roman", serif',
        }}>
          {/* Top-row Side-by-Side Header Banner + Forensic QR Safe Zone */}
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 12, marginBottom: 8 }}>
            <div style={{ flex: 1, minWidth: 0, display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center' }}>
              {safePattern.header_photo_base64 ? (
                <img
                  src={safePattern.header_photo_base64}
                  alt="Paper Header"
                  style={{ maxHeight: 54, maxWidth: '100%', objectFit: 'contain' }}
                />
              ) : (
                <div style={{ width: '100%', textAlign: 'left', fontSize: 10.5, fontFamily: 'sans-serif', fontWeight: 800, color: '#2563EB', textTransform: 'uppercase' }}>
                  Live Print-Ready Paper Preview ({safePattern.layout_options.border_style})
                </div>
              )}
            </div>
            <div style={{
              flexShrink: 0,
              width: 54,
              height: 54,
              border: '1.5px dashed #475569',
              background: '#F8FAFC',
              display: 'flex',
              flexDirection: 'column',
              alignItems: 'center',
              justifyContent: 'center',
              fontSize: 8.5,
              fontFamily: 'sans-serif',
              fontWeight: 800,
              color: '#334155',
              textAlign: 'center',
              borderRadius: 4,
            }}>
              <span>QR</span>
              <span>SAFE ZONE</span>
            </div>
          </div>

          {safePattern.header_photo_base64 && (
            <div style={{ fontSize: 10, fontFamily: 'sans-serif', fontWeight: 800, color: '#2563EB', marginBottom: 6, textTransform: 'uppercase' }}>
              Live Print-Ready Paper Preview ({safePattern.layout_options.border_style})
            </div>
          )}

          <div style={{ position: 'relative' }}>
            {safePattern.exam_metadata.center_watermark_base64 && (
              <div style={{
                position: 'absolute',
                inset: 0,
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                pointerEvents: 'none',
                zIndex: 0,
              }}>
                <img
                  src={safePattern.exam_metadata.center_watermark_base64}
                  alt="Emblem Watermark"
                  style={{ maxWidth: '52%', maxHeight: 240, objectFit: 'contain', opacity: 0.09 }}
                />
              </div>
            )}

            <div style={{ position: 'relative', zIndex: 1 }}>
              <div style={{ textAlign: 'center', borderBottom: '1.5px solid #0F172A', paddingBottom: 6 }}>
                {(safePattern.exam_metadata.institute_name || '').trim() && (
                  <div style={{ fontSize: 13, fontWeight: 800, textTransform: 'uppercase', paddingRight: 12, paddingLeft: 12 }}>
                    {safePattern.exam_metadata.institute_name}
                  </div>
                )}
                {(safePattern.exam_metadata.exam_title || '').trim() && (
                  <div style={{ fontSize: 11.5, fontWeight: 700, marginTop: 3, paddingRight: 12, paddingLeft: 12 }}>
                    {safePattern.exam_metadata.exam_title}
                  </div>
                )}
                <div style={{ fontSize: 10.5, marginTop: 2 }}>
                  {[
                    safePattern.exam_metadata.class_semester,
                    safePattern.exam_metadata.department ? `Branch: ${safePattern.exam_metadata.department}` : '',
                    safePattern.exam_metadata.course_code ? `Course Code: ${safePattern.exam_metadata.course_code}` : '',
                    safePattern.exam_metadata.division ? `Div: ${safePattern.exam_metadata.division}` : '',
                  ].filter(Boolean).join('  |  ')}
                </div>
                {(safePattern.exam_metadata.exam_date || safePattern.exam_metadata.time_slot) && (
                  <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 10, fontWeight: 600, marginTop: 4 }}>
                    <span>{safePattern.exam_metadata.exam_date ? `Date: ${safePattern.exam_metadata.exam_date}` : ''}</span>
                    <span>{safePattern.exam_metadata.time_slot ? `Time: ${safePattern.exam_metadata.time_slot}` : ''}</span>
                  </div>
                )}
                <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 10.5, fontWeight: 700, marginTop: 4 }}>
                  <span>Time: {safePattern.exam_metadata.duration}</span>
                  <span>Max Marks: {safePattern.exam_metadata.max_marks || totalMarks}</span>
                </div>
              </div>

              {safePattern.instructions.length > 0 && (
                <div style={{ border: '1px solid #94A3B8', padding: '6px 10px', marginTop: 8, fontSize: 10, background: 'rgba(248, 250, 252, 0.85)' }}>
                  <div style={{ fontWeight: 700, marginBottom: 2 }}>{safePattern.exam_metadata.instructions_heading || 'Note :-'}</div>
                  {safePattern.instructions.map((line, i) => (
                    <div key={i}>{line}</div>
                  ))}
                </div>
              )}

              <div style={{ marginTop: 10 }}>
                {safePattern.layout_options.border_style === 'TABLE_GRID' ? (
                  <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 10.5 }}>
                    <thead>
                      <tr style={{ background: '#F1F5F9' }}>
                        <th style={{ border: '1px solid #64748B', padding: '4px 6px', width: 44, textAlign: 'center' }}>Q. No.</th>
                        {splitSubCol && (
                          <th style={{ border: '1px solid #64748B', padding: '4px 4px', width: 26, textAlign: 'center' }}></th>
                        )}
                        <th style={{ border: '1px solid #64748B', padding: '4px 8px', textAlign: 'left' }}>Questions</th>
                        <th style={{ border: '1px solid #64748B', padding: '4px 6px', width: 46, textAlign: 'center' }}>Marks</th>
                        {showCoCol && (
                          <th style={{ border: '1px solid #64748B', padding: '4px 6px', width: 42, textAlign: 'center' }}>CO</th>
                        )}
                        {showBloomCol && (
                          <th style={{ border: '1px solid #64748B', padding: '4px 6px', width: 42, textAlign: 'center' }}>BL</th>
                        )}
                      </tr>
                    </thead>
                    <tbody>
                      {safePattern.sections.map((sec, sIdx) => {
                        const btype = String(sec.block_type || 'SUB_QUESTIONS').toUpperCase();
                        const qColSpan = splitSubCol ? 2 : 1;

                        if (btype === 'SINGLE_QUESTION') {
                          return (
                            <tr key={sec.id || sIdx}>
                              <td style={{ border: '1px solid #94A3B8', padding: '4px 6px', textAlign: 'center', fontWeight: 700 }}>
                                {sec.question_no}
                              </td>
                              <td colSpan={qColSpan} style={{ border: '1px solid #CBD5E1', padding: '4px 8px', fontStyle: 'italic', color: '#475569', fontFamily: 'sans-serif', fontSize: 10 }}>
                                [Question from Vault &mdash; Random Selection]
                              </td>
                              <td style={{ border: '1px solid #CBD5E1', padding: '4px 6px', textAlign: 'center', fontWeight: 700 }}>
                                {String(sec.allocated_marks).padStart(2, '0')}
                              </td>
                              {showCoCol && (
                                <td style={{ border: '1px solid #CBD5E1', padding: '4px 6px', textAlign: 'center', fontFamily: 'sans-serif', fontSize: 9.5, fontWeight: 700 }}>
                                  {coSampleTags[sIdx % coSampleTags.length]}
                                </td>
                              )}
                              {showBloomCol && (
                                <td style={{ border: '1px solid #CBD5E1', padding: '4px 6px', textAlign: 'center', fontFamily: 'sans-serif', fontSize: 9.5, fontWeight: 700 }}>
                                  {bloomSampleTags[sIdx % bloomSampleTags.length]}
                                </td>
                              )}
                            </tr>
                          );
                        }

                        if (btype === 'SHORT_NOTE_GROUP') {
                          const snCount = Math.max(1, Number(sec.short_note_count) || (sec.sub_questions || []).length || 2);
                          const totalRows = snCount + 1;
                          return (
                            <React.Fragment key={sec.id || sIdx}>
                              <tr style={{ background: '#F8FAFC' }}>
                                <td rowSpan={totalRows} style={{ border: '1px solid #94A3B8', padding: '4px 6px', textAlign: 'center', fontWeight: 700, verticalAlign: 'middle' }}>
                                  {sec.question_no}
                                </td>
                                <td colSpan={qColSpan} style={{ border: '1px solid #94A3B8', padding: '4px 8px', fontWeight: 700 }}>
                                  {sec.title}
                                </td>
                                <td rowSpan={totalRows} style={{ border: '1px solid #94A3B8', padding: '4px 6px', textAlign: 'center', fontWeight: 700, verticalAlign: 'middle' }}>
                                  {String(sec.allocated_marks).padStart(2, '0')}
                                </td>
                                {showCoCol && (
                                  <td style={{ border: '1px solid #94A3B8', padding: '4px 6px', textAlign: 'center' }}>-</td>
                                )}
                                {showBloomCol && (
                                  <td rowSpan={totalRows} style={{ border: '1px solid #94A3B8', padding: '4px 6px', textAlign: 'center', fontFamily: 'sans-serif', fontSize: 9.5, fontWeight: 700, verticalAlign: 'middle' }}>
                                    {bloomSampleTags[sIdx % bloomSampleTags.length]}
                                  </td>
                                )}
                              </tr>
                              {Array.from({ length: snCount }, (_, snIdx) => (
                                <tr key={`${sec.id}-sn-${snIdx}`}>
                                  <td colSpan={qColSpan} style={{ border: '1px solid #CBD5E1', padding: '4px 8px', fontStyle: 'italic', color: '#475569', fontFamily: 'sans-serif', fontSize: 10 }}>
                                    {snIdx + 1}) [Question from Vault &mdash; Random Selection]
                                  </td>
                                  {showCoCol && (
                                    <td style={{ border: '1px solid #CBD5E1', padding: '4px 6px', textAlign: 'center', fontFamily: 'sans-serif', fontSize: 9.5, fontWeight: 700 }}>
                                      {coSampleTags[(sIdx + snIdx) % coSampleTags.length]}
                                    </td>
                                  )}
                                </tr>
                              ))}
                            </React.Fragment>
                          );
                        }

                        const showBannerRow = !splitSubCol || Boolean(sec.attempt_rule);
                        const bannerText = sec.attempt_rule || `${sec.title} (${sec.attempt_label})`;
                        return (
                          <React.Fragment key={sec.id || sIdx}>
                            {showBannerRow && (
                              <tr style={{ background: '#F8FAFC', fontWeight: 700 }}>
                                <td style={{ border: '1px solid #94A3B8', padding: '4px 6px', textAlign: 'center' }}>{sec.question_no}</td>
                                {splitSubCol && <td style={{ border: '1px solid #94A3B8', padding: '4px 4px', textAlign: 'center' }}></td>}
                                <td style={{ border: '1px solid #94A3B8', padding: '4px 8px' }}>{bannerText}</td>
                                <td style={{ border: '1px solid #94A3B8', padding: '4px 6px', textAlign: 'center' }}>[{sec.allocated_marks}]</td>
                                {showCoCol && <td style={{ border: '1px solid #94A3B8', padding: '4px 6px', textAlign: 'center' }}>-</td>}
                                {showBloomCol && <td style={{ border: '1px solid #94A3B8', padding: '4px 6px', textAlign: 'center' }}>-</td>}
                              </tr>
                            )}
                            {sec.sub_questions.map((sp, spIdx) => (
                              <tr key={`${sec.id}-${spIdx}`}>
                                {splitSubCol ? (
                                  <>
                                    {showBannerRow ? (
                                      <td style={{ border: '1px solid #CBD5E1', padding: '4px 4px', textAlign: 'center' }}></td>
                                    ) : (
                                      spIdx === 0 && (
                                        <td rowSpan={sec.sub_questions.length} style={{ border: '1px solid #94A3B8', padding: '4px 6px', textAlign: 'center', fontWeight: 700, verticalAlign: 'middle' }}>
                                          {sec.question_no}
                                        </td>
                                      )
                                    )}
                                    <td style={{ border: '1px solid #CBD5E1', padding: '4px 4px', textAlign: 'center', fontWeight: 700 }}>
                                      {String(sp.label || '').toUpperCase()}
                                    </td>
                                  </>
                                ) : (
                                  <td style={{ border: '1px solid #CBD5E1', padding: '4px 6px', textAlign: 'center', fontWeight: 700 }}>
                                    {String(sp.label || '').toLowerCase()})
                                  </td>
                                )}
                                <td style={{ border: '1px solid #CBD5E1', padding: '4px 8px', fontStyle: 'italic', color: '#475569', fontFamily: 'sans-serif', fontSize: 10 }}>
                                  [Question from Vault &mdash; Random Selection]
                                </td>
                                <td style={{ border: '1px solid #CBD5E1', padding: '4px 6px', textAlign: 'center', fontWeight: 700 }}>
                                  {String(sp.marks).padStart(2, '0')}
                                </td>
                                {showCoCol && (
                                  <td style={{ border: '1px solid #CBD5E1', padding: '4px 6px', textAlign: 'center', fontFamily: 'sans-serif', fontSize: 9.5, fontWeight: 700, color: '#334155' }}>
                                    {coSampleTags[(sIdx + spIdx) % coSampleTags.length]}
                                  </td>
                                )}
                                {showBloomCol && (
                                  <td style={{ border: '1px solid #CBD5E1', padding: '4px 6px', textAlign: 'center', fontFamily: 'sans-serif', fontSize: 9.5, fontWeight: 700, color: '#334155' }}>
                                    {bloomSampleTags[(sIdx + spIdx) % bloomSampleTags.length]}
                                  </td>
                                )}
                              </tr>
                            ))}
                          </React.Fragment>
                        );
                      })}
                    </tbody>
                  </table>
                ) : (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 10, fontSize: 10.5 }}>
                    {safePattern.sections.map((sec, sIdx) => {
                      const btype = String(sec.block_type || 'SUB_QUESTIONS').toUpperCase();
                      if (btype === 'SINGLE_QUESTION') {
                        const tags = [];
                        if (showCoCol) tags.push(coSampleTags[sIdx % coSampleTags.length]);
                        if (showBloomCol) tags.push(bloomSampleTags[sIdx % bloomSampleTags.length]);
                        return (
                          <div key={sec.id || sIdx} style={{ borderTop: '1px solid #CBD5E1', paddingTop: 6, display: 'flex', justifyContent: 'space-between', gap: 8 }}>
                            <span style={{ fontWeight: 700, minWidth: 32 }}>{sec.question_no}</span>
                            <span style={{ flex: 1, fontStyle: 'italic', color: '#475569', fontFamily: 'sans-serif', fontSize: 10 }}>
                              [Question from Vault &mdash; Random Selection]
                            </span>
                            <span style={{ fontWeight: 700, whiteSpace: 'nowrap' }}>
                              [{String(sec.allocated_marks).padStart(2, '0')} Marks{tags.length ? ` | ${tags.join(' | ')}` : ''}]
                            </span>
                          </div>
                        );
                      }
                      if (btype === 'SHORT_NOTE_GROUP') {
                        const snCount = Math.max(1, Number(sec.short_note_count) || (sec.sub_questions || []).length || 2);
                        const blTag = showBloomCol ? ` | ${bloomSampleTags[sIdx % bloomSampleTags.length]}` : '';
                        return (
                          <div key={sec.id || sIdx} style={{ borderTop: '1px solid #CBD5E1', paddingTop: 6 }}>
                            <div style={{ display: 'flex', justifyContent: 'space-between', fontWeight: 700, marginBottom: 4 }}>
                              <span>{sec.question_no} &nbsp; {sec.title}</span>
                              <span>[{String(sec.allocated_marks).padStart(2, '0')}M{blTag}]</span>
                            </div>
                            {Array.from({ length: snCount }, (_, snIdx) => (
                              <div key={`${sec.id}-sn-${snIdx}`} style={{ display: 'flex', justifyContent: 'space-between', paddingLeft: 14, marginBottom: 3, gap: 8 }}>
                                <span style={{ flex: 1, fontStyle: 'italic', color: '#475569', fontFamily: 'sans-serif', fontSize: 10 }}>
                                  {snIdx + 1}) [Question from Vault &mdash; Random Selection]
                                </span>
                                {showCoCol && (
                                  <span style={{ fontWeight: 700 }}>{coSampleTags[(sIdx + snIdx) % coSampleTags.length]}</span>
                                )}
                              </div>
                            ))}
                          </div>
                        );
                      }
                      return (
                        <div key={sec.id || sIdx} style={{ borderTop: '1px solid #CBD5E1', paddingTop: 6 }}>
                          <div style={{ display: 'flex', justifyContent: 'space-between', fontWeight: 700, marginBottom: 4 }}>
                            <span>{sec.question_no} &nbsp; {sec.attempt_rule || `${sec.title} (${sec.attempt_label})`}</span>
                            <span>[{sec.allocated_marks} Marks]</span>
                          </div>
                          {sec.sub_questions.map((sp, spIdx) => {
                            const tags = [];
                            if (showCoCol) tags.push(coSampleTags[(sIdx + spIdx) % coSampleTags.length]);
                            if (showBloomCol) tags.push(bloomSampleTags[(sIdx + spIdx) % bloomSampleTags.length]);
                            return (
                              <div key={`${sec.id}-${spIdx}`} style={{ display: 'flex', justifyContent: 'space-between', paddingLeft: 10, marginBottom: 3, gap: 8 }}>
                                <span style={{ fontWeight: 700, minWidth: 26 }}>
                                  {splitSubCol ? String(sp.label).toUpperCase() : `${String(sp.label).toLowerCase()})`}
                                </span>
                                <span style={{ flex: 1, fontStyle: 'italic', color: '#475569', fontFamily: 'sans-serif', fontSize: 10 }}>
                                  [Question from Vault &mdash; Random Selection]
                                </span>
                                <span style={{ fontWeight: 700, whiteSpace: 'nowrap' }}>
                                  [{String(sp.marks).padStart(2, '0')} Marks{tags.length ? ` | ${tags.join(' | ')}` : ''}]
                                </span>
                              </div>
                            );
                          })}
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>

              {Boolean((safePattern.exam_metadata.closing_text || '').trim()) && (
                <div style={{ textAlign: 'center', marginTop: 12, fontSize: 10, fontWeight: 700, color: '#475569' }}>
                  {safePattern.exam_metadata.closing_text}
                </div>
              )}

              {(safePattern.exam_metadata.show_question_paper_code_label || safePattern.exam_metadata.document_control_code) && (
                <div style={{ display: 'flex', justifyContent: 'space-between', marginTop: 10, paddingTop: 6, borderTop: '1px dashed #CBD5E1', fontSize: 9.5, fontFamily: 'sans-serif', color: '#334155' }}>
                  <strong>{safePattern.exam_metadata.show_question_paper_code_label ? 'Question Paper Code' : ''}</strong>
                  <span>{safePattern.exam_metadata.document_control_code || ''}</span>
                </div>
              )}

              <div style={{ textAlign: 'center', marginTop: 8, fontSize: 9, fontFamily: 'sans-serif', color: '#64748B' }}>
                Page 1
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
