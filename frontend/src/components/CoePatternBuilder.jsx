import React, { useState, useEffect, useCallback, useMemo } from 'react';
import toast from 'react-hot-toast';
import { api } from '../shared/api';
import { sanitizeDataImageUrl } from '../shared/security/sanitize';
import LivePaperPreview from './coe/LivePaperPreview';
import {
  MAX_PHOTO_BYTES,
  MAX_WATERMARK_BYTES,
  SUB_LABELS,
  UPPER_SUB_LABELS,
  QUICK_INSTRUCTION_CHIPS,
  BUILTIN_PATTERN_PRESETS,
  getSectionQuestionCount,
  getPatternTotalSubquestions,
  getPatternMaxMarks,
  formatPatternSummaryChip,
  normalizePaperSizeUi,
  normalizeDuplexModeUi,
  normalizePatternShape,
  estimateBase64Bytes,
  compressImageFileToBase64,
  validatePatternClient,
  recalculateSubQuestionMarks,
} from '../shared/patternUtils';


export default function CoePatternBuilder({
  pattern,
  onChange,
  subject = 'General',
  serverOnline = true,
  adminPassword = '',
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
      const subjSlug = String(subject || 'custom')
        .trim()
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, '_')
        .replace(/^_+|_+$/g, '') || 'custom';
      const curPatId = String(safePattern.pattern_id || '').trim();
      const isSystemId = safePattern.is_system_preset || /^pat_(ia|midterm|endsem)_/i.test(curPatId);
      const bpPayload = {
        ...safePattern,
        pattern_id: isSystemId || !curPatId ? `subj_${subjSlug}` : curPatId,
        is_system_preset: false,
      };
      const res = await api.saveBlueprint(subject || 'General', bpPayload);
      const savedBp = normalizePatternShape(res?.blueprint || bpPayload, subject);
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
  const numericBlFmt = safePattern.layout_options.bl_display_format === 'NUMERIC';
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
              <label className="input-label" style={{ fontSize: 11, fontWeight: 700, color: '#475569' }}>Paper Size (COE Locked)</label>
              <select
                value={normalizePaperSizeUi(safePattern.exam_metadata.paper_layout_standard)}
                onChange={e =>
                  commitPattern(prev => ({
                    ...prev,
                    exam_metadata: { ...prev.exam_metadata, paper_layout_standard: e.target.value },
                  }))
                }
                style={{ width: '100%', fontSize: 12, fontWeight: 700, padding: '6px 10px', background: '#F8FAFC', border: '1px solid #CBD5E1', borderRadius: 8 }}
              >
                <option value="A4">A4 (Recommended)</option>
                <option value="Letter">Letter</option>
                <option value="Legal">Legal</option>
              </select>
              {normalizePaperSizeUi(safePattern.exam_metadata.paper_layout_standard) !== 'A4' && (
                <div style={{ fontSize: 10, color: '#B45309', fontWeight: 700, marginTop: 2 }}>
                  ⚠️ A4 is recommended for standard forensic microdot spacing.
                </div>
              )}
            </div>
            <div>
              <label className="input-label" style={{ fontSize: 11, fontWeight: 700, color: '#475569' }}>Print Sides / Duplex (COE Locked)</label>
              <select
                value={normalizeDuplexModeUi(safePattern.exam_metadata.duplex_mode)}
                onChange={e =>
                  commitPattern(prev => ({
                    ...prev,
                    exam_metadata: { ...prev.exam_metadata, duplex_mode: e.target.value },
                  }))
                }
                style={{ width: '100%', fontSize: 12, fontWeight: 700, padding: '6px 10px', background: '#F8FAFC', border: '1px solid #CBD5E1', borderRadius: 8 }}
              >
                <option value="simplex">Single-Sided (Simplex)</option>
                <option value="long">Double-Sided (Long Edge)</option>
                <option value="short">Double-Sided (Short Edge)</option>
              </select>
            </div>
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
                {sanitizeDataImageUrl(safePattern.header_photo_base64) ? (
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                    <img
                      src={sanitizeDataImageUrl(safePattern.header_photo_base64)}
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
                {sanitizeDataImageUrl(safePattern.exam_metadata.center_watermark_base64) ? (
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                    <img
                      src={sanitizeDataImageUrl(safePattern.exam_metadata.center_watermark_base64)}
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
        <LivePaperPreview pattern={safePattern} />
      </div>
    </div>
  );
}
