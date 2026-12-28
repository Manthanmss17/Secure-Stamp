import React, { useState, useEffect, useCallback, useMemo, useRef } from 'react';
import toast from 'react-hot-toast';
import { api } from '../../shared/api';
import {
  BUILTIN_PATTERN_PRESETS,
  formatPatternSummaryChip,
  getPatternMaxMarks,
  getPatternTotalSubquestions,
  normalizePatternShape,
} from '../../shared/patternUtils';
import LivePaperPreview from './LivePaperPreview';
import { ApiErrorAlert } from '../../shared/ui/FeedbackUi';
import { normalizeThrownError } from '../../shared/api/errorMapper';

const DIFFICULTY_PRESETS = [
  { id: 'foundation', label: 'Foundation', easy: 60, medium: 30, hard: 10 },
  { id: 'balanced', label: 'Balanced', easy: 30, medium: 50, hard: 20 },
  { id: 'rigorous', label: 'Rigorous', easy: 15, medium: 45, hard: 40 },
];

const getPresetBlueprint = (item) => item?.pattern_json || item?.blueprint || item;
const getPresetId = (item) => String(item?.pattern_id || item?.blueprint?.pattern_id || item?.pattern_json?.pattern_id || '');
const getPresetSubject = (item) => {
  const bp = getPresetBlueprint(item);
  return String(item?.subject || bp?.exam_metadata?.subject || '').trim();
};
const isSystemPresetItem = (item) => {
  const bp = getPresetBlueprint(item);
  return Boolean(item?.is_system_preset ?? bp?.is_system_preset);
};

export default function EdgePrintDispatch({
  addLog,
  serverOnline,
  currentUser,
  vaultStats = null,
  defaultSubject = 'Data Mining & Analytics',
  adminPassword = '',
  assignedOperator = '',
  onAssignedOperatorChange = null,
  onOpenPatternTab = null,
  onOpenOperatorsTab = null,
  sharedPattern = null,
  onSharedPatternChange = null,
  patternSyncTick = 0,
  previewTools = null,
}) {
  const effectiveAdminPwd = adminPassword;

  const [localAssignedOp, setLocalAssignedOp] = useState(assignedOperator);
  const effectiveOperator = onAssignedOperatorChange ? assignedOperator : localAssignedOp;
  const setEffectiveOperator = useCallback((val) => {
    if (onAssignedOperatorChange) onAssignedOperatorChange(val);
    else setLocalAssignedOp(val);
  }, [onAssignedOperatorChange]);

  const [jobSubject, setJobSubject] = useState(defaultSubject || 'General');
  const [jobCopies, setJobCopies] = useState(5);
  const [expiresInMinutes, setExpiresInMinutes] = useState(1440);
  const [notBeforeLocal, setNotBeforeLocal] = useState('');
  const [operatorNote, setOperatorNote] = useState('');
  const [queueLoading, setQueueLoading] = useState(false);
  const [queueResult, setQueueResult] = useState(null);
  const [errorObj, setErrorObj] = useState(null);

  const [operators, setOperators] = useState([]);
  const [stationCoverage, setStationCoverage] = useState(null);
  const [vaultTopics, setVaultTopics] = useState(['General', 'Data Mining & Analytics']);
  const [topicInventory, setTopicInventory] = useState({});
  const [overallVaultStock, setOverallVaultStock] = useState({ easy: 0, medium: 0, hard: 0 });
  const [shortNoteStats, setShortNoteStats] = useState({
    total: typeof vaultStats?.short_note_count === 'number' ? vaultStats.short_note_count : null,
    bySubject: vaultStats?.short_note_by_subject || {},
  });
  const [inventoryLoaded, setInventoryLoaded] = useState(false);
  const hasUserSelectedTopic = useRef(false);

  const [availablePatterns, setAvailablePatterns] = useState(() =>
    BUILTIN_PATTERN_PRESETS.map(p => ({ ...p, is_system_preset: true, blueprint: p, pattern_json: p }))
  );
  const [selectedPresetRaw, setSelectedPresetRaw] = useState(() =>
    normalizePatternShape(sharedPattern || BUILTIN_PATTERN_PRESETS[0], defaultSubject || 'General')
  );
  const [diffPcts, setDiffPcts] = useState(() => {
    const d = (sharedPattern || BUILTIN_PATTERN_PRESETS[0]).difficulty_distribution || {};
    return {
      easy: Number.isFinite(Number(d.easy_pct)) ? Number(d.easy_pct) : 30,
      medium: Number.isFinite(Number(d.medium_pct)) ? Number(d.medium_pct) : 50,
      hard: Number.isFinite(Number(d.hard_pct)) ? Number(d.hard_pct) : 20,
    };
  });

  const [previewTargetJobId, setPreviewTargetJobId] = useState('');

  useEffect(() => {
    if (vaultStats) {
      setShortNoteStats({
        total: typeof vaultStats.short_note_count === 'number' ? vaultStats.short_note_count : null,
        bySubject: vaultStats.short_note_by_subject || {},
      });
    }
  }, [vaultStats]);

  // Sync incoming defaultSubject from Submissions tab
  useEffect(() => {
    if (defaultSubject) {
      setJobSubject(defaultSubject);
      setVaultTopics(prev => (prev.includes(defaultSubject) ? prev : [defaultSubject, ...prev]));
    }
  }, [defaultSubject]);

  // Load Print Operators for the assignment dropdown
  const loadOperators = useCallback(async () => {
    if (!serverOnline) return;
    try {
      const res = await api.listOperators(effectiveAdminPwd);
      const list = res.operators || [];
      setOperators(list);
      if (effectiveOperator && !list.some(o => o.active && o.username === effectiveOperator)) {
        setEffectiveOperator('');
      }
    } catch {
      // Ignore until valid adminPassword
    }
  }, [serverOnline, effectiveAdminPwd, effectiveOperator, setEffectiveOperator]);

  useEffect(() => {
    loadOperators();
  }, [loadOperators]);

  useEffect(() => {
    if (!serverOnline) return undefined;
    let active = true;
    api.getStationEnvelopeCoverage(jobSubject && jobSubject !== 'General' ? [jobSubject] : null)
      .then(res => { if (active) setStationCoverage(res); })
      .catch(() => {});
    return () => { active = false; };
  }, [serverOnline, jobSubject]);

  const selectedOpCoverageIssue = useMemo(() => {
    if (!stationCoverage || !effectiveOperator.trim()) return '';
    const opLow = effectiveOperator.trim().toLowerCase();
    const rows = (stationCoverage.stations || []).filter(s => String(s.operator_username || '').toLowerCase() === opLow);
    if ((stationCoverage.active_station_count || 0) === 0 || (stationCoverage.total_envelope_questions || 0) === 0) {
      return '';
    }
    if (rows.length === 0) {
      return `Operator @${opLow} has no ACTIVE enrolled print station yet. Approve a station for this operator (and re-wrap existing questions if needed) before dispatching.`;
    }
    if (!rows.some(r => r.fully_covered)) {
      const worst = rows[0];
      return `Station ${worst.station_id} is missing encrypted envelopes for ${worst.missing_questions}/${worst.total_envelope_questions} question(s) in this subject. Run Option A re-wrap (${stationCoverage.rewrap_command}) first.`;
    }
    return '';
  }, [stationCoverage, effectiveOperator]);

  // Load Vault Topics & Difficulty/ShortNote Stock
  useEffect(() => {
    let mounted = true;
    const normalizeTopicInventory = (rawMap) => {
      const out = {};
      if (!rawMap || typeof rawMap !== 'object') return out;
      Object.entries(rawMap).forEach(([topic, counts]) => {
        const easy = Number(counts?.easy ?? counts?.Easy ?? 0);
        const medium = Number(counts?.medium ?? counts?.moderate ?? counts?.Medium ?? counts?.Moderate ?? 0);
        const hard = Number(counts?.hard ?? counts?.Hard ?? 0);
        const total = Number(counts?.total ?? (easy + medium + hard));
        out[topic] = { easy, medium, hard, total };
      });
      return out;
    };

    const sumOverall = (inv) => Object.values(inv || {}).reduce(
      (acc, c) => ({
        easy: acc.easy + Number(c?.easy || 0),
        medium: acc.medium + Number(c?.medium || 0),
        hard: acc.hard + Number(c?.hard || 0),
      }),
      { easy: 0, medium: 0, hard: 0 }
    );

    const applyInventory = (rawInv, rawTotals) => {
      const norm = normalizeTopicInventory(rawInv);
      setTopicInventory(norm);
      const summed = sumOverall(norm);
      const totE = Number(rawTotals?.easy ?? summed.easy);
      const totM = Number(rawTotals?.medium ?? rawTotals?.moderate ?? summed.medium);
      const totH = Number(rawTotals?.hard ?? summed.hard);
      setOverallVaultStock({ easy: totE, medium: totM, hard: totH });
      setInventoryLoaded(true);

      const invTopics = Object.keys(norm);
      if (invTopics.length > 0) {
        setVaultTopics(prev => Array.from(new Set([...invTopics, ...prev])));
      }
      if (!hasUserSelectedTopic.current && Number(norm[jobSubject]?.total || 0) === 0) {
        const genCount = Number(norm.General?.total || 0);
        const firstPop = invTopics.find(t => Number(norm[t]?.total || 0) > 0);
        const target = genCount > 0 ? 'General' : firstPop;
        if (target && target !== jobSubject) {
          setJobSubject(target);
        }
      }
    };

    const loadTopics = async () => {
      try {
        const res = await api.getProvisionTopics(effectiveAdminPwd);
        if (mounted && res) {
          if (Array.isArray(res.topics) && res.topics.length > 0) {
            setVaultTopics(prev => Array.from(new Set([...res.topics, ...prev, defaultSubject, jobSubject].filter(Boolean))));
          }
          const rawInv = res.by_topic || res.topic_inventory;
          if (rawInv && Object.keys(rawInv).length > 0) {
            applyInventory(rawInv, res.difficulty_inventory || res.difficulty_totals);
          }
        }
      } catch {
        // Fallback below
      }
      try {
        const statsRes = await api.getVaultStats();
        if (mounted && statsRes) {
          setShortNoteStats({
            total: typeof statsRes.short_note_count === 'number' ? statsRes.short_note_count : null,
            bySubject: statsRes.short_note_by_subject || {},
          });
          const rawInv = statsRes.by_topic || statsRes.by_topic_difficulty;
          if (rawInv && Object.keys(rawInv).length > 0) {
            if (Array.isArray(statsRes.subjects)) {
              setVaultTopics(prev => Array.from(new Set([...statsRes.subjects, ...prev])));
            }
            applyInventory(rawInv, statsRes.difficulty_inventory);
          }
        }
      } catch {
        // Ignore
      }
    };

    if (serverOnline) loadTopics();
    return () => { mounted = false; };
  }, [serverOnline, effectiveAdminPwd, defaultSubject]);

  // Helper to apply a selected blueprint preset cleanly
  const applyPatternSelection = useCallback((bpObj, targetSubj = jobSubject, syncShared = true) => {
    const norm = normalizePatternShape(bpObj, targetSubj || 'General');
    setSelectedPresetRaw(norm);
    if (syncShared) onSharedPatternChange?.(norm);
    if (norm.difficulty_distribution) {
      const d = norm.difficulty_distribution;
      setDiffPcts({
        easy: Number(d.easy_pct) || 0,
        medium: Number(d.medium_pct) || 0,
        hard: Number(d.hard_pct) || 0,
      });
    }
  }, [jobSubject, onSharedPatternChange]);

  // Fetch presets from server and auto-select best preset for active subject
  useEffect(() => {
    if (!serverOnline) return;
    let active = true;
    api.getPatterns()
      .then(res => {
        if (!active) return;
        const list = Array.isArray(res?.presets) && res.presets.length > 0
          ? res.presets
          : BUILTIN_PATTERN_PRESETS.map(p => ({ ...p, is_system_preset: true, blueprint: p, pattern_json: p }));
        setAvailablePatterns(list);
      })
      .catch(() => {});
    return () => { active = false; };
  }, [serverOnline, patternSyncTick]);

  // Auto-Default Subject Preset Rule:
  // Whenever jobSubject or availablePatterns changes, select the most recently updated custom preset
  // created for that exact subject; otherwise fall back to default pre-saved system preset.
  useEffect(() => {
    const subjLower = String(jobSubject || '').trim().toLowerCase();
    const subjectCustoms = availablePatterns
      .filter(item => !isSystemPresetItem(item) && getPresetSubject(item).toLowerCase() === subjLower)
      .sort((a, b) => String(b.updated_at || '').localeCompare(String(a.updated_at || '')));

    if (subjectCustoms.length > 0) {
      applyPatternSelection(getPresetBlueprint(subjectCustoms[0]), jobSubject, false);
      return;
    }

    // If sharedPattern explicitly targets this subject as a custom/edited pattern, keep it; else system default
    if (
      sharedPattern
      && String(sharedPattern.exam_metadata?.subject || '').trim().toLowerCase() === subjLower
    ) {
      applyPatternSelection(sharedPattern, jobSubject, false);
      return;
    }

    const sysDefault = availablePatterns.find(item => isSystemPresetItem(item))
      || { blueprint: BUILTIN_PATTERN_PRESETS[0] };
    applyPatternSelection(getPresetBlueprint(sysDefault), jobSubject, false);
  }, [jobSubject, availablePatterns, applyPatternSelection]);

  const effectivePattern = useMemo(() => {
    const base = normalizePatternShape(selectedPresetRaw, jobSubject);
    return {
      ...base,
      exam_metadata: {
        ...base.exam_metadata,
        subject: jobSubject || base.exam_metadata.subject,
      },
      difficulty_distribution: {
        easy_pct: Number(diffPcts.easy) || 0,
        medium_pct: Number(diffPcts.medium) || 0,
        hard_pct: Number(diffPcts.hard) || 0,
      },
    };
  }, [selectedPresetRaw, jobSubject, diffPcts]);

  // Group presets cleanly into Subject Presets vs Pre-Saved / System Presets
  const { subjectPresets, systemOrOtherPresets } = useMemo(() => {
    const subjLower = String(jobSubject || '').trim().toLowerCase();
    const subjMatched = [];
    const others = [];
    availablePatterns.forEach(item => {
      if (!isSystemPresetItem(item) && getPresetSubject(item).toLowerCase() === subjLower) {
        subjMatched.push(item);
      } else {
        others.push(item);
      }
    });
    subjMatched.sort((a, b) => String(b.updated_at || '').localeCompare(String(a.updated_at || '')));
    return { subjectPresets: subjMatched, systemOrOtherPresets: others };
  }, [availablePatterns, jobSubject]);

  const handleSelectPresetId = (patternId) => {
    const found = availablePatterns.find(item => getPresetId(item) === patternId);
    if (!found) return;
    applyPatternSelection(getPresetBlueprint(found), jobSubject, true);
    toast.success(`Selected pattern: ${found.name || getPresetBlueprint(found)?.name}`);
  };

  // Difficulty & Quota Calculations
  const totalQuestionsPerPaper = Math.max(1, getPatternTotalSubquestions(effectivePattern));
  const computeDifficultyQuota = (totalQ, easyPct, medPct, hardPct) => {
    const total = Math.max(0, Math.floor(Number(totalQ) || 0));
    const pcts = { easy: Number(easyPct) || 0, medium: Number(medPct) || 0, hard: Number(hardPct) || 0 };
    const exact = {
      easy: (total * pcts.easy) / 100,
      medium: (total * pcts.medium) / 100,
      hard: (total * pcts.hard) / 100,
    };
    const quota = {
      easy: Math.floor(exact.easy),
      medium: Math.floor(exact.medium),
      hard: Math.floor(exact.hard),
    };
    const rem = total - (quota.easy + quota.medium + quota.hard);
    const priority = { medium: 0, easy: 1, hard: 2 };
    const ranked = ['easy', 'medium', 'hard'].sort((a, b) => {
      const diff = (exact[b] - quota[b]) - (exact[a] - quota[a]);
      return Math.abs(diff) > 1e-9 ? diff : priority[a] - priority[b];
    });
    for (let i = 0; i < rem; i++) quota[ranked[i]] += 1;
    return quota;
  };

  const activeQuota = computeDifficultyQuota(totalQuestionsPerPaper, diffPcts.easy, diffPcts.medium, diffPcts.hard);
  const totalPrintedQuestions = totalQuestionsPerPaper * Math.max(1, Number(jobCopies) || 1);

  const handleDifficultyPctChange = (tier, rawVal) => {
    const clamped = Math.max(0, Math.min(100, Math.round(Number(rawVal) || 0)));
    const others = ['easy', 'medium', 'hard'].filter(t => t !== tier);
    const remaining = 100 - clamped;
    const prevOtherSum = diffPcts[others[0]] + diffPcts[others[1]];
    let val0, val1;
    if (prevOtherSum === 0) {
      val0 = Math.floor(remaining / 2);
      val1 = remaining - val0;
    } else {
      val0 = Math.round((diffPcts[others[0]] / prevOtherSum) * remaining);
      val0 = Math.max(0, Math.min(remaining, val0));
      val1 = remaining - val0;
    }
    setDiffPcts({ ...diffPcts, [tier]: clamped, [others[0]]: val0, [others[1]]: val1 });
  };

  const selectedTopicsList = useMemo(() => [String(jobSubject || 'General').trim() || 'General'], [jobSubject]);

  const vaultStock = useMemo(() => {
    const totals = { easy: 0, medium: 0, hard: 0 };
    const tNormSel = String(jobSubject || 'General').toLowerCase().replace(/\s+/g, ' ').trim();
    const matchAll = !tNormSel || tNormSel === 'general' || tNormSel === 'all';
    Object.entries(topicInventory).forEach(([topicName, counts]) => {
      const tNorm = topicName.toLowerCase().replace(/\s+/g, ' ').trim();
      if (matchAll || tNorm === tNormSel || tNormSel.includes(tNorm) || tNorm.includes(tNormSel)) {
        totals.easy += Number(counts?.easy ?? 0);
        totals.medium += Number(counts?.medium ?? 0);
        totals.hard += Number(counts?.hard ?? 0);
      }
    });
    return totals;
  }, [topicInventory, jobSubject]);

  const subjectSnAvail = shortNoteStats.bySubject?.[jobSubject];
  const shortNoteAvailable = typeof subjectSnAvail === 'number'
    ? subjectSnAvail
    : (typeof shortNoteStats.total === 'number' ? shortNoteStats.total : null);

  const tierShortfall = {
    easy: inventoryLoaded && activeQuota.easy > vaultStock.easy,
    medium: inventoryLoaded && activeQuota.medium > vaultStock.medium,
    hard: inventoryLoaded && activeQuota.hard > vaultStock.hard,
  };
  const hasStockShortfall = tierShortfall.easy || tierShortfall.medium || tierShortfall.hard;
  const pctSum = diffPcts.easy + diffPcts.medium + diffPcts.hard;
  const isQuotaValid = totalQuestionsPerPaper > 0 && pctSum === 100 && !hasStockShortfall;

  const allTopics = Array.from(new Set(['General', ...vaultTopics, jobSubject])).filter(Boolean);
  const activeOperators = operators.filter(o => o.active);

  const previewStatus = previewTools?.previewStatus || { enabled: false, available_jobs: [] };
  useEffect(() => {
    const candidate = queueResult?.job_id || previewStatus.available_jobs?.[0]?.job_id || '';
    if (candidate) setPreviewTargetJobId(prev => prev || candidate);
  }, [queueResult, previewStatus.available_jobs]);

  const executeQueuePrintJob = async () => {
    if (!effectiveOperator.trim()) {
      toast.error('Select an active Print Operator first');
      return;
    }
    if (!isQuotaValid) {
      toast.error('Verify difficulty quota & vault stock before queuing');
      return;
    }
    setQueueLoading(true);
    setErrorObj(null);
    setQueueResult(null);
    const copiesInt = Math.max(1, parseInt(jobCopies, 10) || 1);
    const examTitle = (
      effectivePattern.exam_metadata?.exam_title
      || effectivePattern.name
      || `${jobSubject} EXAMINATION`
    ).trim();

    let notBeforeIso = undefined;
    if (notBeforeLocal && notBeforeLocal.trim()) {
      const parsedNb = new Date(notBeforeLocal);
      if (Number.isNaN(parsedNb.getTime())) {
        setQueueLoading(false);
        setErrorObj({ status: 400, message: 'Invalid Not-Before start time.', action: 'Pick a valid date/time or leave it blank for immediate activation.' });
        return;
      }
      notBeforeIso = parsedNb.toISOString();
    }

    try {
      const res = await api.createPrintJob(
        {
          user_id: currentUser?.id || 'COE-CHIEF',
          subject: jobSubject,
          topics: selectedTopicsList,
          exam_title: examTitle,
          total_questions: totalQuestionsPerPaper,
          difficulty_quota: activeQuota,
          copies: copiesInt,
          operator_note: operatorNote,
          operator_id: effectiveOperator.trim(),
          assigned_operator: effectiveOperator.trim(),
          expires_in_minutes: Number(expiresInMinutes) || 1440,
          ...(notBeforeIso ? { not_before: notBeforeIso } : {}),
          pattern_id: effectivePattern.pattern_id,
          blueprint_json: effectivePattern,
          pattern_blueprint: effectivePattern,
          blueprint: effectivePattern,
        },
        effectiveAdminPwd
      );
      setQueueResult(res.job || res);
      toast.success(`Signed print job queued for @${effectiveOperator.trim()}!`);
      addLog?.('PROVISION', `Signed print job ${res.job_id} queued for '@${effectiveOperator.trim()}' (${copiesInt} copies).`);
    } catch (err) {
      const mapped = normalizeThrownError(err);
      setErrorObj(mapped);
      toast.error(mapped.message || 'Failed to queue print job');
    } finally {
      setQueueLoading(false);
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      {errorObj && <ApiErrorAlert error={errorObj} onDismiss={() => setErrorObj(null)} />}

      {/* ── MAIN TWO-COLUMN DISPATCH & LIVE PREVIEW WORKSPACE ── */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(430px, 1fr))', gap: 18, alignItems: 'start' }}>
        {/* ══ LEFT COLUMN: SUBJECT, PRESET, DIFFICULTY, COPIES & OPERATOR DISPATCH ══ */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
          {/* A. Subject / Course Selection (From Vault) */}
          <div style={{ background: '#FFFFFF', borderRadius: 16, border: '1px solid #E2E8F0', padding: '18px 20px', boxShadow: '0 4px 16px -2px rgba(15, 37, 71, 0.04)', display: 'flex', flexDirection: 'column', gap: 12 }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 8 }}>
              <div>
                <h3 style={{ margin: 0, fontSize: 15, fontWeight: 800, color: '#0F172A' }}>
                  📚 Subject / Course (From Vault)
                </h3>
                <div style={{ fontSize: 11.5, color: '#64748B', marginTop: 2 }}>
                  Switching the subject automatically loads its latest saved preset and verifies encrypted vault stock.
                </div>
              </div>
              {shortNoteAvailable !== null && (
                <span style={{
                  padding: '4px 10px',
                  borderRadius: 999,
                  fontSize: 11,
                  fontWeight: 800,
                  background: shortNoteAvailable > 0 ? '#ECFDF5' : '#FEF3C7',
                  color: shortNoteAvailable > 0 ? '#047857' : '#92400E',
                  border: `1px solid ${shortNoteAvailable > 0 ? '#A7F3D0' : '#FDE68A'}`,
                }}>
                  Short Notes Available: {shortNoteAvailable}
                </span>
              )}
            </div>

            <select
              className="inp"
              value={jobSubject}
              onChange={e => {
                hasUserSelectedTopic.current = true;
                setJobSubject(e.target.value);
              }}
              style={{ width: '100%', fontSize: 13, fontWeight: 800, color: '#1D4ED8', background: '#FFFFFF', border: '1.5px solid #2563EB', borderRadius: 9, padding: '9px 12px' }}
            >
              {allTopics.map(t => (
                <option key={t} value={t}>
                  {t === 'General' ? '🌟 General (Universal Question Bank)' : t}
                </option>
              ))}
            </select>

            <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
              {allTopics.slice(0, 8).map(t => {
                const active = t === jobSubject;
                return (
                  <button
                    key={t}
                    type="button"
                    onClick={() => {
                      hasUserSelectedTopic.current = true;
                      setJobSubject(t);
                    }}
                    style={{
                      padding: '4px 10px',
                      borderRadius: 999,
                      fontSize: 11.5,
                      fontWeight: 700,
                      border: active ? '1.5px solid #2563EB' : '1px solid #CBD5E1',
                      background: active ? '#EFF6FF' : '#F8FAFC',
                      color: active ? '#1D4ED8' : '#475569',
                      cursor: 'pointer',
                    }}
                  >
                    {t}
                  </button>
                );
              })}
            </div>

            <div style={{
              padding: '8px 12px',
              borderRadius: 9,
              background: hasStockShortfall ? '#FFF1F2' : '#F8FAFC',
              border: hasStockShortfall ? '1px solid #FDA4AF' : '1px solid #E2E8F0',
              fontSize: 12,
              fontWeight: 700,
              color: hasStockShortfall ? '#BE123C' : '#334155',
              display: 'flex',
              justifyContent: 'space-between',
              flexWrap: 'wrap',
              gap: 8,
            }}>
              <span>
                {inventoryLoaded ? (
                  <>
                    Vault Stock ({jobSubject}):{' '}
                    <span style={{ color: '#16A34A' }}>{vaultStock.easy} Easy</span> ·{' '}
                    <span style={{ color: '#D97706' }}>{vaultStock.medium} Medium</span> ·{' '}
                    <span style={{ color: '#DC2626' }}>{vaultStock.hard} Hard</span>
                  </>
                ) : (
                  'Vault Stock: Loading...'
                )}
              </span>
              {inventoryLoaded && (overallVaultStock.easy + overallVaultStock.medium + overallVaultStock.hard > 0) && (
                <span style={{ fontSize: 11, color: '#64748B' }}>
                  Total Vault: {overallVaultStock.easy + overallVaultStock.medium + overallVaultStock.hard} Qs
                </span>
              )}
            </div>
          </div>

          {/* B. Smart Preset Selector + Difficulty Quota */}
          <div style={{ background: '#FFFFFF', borderRadius: 16, border: '1px solid #E2E8F0', padding: '18px 20px', boxShadow: '0 4px 16px -2px rgba(15, 37, 71, 0.04)', display: 'flex', flexDirection: 'column', gap: 14 }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 8 }}>
              <div>
                <h3 style={{ margin: 0, fontSize: 15, fontWeight: 800, color: '#0F172A' }}>
                  📐 Select Exam Paper Pattern Preset
                </h3>
                <div style={{ fontSize: 11.5, color: '#64748B', marginTop: 2 }}>
                  Metadata, instructions, header banner, and layout borders are loaded from the selected preset.
                </div>
              </div>
              {onOpenPatternTab && (
                <button
                  type="button"
                  onClick={onOpenPatternTab}
                  style={{
                    padding: '6px 11px',
                    fontSize: 11.5,
                    fontWeight: 800,
                    borderRadius: 8,
                    border: '1px solid #CBD5E1',
                    background: '#F8FAFC',
                    color: '#1D4ED8',
                    cursor: 'pointer',
                  }}
                >
                  Edit in Paper Pattern &amp; Preview →
                </button>
              )}
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
              <select
                className="inp"
                value={effectivePattern.pattern_id}
                onChange={e => handleSelectPresetId(e.target.value)}
                style={{ width: '100%', fontSize: 13, fontWeight: 700, padding: '8px 11px', background: '#FFFFFF', border: '1.5px solid #2563EB', borderRadius: 9 }}
              >
                {subjectPresets.length > 0 && (
                  <optgroup label={`Subject Presets (Saved for ${jobSubject})`}>
                    {subjectPresets.map(item => {
                      const bp = getPresetBlueprint(item);
                      const pid = getPresetId(item);
                      return (
                        <option key={pid} value={pid}>
                          ★ {bp.name || item.name} ({getPatternMaxMarks(bp)}M · {getPatternTotalSubquestions(bp)} Qs)
                        </option>
                      );
                    })}
                  </optgroup>
                )}
                <optgroup label="Pre-Saved / System Presets">
                  {systemOrOtherPresets.map(item => {
                    const bp = getPresetBlueprint(item);
                    const pid = getPresetId(item);
                    const subjTag = !isSystemPresetItem(item) && getPresetSubject(item) ? ` [${getPresetSubject(item)}]` : '';
                    return (
                      <option key={pid} value={pid}>
                        {bp.name || item.name}{subjTag} ({getPatternMaxMarks(bp)}M · {getPatternTotalSubquestions(bp)} Qs)
                      </option>
                    );
                  })}
                </optgroup>
              </select>

              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 8 }}>
                <span style={{
                  padding: '5px 11px',
                  borderRadius: 999,
                  fontSize: 11.5,
                  fontWeight: 800,
                  background: '#EFF6FF',
                  color: '#1D4ED8',
                  border: '1px solid #BFDBFE',
                }}>
                  {formatPatternSummaryChip(effectivePattern)}
                </span>
                <span style={{ fontSize: 11.5, fontWeight: 700, color: '#475569' }}>
                  {effectivePattern.exam_metadata?.paper_layout_standard || 'A4'} · {String(effectivePattern.exam_metadata?.duplex_mode || 'simplex').toUpperCase()}
                </span>
              </div>
            </div>

            {/* Difficulty Distribution */}
            <div style={{ borderTop: '1px solid #F1F5F9', paddingTop: 12, display: 'flex', flexDirection: 'column', gap: 10 }}>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 8 }}>
                <div style={{ fontSize: 12.5, fontWeight: 800, color: '#0F172A' }}>
                  🎯 Difficulty Quota ({totalQuestionsPerPaper} Qs / Paper)
                </div>
                <div style={{ display: 'flex', gap: 5, flexWrap: 'wrap' }}>
                  {DIFFICULTY_PRESETS.map(p => {
                    const active = diffPcts.easy === p.easy && diffPcts.medium === p.medium && diffPcts.hard === p.hard;
                    return (
                      <button
                        key={p.id}
                        type="button"
                        onClick={() => setDiffPcts({ easy: p.easy, medium: p.medium, hard: p.hard })}
                        style={{
                          padding: '4px 8px',
                          fontSize: 11,
                          fontWeight: 700,
                          borderRadius: 7,
                          border: active ? '1.5px solid #2563EB' : '1px solid #CBD5E1',
                          background: active ? '#EFF6FF' : '#FFFFFF',
                          color: active ? '#1D4ED8' : '#334155',
                          cursor: 'pointer',
                        }}
                      >
                        {p.label} ({p.easy}/{p.medium}/{p.hard})
                      </button>
                    );
                  })}
                </div>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 8 }}>
                {[
                  { key: 'easy', label: 'Easy', color: '#16A34A', bg: '#F0FDF4', border: '#BBF7D0' },
                  { key: 'medium', label: 'Medium', color: '#D97706', bg: '#FFFBEB', border: '#FDE68A' },
                  { key: 'hard', label: 'Hard', color: '#DC2626', bg: '#FFF1F2', border: '#FECDD3' },
                ].map(({ key, label, color, bg, border }) => {
                  const isShort = tierShortfall[key];
                  return (
                    <div
                      key={key}
                      style={{
                        padding: '9px 10px',
                        borderRadius: 10,
                        background: isShort ? '#FFF1F2' : bg,
                        border: isShort ? '1.5px solid #E11D48' : `1px solid ${border}`,
                      }}
                    >
                      <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 11.5, fontWeight: 800 }}>
                        <span style={{ color }}>{label}</span>
                        <span>{activeQuota[key]} Qs</span>
                      </div>
                      <input
                        type="range"
                        min={0}
                        max={100}
                        value={diffPcts[key]}
                        onChange={e => handleDifficultyPctChange(key, e.target.value)}
                        style={{ width: '100%', accentColor: color, marginTop: 4 }}
                      />
                      <div style={{ fontSize: 10.5, fontWeight: 700, color: isShort ? '#BE123C' : '#64748B', textAlign: 'right' }}>
                        {diffPcts[key]}%{inventoryLoaded ? ` · ${vaultStock[key]} avail` : ''}
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          </div>

          {/* C. Print Copies, Assigned Operator & Queue Action */}
          <div style={{ background: '#FFFFFF', borderRadius: 16, border: '1px solid #E2E8F0', padding: '18px 20px', boxShadow: '0 4px 16px -2px rgba(15, 37, 71, 0.04)', display: 'flex', flexDirection: 'column', gap: 14 }}>
            <h3 style={{ margin: 0, fontSize: 15, fontWeight: 800, color: '#0F172A' }}>
              🖨️ Print Copies &amp; Assigned Print Operator
            </h3>

            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: 12 }}>
              <div>
                <label className="input-label" style={{ fontSize: 11.5, fontWeight: 700, color: '#334155' }}>
                  Print Copies Count
                </label>
                <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
                  <input
                    type="number"
                    min={1}
                    className="inp"
                    value={jobCopies}
                    onChange={e => setJobCopies(Math.max(1, parseInt(e.target.value, 10) || 1))}
                    style={{ flex: 1, fontSize: 13, fontWeight: 800, textAlign: 'center', background: '#F8FAFC', border: '1px solid #CBD5E1', borderRadius: 8, padding: '7px 8px' }}
                  />
                  {[1, 5, 10, 25].map(cnt => (
                    <button
                      key={cnt}
                      type="button"
                      onClick={() => setJobCopies(cnt)}
                      style={{
                        padding: '6px 9px',
                        fontSize: 11.5,
                        borderRadius: 7,
                        border: '1px solid #CBD5E1',
                        background: jobCopies === cnt ? '#2563EB' : '#FFFFFF',
                        color: jobCopies === cnt ? '#FFFFFF' : '#334155',
                        fontWeight: 700,
                        cursor: 'pointer',
                      }}
                    >
                      {cnt}
                    </button>
                  ))}
                </div>
              </div>

              <div>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 4 }}>
                  <label className="input-label" style={{ fontSize: 11.5, fontWeight: 700, color: '#065F46', margin: 0 }}>
                    Assign to Print Operator *
                  </label>
                  {onOpenOperatorsTab && (
                    <button
                      type="button"
                      onClick={onOpenOperatorsTab}
                      style={{ background: 'none', border: 'none', padding: 0, fontSize: 11, fontWeight: 800, color: '#1D4ED8', cursor: 'pointer' }}
                    >
                      + Manage Operators →
                    </button>
                  )}
                </div>
                <select
                  className="inp"
                  value={effectiveOperator}
                  onChange={e => setEffectiveOperator(e.target.value)}
                  style={{
                    width: '100%',
                    fontSize: 13,
                    fontWeight: 700,
                    background: '#FFFFFF',
                    border: `1.5px solid ${effectiveOperator.trim() ? '#10B981' : '#F59E0B'}`,
                    borderRadius: 8,
                    padding: '8px 11px',
                  }}
                >
                  <option value="">
                    {activeOperators.length === 0 ? '-- No Active Operators (Create in Print Operators tab) --' : '-- Select Print Operator --'}
                  </option>
                  {activeOperators.map(op => (
                    <option key={op.username} value={op.username}>
                      @{op.username} ({op.full_name || op.username})
                    </option>
                  ))}
                </select>
                {selectedOpCoverageIssue && (
                  <div style={{ marginTop: 6, fontSize: 11.5, fontWeight: 700, color: '#991B1B', background: '#FEF2F2', border: '1px solid #FCA5A5', borderRadius: 8, padding: '6px 9px' }}>
                    ⚠️ {selectedOpCoverageIssue}
                  </div>
                )}
              </div>
            </div>

            <div>
              <label className="input-label" style={{ fontSize: 11.5, fontWeight: 700, color: '#334155' }}>
                Operator Note / Instructions (Optional)
              </label>
              <input
                type="text"
                className="inp"
                value={operatorNote}
                onChange={e => setOperatorNote(e.target.value)}
                placeholder="e.g. Seal Hall A packets by 9:30 AM"
                style={{ width: '100%', fontSize: 12.5, background: '#F8FAFC', border: '1px solid #CBD5E1', borderRadius: 8, padding: '8px 12px' }}
              />
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(190px, 1fr))', gap: 12 }}>
              <div>
                <label className="input-label" htmlFor="job-expiry-select" style={{ fontSize: 11.5, fontWeight: 700, color: '#334155' }}>
                  Job Validity Window (Signed Expiry)
                </label>
                <select
                  id="job-expiry-select"
                  className="inp"
                  value={expiresInMinutes}
                  onChange={e => setExpiresInMinutes(Number(e.target.value))}
                  style={{ width: '100%', fontSize: 12.5, background: '#F8FAFC', border: '1px solid #CBD5E1', borderRadius: 8, padding: '8px 10px' }}
                >
                  <option value={60}>1 hour (60 min)</option>
                  <option value={240}>4 hours (240 min)</option>
                  <option value={720}>12 hours (720 min)</option>
                  <option value={1440}>24 hours (Default)</option>
                  <option value={4320}>3 days (4320 min)</option>
                </select>
              </div>
              <div>
                <label className="input-label" htmlFor="job-not-before" style={{ fontSize: 11.5, fontWeight: 700, color: '#334155' }}>
                  Not Before (Optional Scheduled Release)
                </label>
                <input
                  id="job-not-before"
                  type="datetime-local"
                  className="inp"
                  value={notBeforeLocal}
                  onChange={e => setNotBeforeLocal(e.target.value)}
                  style={{ width: '100%', fontSize: 12.5, background: '#F8FAFC', border: '1px solid #CBD5E1', borderRadius: 8, padding: '7px 10px' }}
                />
              </div>
            </div>

            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 12, paddingTop: 6, borderTop: '1px solid #F1F5F9' }}>
              <div style={{ fontSize: 11.5, color: '#64748B', fontWeight: 600 }}>
                Authenticated as COE · <strong>{totalPrintedQuestions} total Qs</strong> across <strong>{jobCopies} copy batch</strong> · Ed25519 signed on server
              </div>

              <button
                type="button"
                className="btn btn-primary"
                disabled={!effectiveOperator.trim() || queueLoading || !isQuotaValid || !serverOnline}
                onClick={executeQueuePrintJob}
                style={{
                  padding: '10px 22px',
                  fontSize: 13.5,
                  fontWeight: 800,
                  background: (!effectiveOperator.trim() || queueLoading || !isQuotaValid || !serverOnline)
                    ? '#94A3B8'
                    : 'linear-gradient(135deg, #059669 0%, #0D9488 100%)',
                  color: '#FFFFFF',
                  borderRadius: 10,
                  cursor: (!effectiveOperator.trim() || queueLoading || !isQuotaValid || !serverOnline) ? 'not-allowed' : 'pointer',
                }}
              >
                {queueLoading
                  ? '📨 Signing & Queuing...'
                  : '📨 Sign & Queue Print Job'}
              </button>
            </div>

            {queueResult && (
              <div style={{ padding: '12px 16px', background: '#ECFDF5', border: '1.5px solid #6EE7B7', borderRadius: 12, display: 'flex', flexDirection: 'column', gap: 6 }}>
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 8 }}>
                  <span style={{ fontWeight: 800, fontSize: 13.5, color: '#065F46' }}>
                    ✅ Signed Print Job Queued: {queueResult.job_id}
                  </span>
                  <span style={{ background: '#D1FAE5', color: '#065F46', fontSize: 11, fontWeight: 800, padding: '2px 8px', borderRadius: 6 }}>
                    HMAC-SHA256 SIGNED · {queueResult.status?.toUpperCase() || 'PENDING'}
                  </span>
                </div>
                <div style={{ fontSize: 12, color: '#047857', display: 'flex', flexWrap: 'wrap', gap: 12 }}>
                  <span><strong>Exam:</strong> {queueResult.exam_title}</span>
                  <span><strong>Operator:</strong> @{queueResult.assigned_operator}</span>
                  <span><strong>Copies:</strong> {queueResult.copies}</span>
                </div>
              </div>
            )}
          </div>
        </div>

        {/* ══ RIGHT COLUMN: EMBEDDED READ-ONLY LIVE PRESET PREVIEW ══ */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
          <div style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            background: '#EFF6FF',
            border: '1px solid #BFDBFE',
            borderRadius: 12,
            padding: '10px 14px',
            fontSize: 12,
            color: '#1E3A8A',
            fontWeight: 700,
          }}>
            <span>👁️ Inline Live Preset Preview — Read-Only</span>
            <span style={{ fontSize: 11, fontWeight: 800 }}>{effectivePattern.name}</span>
          </div>
          <LivePaperPreview
            pattern={effectivePattern}
            previewBadge={`Live Preset Preview · ${effectivePattern.layout_options?.border_style || 'TABLE_GRID'}`}
          />
        </div>
      </div>

      {/* ── TESTING-ONLY ONE-TIME GENERATED PAPER PREVIEW (ALLOW_TEST_PAPER_PREVIEW=1) ── */}
      {previewStatus.enabled && previewTools && (
        <div style={{
          background: '#FFFFFF',
          borderRadius: 16,
          border: '1.5px solid #F59E0B',
          padding: '16px 20px',
          boxShadow: '0 4px 16px -2px rgba(15, 37, 71, 0.04)',
          display: 'flex',
          flexDirection: 'column',
          gap: 10,
        }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10 }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
              <span style={{ background: '#FEF3C7', color: '#B45309', fontWeight: 800, fontSize: 11.5, padding: '4px 10px', borderRadius: 8 }}>
                🧪 TESTING ONLY
              </span>
              <div>
                <h3 style={{ margin: 0, fontSize: 14.5, fontWeight: 800, color: '#0F172A' }}>
                  Preview Generated Paper (Testing Only)
                </h3>
                <div style={{ fontSize: 11.5, color: '#64748B' }}>
                  Inspect the compiled PDF once right after printing. Guarded by <code>ALLOW_TEST_PAPER_PREVIEW=1</code>.
                </div>
              </div>
            </div>
            <button
              type="button"
              className="btn btn-ghost"
              style={{ fontSize: 12, padding: '5px 10px', border: '1px solid #CBD5E1', borderRadius: 8 }}
              onClick={previewTools.refreshPreviewStatus}
              disabled={previewTools.previewStatusLoading || !serverOnline}
            >
              {previewTools.previewStatusLoading ? '↻ Checking...' : '↻ Refresh'}
            </button>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap', background: '#FFFBEB', border: '1px solid #FDE68A', borderRadius: 10, padding: '10px 12px' }}>
            {previewStatus.available_jobs.length > 0 && (
              <select
                className="inp"
                style={{ minWidth: 220, fontSize: 12, fontWeight: 700, background: '#FFFFFF', border: '1px solid #F59E0B', borderRadius: 8, padding: '7px 10px' }}
                value={previewStatus.available_jobs.some(j => j.job_id === previewTargetJobId) ? previewTargetJobId : ''}
                onChange={e => { if (e.target.value) setPreviewTargetJobId(e.target.value); }}
              >
                <option value="">-- Recent Printed PDFs ({previewStatus.available_jobs.length}) --</option>
                {previewStatus.available_jobs.map(j => (
                  <option key={j.job_id} value={j.job_id}>
                    📄 {j.job_id} ({Math.max(1, Math.round((j.size_bytes || 0) / 1024))} KB)
                  </option>
                ))}
              </select>
            )}
            <input
              type="text"
              className="inp"
              style={{ flex: 1, minWidth: 180, fontSize: 12, background: '#FFFFFF', border: '1px solid #CBD5E1', borderRadius: 8, padding: '7px 10px' }}
              value={previewTargetJobId}
              onChange={e => setPreviewTargetJobId(e.target.value)}
              placeholder="Enter Job ID (e.g. JOB-2026...)"
            />
            <button
              type="button"
              className="btn btn-primary"
              disabled={!previewTargetJobId.trim() || previewTools.previewLoading}
              onClick={() => previewTools.openTestPaperPreview(previewTargetJobId)}
              style={{
                padding: '8px 16px',
                fontSize: 12,
                fontWeight: 800,
                borderRadius: 9,
                background: (!previewTargetJobId.trim() || previewTools.previewLoading) ? '#94A3B8' : 'linear-gradient(135deg, #D97706, #B45309)',
                color: '#FFFFFF',
                cursor: (!previewTargetJobId.trim() || previewTools.previewLoading) ? 'not-allowed' : 'pointer',
              }}
            >
              {previewTools.previewLoading ? '↻ Loading PDF...' : '👁️ Preview Generated Paper (Testing Only)'}
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
