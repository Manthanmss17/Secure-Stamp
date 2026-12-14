import React, { useState, useEffect, useMemo } from 'react';
import toast from 'react-hot-toast';
import { api } from '../../shared/api';
import { ACADEMIC_CURRICULUM } from '../../shared/ui/AcademicHierarchy';
import { getAutoExamFormatByMarks } from '../../shared/ui/PaperPreviewHelpers';

export default function EntropyTab({
  addLog,
  entropy,
  setEntropy,
  serverOnline,
  vaultStats,
  controllerDept,
  setControllerDept,
  controllerYear,
  setControllerYear,
  controllerSem,
  setControllerSem,
  controllerSubject,
  setControllerSubject,
  selectedMarks,
  setSelectedMarks,
  selectedDifficulty,
  setSelectedDifficulty,
  selectedCo,
  setSelectedCo,
  durationStr,
  setDurationStr,
  autoDurationEnabled,
  setAutoDurationEnabled,
  onGoToEdge
}) {
  const [loading, setLoading] = useState(false);
  const [entropyMeta, setEntropyMeta] = useState(null);
  const [paperResult, setPaperResult] = useState(null);
  const [fetching, setFetching] = useState(false);

  // Department-wise Filtering for Subject Selection
  const [selectedDept, setSelectedDept] = useState(controllerDept || 'Department of Information Technology');

  useEffect(() => {
    if (controllerDept && controllerDept !== selectedDept) {
      setSelectedDept(controllerDept);
    }
  }, [controllerDept]);

  // Compute curriculum + vaulted subjects for chosen department
  const deptCurriculumSubjects = useMemo(() => {
    let subjs = [];
    if (selectedDept !== 'All' && ACADEMIC_CURRICULUM[selectedDept]) {
      Object.values(ACADEMIC_CURRICULUM[selectedDept].years || {}).forEach(y => {
        Object.values(y.semesters || {}).forEach(list => {
          list.forEach(s => {
            if (!subjs.includes(s)) subjs.push(s);
          });
        });
      });
      // Also include any vaulted subjects in database associated with this department
      (vaultStats?.records || []).forEach(r => {
        if (r.department === selectedDept && r.subject && !subjs.includes(r.subject)) {
          subjs.push(r.subject);
        }
      });
    } else {
      // All departments: collect all subjects across all engineering departments
      Object.values(ACADEMIC_CURRICULUM).forEach(d => {
        Object.values(d.years || {}).forEach(y => {
          Object.values(y.semesters || {}).forEach(list => {
            list.forEach(s => {
              if (!subjs.includes(s)) subjs.push(s);
            });
          });
        });
      });
      (vaultStats?.subjects || []).forEach(s => {
        if (!subjs.includes(s)) subjs.push(s);
      });
    }
    return Array.from(new Set(subjs));
  }, [selectedDept, vaultStats]);

  const activeSubject = controllerSubject || deptCurriculumSubjects[0] || vaultStats?.subjects?.[0] || 'Computer Science';

  const handleDeptChange = (newDept) => {
    setSelectedDept(newDept);
    if (setControllerDept) setControllerDept(newDept);
    let newDeptSubjs = [];
    if (newDept !== 'All' && ACADEMIC_CURRICULUM[newDept]) {
      Object.values(ACADEMIC_CURRICULUM[newDept].years || {}).forEach(y => {
        Object.values(y.semesters || {}).forEach(list => {
          list.forEach(s => {
            if (!newDeptSubjs.includes(s)) newDeptSubjs.push(s);
          });
        });
      });
    }
    if (newDeptSubjs.length > 0 && !newDeptSubjs.includes(activeSubject)) {
      if (setControllerSubject) setControllerSubject(newDeptSubjs[0]);
    }
  };

  const availableRecs = (vaultStats?.records || []).filter(r => {
    const sLower = (activeSubject || '').trim().toLowerCase();
    const rLower = (r.subject || '').trim().toLowerCase();
    return !activeSubject || rLower === sLower || (sLower && rLower && (sLower.includes(rLower) || rLower.includes(sLower)));
  });
  const maxAvailableMarks = availableRecs.reduce((s, r) => s + (r.marks || 0), 0) || (vaultStats?.records?.reduce((s, r) => s + (r.marks || 0), 0) || 60);

  const handleMarksChange = (newMarks) => {
    const m = Math.max(1, parseInt(newMarks) || 20);
    setSelectedMarks(m);
    if (autoDurationEnabled) {
      const fmt = getAutoExamFormatByMarks(m);
      setDurationStr(fmt.duration);
    }
  };

  const generateEntropy = async () => {
    if (!serverOnline) { toast.error('Server offline'); return; }
    setLoading(true);
    try {
      const data = await api.getEntropy();
      setEntropy(data.entropy_seed);
      setEntropyMeta(data);
      addLog('SERVER', `Physical entropy seed generated: ${data.entropy_seed.slice(0, 16)}...`);
      addLog('SERVER', `Sources: ${data.sources.join(' + ')}`);
    } catch (e) {
      toast.error(e.message);
    } finally {
      setLoading(false);
    }
  };

  const fetchPaper = async () => {
    if (!serverOnline) { toast.error('Server offline'); return; }
    setFetching(true);
    try {
      await generateEntropy();
      const data = await api.fetchPaper({
        subject: activeSubject,
        total_marks: Number(selectedMarks) || 20,
        difficulty: selectedDifficulty === 'All' ? null : selectedDifficulty,
        co: selectedCo === 'All' ? null : selectedCo
      });
      setPaperResult(data);
      addLog('SERVER', `Blind encrypted payload served. Paper: ${data.paper_id} (${data.blocks?.length} blocks, Level: ${data.difficulty || 'All'}, CO: ${data.co || 'All'})`);
      addLog('VAULT', `Non-deterministic selection via entropy seed — Server has ZERO decryption ability.`);
      toast.success(`Encrypted paper payload generated: ${data.paper_id}`);
    } catch (e) {
      toast.error(e.message);
      addLog('ERROR', e.message);
    } finally {
      setFetching(false);
    }
  };

  return (
    <div className="grid-2">
      {/* Entropy Generator */}
      <div className="glass-card">
        <div className="section-header">
          <h2 className="section-title"><span className="icon">📡</span> Physical Noise Entropy Generator</h2>
        </div>

        <div className="entropy-sources">
          {[
            { icon: '⏱️', label: 'CPU Clock Micro-Jitter', color: '#00F2FE' },
            { icon: '🎲', label: 'os.urandom(64) System Entropy', color: '#8B5CF6' },
            { icon: '🆔', label: 'Process PID Noise', color: '#F59E0B' },
            { icon: '#️⃣', label: 'SHA-256 Hash Digest', color: '#10B981' },
          ].map((s, i) => (
            <div key={i} className="entropy-source">
              <span style={{ fontSize: 20 }}>{s.icon}</span>
              <span style={{ fontSize: 13, color: s.color }}>{s.label}</span>
              <span className="entropy-arrow">→</span>
            </div>
          ))}
        </div>

        <div className="entropy-display mt-16">
          <div className="entropy-header">SHA-256 ENTROPY SEED</div>
          <div className="entropy-value mono">
            {entropy || '─'.repeat(64)}
          </div>
        </div>

        {entropyMeta && (
          <div className="entropy-meta mt-12">
            <span className="mono text-muted" style={{ fontSize: 11 }}>
              Generated at {new Date(entropyMeta.timestamp).toLocaleTimeString()} UTC
            </span>
          </div>
        )}

        <button
          className="btn btn-primary w-full mt-16"
          onClick={generateEntropy}
          disabled={loading}
        >
          {loading ? '↻  Sampling Noise...' : '⚡  Generate Physical Entropy'}
        </button>
      </div>

      {/* Target Examination & Blind Server Fetch Panel */}
      <div className="glass-card" style={{ borderColor: 'rgba(0, 242, 254, 0.35)', background: 'var(--bg-glass)' }}>
        <div className="section-header" style={{ marginBottom: 12 }}>
          <h2 className="section-title"><span className="icon">🌐</span> Target Examination & Server Blind Fetch</h2>
          <span className="badge badge-cyan">SERVER-SIDE ENCRYPT & FETCH</span>
        </div>

        {/* ── CASCADING DROPDOWN FILTER: DEPARTMENT → SUBJECT ── */}
        <div style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))',
          gap: 12,
          background: 'rgba(0, 0, 0, 0.25)',
          padding: '14px 16px',
          borderRadius: 12,
          border: '1px solid rgba(0, 242, 254, 0.25)',
          marginBottom: 14
        }}>
          {/* Department Filter Dropdown */}
          <div>
            <label style={{ fontSize: 11.5, fontWeight: 700, color: 'var(--cyan)', display: 'flex', alignItems: 'center', gap: 6, marginBottom: 6 }}>
              <span>🏢</span> Department Filter:
            </label>
            <select
              className="inp"
              style={{
                width: '100%',
                padding: '8px 12px',
                fontSize: 12.5,
                fontWeight: 700,
                color: '#FFFFFF',
                background: '#0F172A',
                border: '1px solid rgba(0, 242, 254, 0.35)',
                borderRadius: 8,
                outline: 'none'
              }}
              value={selectedDept}
              onChange={e => handleDeptChange(e.target.value)}
            >
              <option value="All">All Departments ({Object.keys(ACADEMIC_CURRICULUM).length})</option>
              {Object.keys(ACADEMIC_CURRICULUM).map(d => (
                <option key={d} value={d}>
                  {d.replace('Department of ', '')}
                </option>
              ))}
            </select>
          </div>

          {/* Department-Filtered Subject Dropdown */}
          <div>
            <label style={{ fontSize: 11.5, fontWeight: 700, color: 'var(--cyan)', display: 'flex', alignItems: 'center', gap: 6, marginBottom: 6 }}>
              <span>📚</span> Target Subject ({deptCurriculumSubjects.length} in Department):
            </label>
            <select
              className="inp"
              style={{
                width: '100%',
                padding: '8px 12px',
                fontSize: 13,
                fontWeight: 800,
                color: 'var(--cyan)',
                background: '#0F172A',
                border: '1.5px solid var(--cyan)',
                borderRadius: 8,
                outline: 'none',
                boxShadow: '0 0 10px rgba(0, 242, 254, 0.15)'
              }}
              value={activeSubject}
              onChange={e => {
                if (setControllerSubject) setControllerSubject(e.target.value);
              }}
            >
              {deptCurriculumSubjects.map(s => {
                const count = (vaultStats?.records || []).filter(r => {
                  const sLower = (s || '').trim().toLowerCase();
                  const rLower = (r.subject || '').trim().toLowerCase();
                  return rLower === sLower || (sLower && rLower && (sLower.includes(rLower) || rLower.includes(sLower)));
                }).length;
                return (
                  <option key={s} value={s}>
                    {s} {count > 0 ? `(${count} Qs in Vault)` : ''}
                  </option>
                );
              })}
            </select>
          </div>
        </div>

        {/* Selected Subject Telemetry & Marks Control Banner */}
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 12, marginBottom: 14, padding: '10px 14px', background: 'rgba(0, 242, 254, 0.05)', borderRadius: 10, border: '1px solid rgba(0, 242, 254, 0.15)' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <span style={{ fontSize: 24 }}>📑</span>
            <div>
              <div style={{ fontSize: 13.5, fontWeight: 800, color: 'var(--cyan)' }}>
                Active Target: {activeSubject}
              </div>
              <div style={{ fontSize: 11.5, color: 'var(--text-muted)', marginTop: 2 }}>
                {availableRecs.length} Vaulted Question Blocks · Max {maxAvailableMarks} Total Marks Available in Vault
              </div>
            </div>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <span style={{ fontSize: 12, fontWeight: 700, color: 'var(--amber)' }}>Target Print Marks:</span>
            <input
              type="number"
              className="inp"
              style={{ width: 80, textAlign: 'center', padding: '6px 10px', fontSize: 14, fontWeight: 800, color: 'var(--amber)' }}
              value={selectedMarks}
              onChange={e => handleMarksChange(e.target.value)}
              min={1}
              max={maxAvailableMarks || 100}
            />
          </div>
        </div>

        {/* Dynamic Duration Status Banner */}
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', background: 'rgba(245, 158, 11, 0.08)', border: '1px solid rgba(245, 158, 11, 0.25)', borderRadius: 8, padding: '8px 12px', fontSize: 12, flexWrap: 'wrap', gap: 8, marginBottom: 14 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, color: 'var(--amber)', fontWeight: 600 }}>
            <span>⏱️ Exam Duration:</span>
            <span style={{ color: '#fff', background: 'rgba(245, 158, 11, 0.35)', padding: '2px 8px', borderRadius: 4, fontFamily: 'monospace', fontWeight: 800 }}>
              {durationStr}
            </span>
            <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>
              ({selectedMarks <= 20 ? '1 Hour for 20M Autonomous IA' : selectedMarks <= 40 ? '1.5 Hours for 40M Mid-Sem' : selectedMarks <= 60 ? '2 Hours for 60M' : '3 Hours for 80+M End-Sem'})
            </span>
          </div>
          <label style={{ fontSize: 11, color: 'var(--text-secondary)', display: 'flex', alignItems: 'center', gap: 4, cursor: 'pointer' }}>
            <input
              type="checkbox"
              checked={autoDurationEnabled}
              onChange={e => setAutoDurationEnabled(e.target.checked)}
            />
            Auto-sync duration with marks
          </label>
        </div>

        {/* Quick Presets */}
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap', borderTop: '1px solid rgba(255,255,255,0.06)', paddingTop: 10, marginBottom: 12 }}>
          <span style={{ fontSize: 11, color: 'var(--text-secondary)', fontWeight: 600 }}>Quick Mark Presets:</span>
          {[10, 20, 30, 40, 50, 60, 80, maxAvailableMarks].filter((m, i, arr) => m > 0 && arr.indexOf(m) === i).map(m => (
            <button
              key={m}
              type="button"
              className="btn btn-ghost"
              style={{
                padding: '3px 10px',
                fontSize: 11,
                borderRadius: 6,
                background: selectedMarks === m ? 'rgba(0, 242, 254, 0.2)' : 'rgba(255,255,255,0.05)',
                borderColor: selectedMarks === m ? 'var(--cyan)' : 'rgba(255,255,255,0.1)',
                color: selectedMarks === m ? 'var(--cyan)' : 'var(--text-muted)',
                fontWeight: selectedMarks === m ? 700 : 500
              }}
              onClick={() => handleMarksChange(m)}
            >
              {m === 20 ? `⭐ 20M (Autonomous IA)` : m === maxAvailableMarks ? `Full Vault (${m}M)` : `${m} Marks`}
            </button>
          ))}
        </div>

        {/* Difficulty Level Selector */}
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap', borderTop: '1px solid rgba(255,255,255,0.06)', paddingTop: 10, marginBottom: 12 }}>
          <span style={{ fontSize: 11, color: 'var(--text-secondary)', fontWeight: 600 }}>Target Difficulty Level:</span>
          {['All', 'Easy', 'Medium', 'Hard'].map(d => (
            <button
              key={d}
              type="button"
              className={`filter-btn ${selectedDifficulty === d ? 'active' : ''}`}
              style={{
                padding: '3px 10px',
                fontSize: 11,
                borderRadius: 6,
                borderColor: selectedDifficulty === d ? 'var(--cyan)' : 'rgba(255,255,255,0.1)'
              }}
              onClick={() => setSelectedDifficulty(d)}
            >
              {d === 'All' ? '⚡ All Levels' : d === 'Easy' ? '🟢 Easy' : d === 'Medium' ? '🟡 Medium' : '🔴 Hard'}
            </button>
          ))}
        </div>

        {/* Target Course Outcome (CO) Selector */}
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap', borderTop: '1px solid rgba(255,255,255,0.06)', paddingTop: 10, marginBottom: 16 }}>
          <span style={{ fontSize: 11, color: 'var(--text-secondary)', fontWeight: 600 }}>Target Course Outcome (CO):</span>
          {['All', 'CO1', 'CO2', 'CO3', 'CO4', 'CO5', 'CO6'].map(c => (
            <button
              key={c}
              type="button"
              className={`filter-btn ${selectedCo === c ? 'active' : ''}`}
              style={{
                padding: '3px 10px',
                fontSize: 11,
                borderRadius: 6,
                borderColor: selectedCo === c ? 'var(--emerald)' : 'rgba(255,255,255,0.1)',
                color: selectedCo === c ? 'var(--emerald)' : undefined
              }}
              onClick={() => setSelectedCo(c)}
            >
              {c === 'All' ? '🎯 All COs' : c}
            </button>
          ))}
        </div>

        <button className="btn btn-primary w-full" onClick={fetchPaper} disabled={fetching}>
          {fetching ? '↻  Sampling Entropy & Fetching Blind Payload...' : '🌐  Fetch Encrypted Exam Paper Payload'}
        </button>

        {paperResult && (
          <div className="paper-result mt-16">
            <div className="result-row"><span className="result-key">Paper ID</span><span className="result-val text-cyan mono">{paperResult.paper_id}</span></div>
            <div className="result-row"><span className="result-key">Total Marks Selected</span><span className="result-val text-amber font-bold">{paperResult.total_marks} Marks</span></div>
            <div className="result-row"><span className="result-key">Difficulty Level</span><span className="result-val text-violet font-bold">{paperResult.difficulty || 'All'}</span></div>
            <div className="result-row"><span className="result-key">Course Outcome (CO)</span><span className="result-val text-emerald font-bold">{paperResult.co || 'All COs'}</span></div>
            <div className="result-row"><span className="result-key">Question Blocks</span><span className="result-val text-emerald font-bold">{paperResult.blocks?.length} Questions Fetched</span></div>
            <div className="result-row"><span className="result-key">Entropy</span><span className="result-val mono text-violet" style={{ fontSize:10 }}>{paperResult.entropy_seed?.slice(0,24)}...</span></div>
            <div className="result-row"><span className="result-key">Signature</span><span className="result-val mono text-muted" style={{ fontSize:10 }}>{paperResult.server_signature?.slice(0,24)}...</span></div>
            <div className="result-row"><span className="result-key">Decryptable?</span><span className="result-val" style={{ color:'#F43F5E', fontWeight:700 }}>❌ ZERO-KNOWLEDGE (Only at Edge Node)</span></div>

            {/* Showcase of Fetched Question Blocks */}
            {paperResult.blocks && paperResult.blocks.length > 0 && (
              <div style={{ marginTop: 16, borderTop: '1px solid var(--border)', paddingTop: 14 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10, flexWrap: 'wrap', gap: 8 }}>
                  <span style={{ fontSize: 13, fontWeight: 700, color: 'var(--text-primary)' }}>
                    📦 Fetched Encrypted Question Blocks ({paperResult.blocks.length})
                  </span>
                  <span className="badge badge-cyan" style={{ fontSize: 10 }}>
                    MATCHED {paperResult.total_marks} MARKS
                  </span>
                </div>

                <div style={{ display: 'flex', flexDirection: 'column', gap: 8, maxHeight: 320, overflowY: 'auto', paddingRight: 4 }}>
                  {paperResult.blocks.map((b, bIdx) => (
                    <div key={bIdx} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '10px 14px', background: 'var(--bg-card)', borderRadius: 10, border: '1px solid var(--border)', flexWrap: 'wrap', gap: 8 }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                        <span style={{ fontSize: 12, fontWeight: 700, color: 'var(--cyan)', fontFamily: 'monospace' }}>
                          {b.question_id}
                        </span>
                        <span className="badge badge-amber" style={{ fontSize: 10 }}>
                          {b.marks} Marks
                        </span>
                        <span className="badge badge-emerald" style={{ fontSize: 10 }}>
                          {b.difficulty || 'Medium'}
                        </span>
                        <span className="badge badge-violet" style={{ fontSize: 10 }}>
                          {b.co_mapping || 'CO1'}
                        </span>
                      </div>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                        <span style={{ fontSize: 10, color: 'var(--text-muted)', fontFamily: 'monospace' }}>
                          AES-256 [blob: {b.ciphertext_blob?.slice(0, 10)}...]
                        </span>
                        <span className="badge badge-online" style={{ fontSize: 9 }}>
                          ✓ READY
                        </span>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {onGoToEdge && (
              <button
                type="button"
                className="btn btn-primary w-full"
                onClick={onGoToEdge}
                style={{
                  marginTop: 14,
                  padding: '12px 20px',
                  fontSize: 13.5,
                  fontWeight: 800,
                  background: 'linear-gradient(135deg, #10B981, #059669)',
                  border: 'none',
                  borderRadius: 10,
                  cursor: 'pointer',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  gap: 8
                }}
              >
                <span>🖨️</span> Proceed to Edge Print Node for Physical Printing →
              </button>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

// ── TESTING-ONLY ONE-TIME PAPER PREVIEW HOOK & MODAL ───────────────────────────
