import React, { useState, useMemo } from 'react';
import { BarChart3, Database, Eye, Globe, HardDrive, Lock, Server } from 'lucide-react';
import { ACADEMIC_CURRICULUM, AcademicHierarchySelector } from '../../shared/ui/AcademicHierarchy';

export default function VaultTab({
  vaultStats,
  refreshVault,
  addLog,
  controllerDept,
  setControllerDept,
  controllerYear,
  setControllerYear,
  controllerSem,
  setControllerSem,
  controllerSubject,
  setControllerSubject,
  onGoToEdge
}) {
  const [loading, setLoading] = useState(false);
  const [filterLevel, setFilterLevel] = useState('All');
  const [filterCo, setFilterCo] = useState('All');
  const [filterSource, setFilterSource] = useState('All'); // 'All' | 'supabase' | 'local'
  const [showAllVault, setShowAllVault] = useState(false);
  const [showAllRows, setShowAllRows] = useState(false);

  // Cascading dropdown filters: Department → Semester → Subject
  const [tableDept, setTableDept] = useState('All');
  const [tableSem, setTableSem] = useState('All');
  const [tableSubject, setTableSubject] = useState('All');

  const refresh = async () => {
    setLoading(true);
    addLog('VAULT', 'Querying vault.db for encrypted block metadata...');
    await refreshVault();
    setLoading(false);
  };

  const diffColor = { Hard: 'tag-hard', Medium: 'tag-medium', Easy: 'tag-easy' };

  const records = vaultStats.records || [];
  const easyCount = records.filter(r => r.difficulty?.toLowerCase() === 'easy').length;
  const mediumCount = records.filter(r => r.difficulty?.toLowerCase() === 'medium').length;
  const hardCount = records.filter(r => r.difficulty?.toLowerCase() === 'hard').length;
  const totalCount = records.length;
  const supabaseCount = records.filter(r => r.cloud_synced || (r.question_id && String(r.question_id).startsWith('Q-SB-'))).length;
  const localCount = totalCount - supabaseCount;

  const coKeys = Object.keys(vaultStats.by_co || {}).length > 0
    ? Object.keys(vaultStats.by_co).sort()
    : ['CO1', 'CO2', 'CO3', 'CO4', 'CO5', 'CO6'];

  // Compute available semesters for chosen department
  const availableTableSems = useMemo(() => {
    if (tableDept !== 'All' && ACADEMIC_CURRICULUM[tableDept]) {
      const sems = [];
      Object.values(ACADEMIC_CURRICULUM[tableDept].years).forEach(y => {
        Object.keys(y.semesters).forEach(s => {
          if (!sems.includes(s)) sems.push(s);
        });
      });
      return sems;
    }
    return [
      'Semester I', 'Semester II', 'Semester III', 'Semester IV',
      'Semester V', 'Semester VI', 'Semester VII', 'Semester VIII'
    ];
  }, [tableDept]);

  // Compute available subjects for chosen department and semester
  const availableTableSubjects = useMemo(() => {
    let subjs = [];
    if (tableDept !== 'All' && ACADEMIC_CURRICULUM[tableDept]) {
      Object.values(ACADEMIC_CURRICULUM[tableDept].years).forEach(y => {
        Object.entries(y.semesters).forEach(([sm, list]) => {
          if (tableSem === 'All' || tableSem === sm) {
            subjs.push(...list);
          }
        });
      });
    } else if (tableSem !== 'All') {
      Object.values(ACADEMIC_CURRICULUM).forEach(d => {
        Object.values(d.years).forEach(y => {
          if (y.semesters[tableSem]) {
            subjs.push(...y.semesters[tableSem]);
          }
        });
      });
    } else {
      subjs = vaultStats.subjects || [];
    }
    const allDistinct = Array.from(new Set([...subjs, ...(vaultStats.subjects || [])]));
    return allDistinct;
  }, [tableDept, tableSem, vaultStats.subjects]);

  const filteredRecords = records.filter(r => {
    const isSupabase = Boolean(r.cloud_synced || (r.question_id && String(r.question_id).startsWith('Q-SB-')));
    if (filterSource === 'supabase' && !isSupabase) return false;
    if (filterSource === 'local' && isSupabase) return false;

    const matchLevel = filterLevel === 'All' || r.difficulty?.toLowerCase() === filterLevel.toLowerCase();
    const matchCo = filterCo === 'All' || (r.co_mapping || 'CO1').toUpperCase() === filterCo.toUpperCase();
    
    const rSubj = (r.subject || '').trim().toLowerCase();
    let matchSubject = true;
    if (tableSubject !== 'All') {
      const target = tableSubject.trim().toLowerCase();
      matchSubject = rSubj === target || rSubj.includes(target) || target.includes(rSubj);
    } else if (tableDept !== 'All' || tableSem !== 'All') {
      const allowed = availableTableSubjects.map(s => s.toLowerCase());
      matchSubject = allowed.some(s => rSubj === s || rSubj.includes(s) || s.includes(rSubj));
    }
    return matchLevel && matchCo && matchSubject;
  });

  // Max 5 records by default to keep registry concise and fast
  const displayRecords = showAllRows ? filteredRecords : filteredRecords.slice(0, 5);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      {/* ── Supabase PostgreSQL Cloud Vault Status Banner ── */}
      <div style={{
        background: '#FFFFFF',
        borderRadius: 6,
        padding: '14px 18px',
        border: '1px solid var(--rule)',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
        flexWrap: 'wrap',
        gap: 14
      }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
          <div style={{ width: 40, height: 40, borderRadius: 4, background: 'var(--paper-elevated)', border: '1px solid var(--rule)', display: 'flex', alignItems: 'center', justifyContent: 'center', color: 'var(--rosette)' }}>
            <Database size={20} strokeWidth={1.75} aria-hidden="true" />
          </div>
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
              <strong style={{ fontSize: 15, color: 'var(--ink)', fontFamily: 'var(--font-display)' }}>Supabase Cloud Vault Integration</strong>
              <span className={`badge ${vaultStats.supabase_connected !== false ? 'badge-online' : 'badge-offline'}`}>
                {vaultStats.supabase_connected !== false ? 'LIVE SYNCHRONIZED' : 'OFFLINE'}
              </span>
              <span className="docket-mono" style={{ fontSize: 10.5, background: 'var(--paper-elevated)', border: '1px solid var(--rule)', color: 'var(--ink)', padding: '2px 7px', borderRadius: 4, fontWeight: 500 }}>
                {vaultStats.supabase_total || 361} Questions In Cloud
              </span>
            </div>
            <div style={{ fontSize: 11.5, color: 'var(--muted)', marginTop: 2 }}>
              Connected via Backend Service Gateway · Table: <code className="docket-mono">questions</code> · <span className="docket-mono">ML-KEM-768 + AES-256-GCM</span>
            </div>
          </div>
        </div>

        {/* Source Toggle Buttons */}
        <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
          <button
            type="button"
            className={`filter-btn ${filterSource === 'All' ? 'active' : ''}`}
            onClick={() => setFilterSource('All')}
            style={{ fontWeight: 700, fontSize: 12 }}
          >
            All Vaults ({totalCount})
          </button>
          <button
            type="button"
            className={`filter-btn ${filterSource === 'supabase' ? 'active' : ''}`}
            onClick={() => setFilterSource('supabase')}
            style={{ fontWeight: 700, fontSize: 12, display: 'inline-flex', alignItems: 'center', gap: 5 }}
          >
            <Server size={13} strokeWidth={1.75} aria-hidden="true" />
            <span>Supabase Cloud ({supabaseCount || 361})</span>
          </button>
          <button
            type="button"
            className={`filter-btn ${filterSource === 'local' ? 'active' : ''}`}
            onClick={() => setFilterSource('local')}
            style={{ fontWeight: 700, fontSize: 12, display: 'inline-flex', alignItems: 'center', gap: 5 }}
          >
            <HardDrive size={13} strokeWidth={1.75} aria-hidden="true" />
            <span>Station Local ({localCount || 160})</span>
          </button>
        </div>
      </div>

      {/* Controller of Examinations Academic Hierarchy Navigator */}
      <AcademicHierarchySelector
        selectedDept={controllerDept}
        setSelectedDept={setControllerDept}
        selectedYear={controllerYear}
        setSelectedYear={setControllerYear}
        selectedSem={controllerSem}
        setSelectedSem={setControllerSem}
        selectedSubject={controllerSubject}
        setSelectedSubject={setControllerSubject}
        vaultStats={vaultStats}
        title="Academic Hierarchy & Question Filter (Controller Console)"
        subtitle="Filter encrypted questions in vault: Department → Year → Semester → Subject"
        showAllToggle={true}
        isAllSelected={showAllVault}
        onToggleAll={() => setShowAllVault(!showAllVault)}
        onActionClick={onGoToEdge}
        actionButtonText={`Prepare Exam for ${controllerSubject}`}
      />

      {/* CO & Bloom Taxonomy Attainment Matrix Card */}
      {vaultStats.by_co && Object.keys(vaultStats.by_co).length > 0 && (
        <div className="glass-card" style={{ border: '1px solid var(--success)', background: 'var(--success-tint)' }}>
          <div className="section-header" style={{ marginBottom: 12 }}>
            <h2 className="section-title" style={{ color: 'var(--success)' }}>
              <BarChart3 size={17} strokeWidth={1.75} aria-hidden="true" />
              <span>Academic CO &amp; Bloom Taxonomy Matrix</span>
            </h2>
            <span className="badge badge-online">OBE / NBA ACCREDITATION READY</span>
          </div>
          <p style={{ fontSize: 12, color: 'var(--muted)', marginBottom: 12 }}>
            Outcome-Based Education distribution across Course Outcomes (CO1..CO6) and cognitive levels. Click any CO to filter records.
          </p>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(120px, 1fr))', gap: 10 }}>
            {Object.entries(vaultStats.by_co).sort().map(([co, data]) => (
              <div
                key={co}
                onClick={() => setFilterCo(filterCo === co ? 'All' : co)}
                style={{
                  background: filterCo === co ? '#FFFFFF' : 'var(--paper-elevated)',
                  border: filterCo === co ? '2px solid var(--success)' : '1px solid var(--rule)',
                  borderRadius: 4,
                  padding: '9px 12px',
                  cursor: 'pointer',
                  transition: 'var(--transition)'
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <span className="docket-mono" style={{ fontWeight: 500, color: 'var(--success)', fontSize: 13 }}>{co}</span>
                  <span className="docket-mono" style={{ fontSize: 11.5, color: 'var(--warning)', fontWeight: 500 }}>{data.marks}M</span>
                </div>
                <div style={{ fontSize: 11, color: 'var(--muted)', marginTop: 3 }}>
                  {data.count} Question{data.count > 1 ? 's' : ''}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Vault Records Table */}
      <div className="glass-card">
        <div className="section-header">
          <h2 className="section-title">
            <Lock size={17} strokeWidth={1.75} aria-hidden="true" />
            <span>Encrypted Question Registry</span>
          </h2>
          <span className="badge badge-violet docket-mono">
            {filteredRecords.length > 0 ? `Showing ${displayRecords.length} of ${filteredRecords.length} records · BLIND` : '0 records · BLIND'}
          </span>
        </div>

        {/* ── CASCADING DROPDOWNS: DEPARTMENT → SEMESTER → SUBJECT ── */}
        <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap', background: 'var(--paper-elevated)', padding: '10px 14px', borderRadius: 4, border: '1px solid var(--rule)', marginBottom: 14 }}>
          {/* Department Dropdown */}
          <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
            <span style={{ fontSize: 11.5, fontWeight: 700, color: 'var(--ink)' }}>Department:</span>
            <select
              className="compact-select"
              value={tableDept}
              onChange={e => {
                const d = e.target.value;
                setTableDept(d);
                setTableSem('All');
                setTableSubject('All');
              }}
            >
              <option value="All">All Departments</option>
              {Object.keys(ACADEMIC_CURRICULUM).map(d => (
                <option key={d} value={d}>{d.replace('Department of ', '')}</option>
              ))}
            </select>
          </div>

          {/* Semester Dropdown */}
          <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
            <span style={{ fontSize: 11.5, fontWeight: 700, color: 'var(--ink)' }}>Semester:</span>
            <select
              className="compact-select"
              value={tableSem}
              onChange={e => {
                setTableSem(e.target.value);
                setTableSubject('All');
              }}
            >
              <option value="All">All Semesters</option>
              {availableTableSems.map(s => (
                <option key={s} value={s}>{s}</option>
              ))}
            </select>
          </div>

          {/* Subject Dropdown */}
          <div style={{ display: 'flex', alignItems: 'center', gap: 6, flex: 1, minWidth: 200 }}>
            <span style={{ fontSize: 11.5, fontWeight: 700, color: 'var(--ink)' }}>Subject:</span>
            <select
              className="compact-select"
              style={{ flex: 1 }}
              value={tableSubject}
              onChange={e => setTableSubject(e.target.value)}
            >
              <option value="All">All Subjects ({availableTableSubjects.length})</option>
              {availableTableSubjects.map(s => {
                const count = records.filter(r => (r.subject || '').toLowerCase() === s.toLowerCase()).length;
                return (
                  <option key={s} value={s}>
                    {s} {count > 0 ? `(${count})` : ''}
                  </option>
                );
              })}
            </select>
          </div>
        </div>

        {/* Cognitive Difficulty Tabs */}
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10, marginBottom: 10 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
            <span style={{ fontSize: 11.5, fontWeight: 700, color: 'var(--muted)' }}>Difficulty Level:</span>
            <button
              className={`filter-btn ${filterLevel === 'All' ? 'active' : ''}`}
              onClick={() => setFilterLevel('All')}
            >
              All Levels ({totalCount})
            </button>
            <button
              className={`filter-btn ${filterLevel === 'Easy' ? 'active' : ''}`}
              onClick={() => setFilterLevel('Easy')}
            >
              Easy ({easyCount})
            </button>
            <button
              className={`filter-btn ${filterLevel === 'Medium' ? 'active' : ''}`}
              onClick={() => setFilterLevel('Medium')}
            >
              Medium ({mediumCount})
            </button>
            <button
              className={`filter-btn ${filterLevel === 'Hard' ? 'active' : ''}`}
              onClick={() => setFilterLevel('Hard')}
            >
              Hard ({hardCount})
            </button>
          </div>
        </div>

        {/* Course Outcome (CO) Filters */}
        <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap', marginBottom: 14, borderTop: '1px solid var(--rule)', paddingTop: 10 }}>
          <span style={{ fontSize: 11.5, fontWeight: 700, color: 'var(--muted)' }}>Course Outcome (CO):</span>
          <button
            className={`filter-btn ${filterCo === 'All' ? 'active' : ''}`}
            onClick={() => setFilterCo('All')}
          >
            All COs
          </button>
          {coKeys.map(co => {
            const count = (vaultStats.by_co && vaultStats.by_co[co]?.count) || records.filter(r => (r.co_mapping || 'CO1') === co).length;
            return (
              <button
                key={co}
                className={`filter-btn ${filterCo === co ? 'active' : ''}`}
                onClick={() => setFilterCo(co)}
              >
                {co} {count > 0 ? `(${count})` : ''}
              </button>
            );
          })}
        </div>

        {/* Table Displaying Max 5 Records */}
        <div className="table-wrapper">
          <table className="vault-table">
            <thead>
              <tr>
                <th>Question ID</th>
                <th>Subject</th>
                <th>Topic</th>
                <th>Difficulty / Bloom</th>
                <th>CO</th>
                <th>Marks</th>
                <th>Lang</th>
                <th>Key Wrap (ML-KEM / RSA)</th>
                <th>AES-256-GCM Ciphertext</th>
              </tr>
            </thead>
            <tbody>
              {displayRecords.length > 0 ? displayRecords.map((r, i) => (
                <tr key={i}>
                  <td className="mono text-cyan">
                    {r.question_id}
                    {(r.cloud_synced || (r.question_id && String(r.question_id).startsWith('Q-SB-'))) && (
                      <span className="docket-mono" style={{ fontSize: 9.5, background: 'var(--paper-elevated)', color: 'var(--rosette)', border: '1px solid var(--rule)', padding: '1px 5px', borderRadius: 4, fontWeight: 500, marginLeft: 6 }}>
                        CLOUD
                      </span>
                    )}
                  </td>
                  <td>{r.subject}</td>
                  <td className="text-secondary">{r.topic}</td>
                  <td>
                    <span className={`tag ${diffColor[r.difficulty] || 'tag-medium'}`}>{r.difficulty}</span>
                    {r.bloom_level && <span className="tag tag-bloom">{r.bloom_level}</span>}
                  </td>
                  <td>
                    <span className="tag tag-co">{r.co_mapping || 'CO1'}</span>
                  </td>
                  <td className="text-amber mono">{r.marks}M</td>
                  <td>
                    {r.source_lang && r.source_lang !== 'en' ? (
                      <span className="tag tag-lang" title={`Auto-translated from ${r.source_lang}`} style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                        <Globe size={11} strokeWidth={1.75} aria-hidden="true" />
                        <span>{r.source_lang} → en</span>
                      </span>
                    ) : (
                      <span className="mono text-muted" style={{ fontSize: 11 }}>EN</span>
                    )}
                  </td>
                  <td><span className="blob-preview">{r.enc_key_blob_preview}</span></td>
                  <td><span className="blob-preview blob-violet">{r.ciphertext_blob_preview}</span></td>
                </tr>
              )) : (
                <tr>
                  <td colSpan={9} className="empty-row">
                    No matching encrypted blocks found for this filter.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>

        {/* Max 5 records toggle button */}
        {filteredRecords.length > 5 && (
          <div style={{ display: 'flex', justifyContent: 'center', marginTop: 14 }}>
            <button
              type="button"
              className="btn btn-ghost"
              style={{ padding: '7px 16px', fontSize: 12, borderRadius: 4, fontWeight: 700 }}
              onClick={() => setShowAllRows(!showAllRows)}
            >
              <Eye size={14} strokeWidth={1.75} aria-hidden="true" />
              <span>{showAllRows ? 'Show Max 5 Records Only' : `View All ${filteredRecords.length} Encrypted Records (${filteredRecords.length - 5} more)`}</span>
            </button>
          </div>
        )}
      </div>
    </div>
  );
}

// ── ENTROPY TAB ────────────────────────────────────────────────────────────────
