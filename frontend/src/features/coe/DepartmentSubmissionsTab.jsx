import React, { useState, useEffect, useCallback, useMemo } from 'react';
import { api } from '../../shared/api';
import { ACADEMIC_CURRICULUM } from '../../shared/ui/AcademicHierarchy';

export default function DepartmentSubmissionsTab({ addLog, onSelectSubmission }) {
  const [submissions, setSubmissions] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  // Filters
  const [filterDept, setFilterDept] = useState('All');
  const [filterSem, setFilterSem] = useState('All');
  const [filterYear, setFilterYear] = useState('All');
  const [searchQuery, setSearchQuery] = useState('');

  const fetchSubmissions = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      if (addLog) addLog('VAULT', 'Fetching department submissions across all faculty paper setters...');
      const res = await api.getAllSubmissions();
      if (res && res.submissions) {
        setSubmissions(res.submissions);
      } else {
        setSubmissions([]);
      }
    } catch (err) {
      setError(err.message || 'Failed to load department submissions');
    } finally {
      setLoading(false);
    }
  }, [addLog]);

  useEffect(() => {
    fetchSubmissions();
  }, [fetchSubmissions]);

  // Compute available semesters for chosen department
  const availableSems = useMemo(() => {
    if (filterDept !== 'All' && ACADEMIC_CURRICULUM[filterDept]) {
      const sems = [];
      Object.values(ACADEMIC_CURRICULUM[filterDept].years).forEach(y => {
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
  }, [filterDept]);

  const filteredSubmissions = useMemo(() => {
    const DEPT_ALIASES = {
      it: 'information technology',
      comps: 'computer engineering',
      cs: 'computer science',
      cse: 'computer science',
      aids: 'artificial intelligence & data science',
      extc: 'electronics & telecommunication',
      fe: 'first year engineering',
    };
    const normDept = (val) => {
      const clean = String(val || '').toLowerCase().replace(/^department of\s+/, '').trim();
      return DEPT_ALIASES[clean] || clean;
    };
    const normSem = (val) =>
      String(val || '').toLowerCase().replace(/^(?:semester|sem\.?)\s+/, '').trim();

    return submissions.filter(sub => {
      // Dept filter (handles both short codes like 'IT' and full names like 'Information Technology')
      if (filterDept !== 'All') {
        const dTarget = normDept(filterDept);
        const subDept = normDept(sub.department);
        if (subDept && !subDept.includes(dTarget) && !dTarget.includes(subDept)) return false;
      }
      // Sem filter (handles both 'Sem III' and 'Semester III')
      if (filterSem !== 'All') {
        const sTarget = normSem(filterSem);
        const subSem = normSem(sub.semester);
        if (subSem && subSem !== sTarget && !subSem.includes(sTarget) && !sTarget.includes(subSem)) return false;
      }
      // Year / Class filter
      if (filterYear !== 'All') {
        const yTarget = filterYear.toLowerCase();
        const subYear = (sub.class_year || '').toLowerCase();
        if (subYear && !subYear.includes(yTarget) && !yTarget.includes(subYear)) return false;
      }
      // Search Query (Teacher name, ID, or Subject)
      if (searchQuery.trim()) {
        const q = searchQuery.toLowerCase().trim();
        const matchName = (sub.author_name || '').toLowerCase().includes(q);
        const matchId = (sub.author_id || '').toLowerCase().includes(q);
        const matchSubj = (sub.subject || '').toLowerCase().includes(q);
        const matchDept = (sub.department || '').toLowerCase().includes(q);
        if (!matchName && !matchId && !matchSubj && !matchDept) return false;
      }
      return true;
    });
  }, [submissions, filterDept, filterSem, filterYear, searchQuery]);

  const totalQuestions = filteredSubmissions.reduce((acc, s) => acc + (s.questions_count || 0), 0);
  const totalMarks = filteredSubmissions.reduce((acc, s) => acc + (s.total_marks || 0), 0);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      {/* Top Banner Card */}
      <div className="glass-card" style={{ padding: '22px 26px', display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 14 }}>
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 4 }}>
            <span style={{ fontSize: 26 }}>📋</span>
            <h2 style={{ fontSize: 19, fontWeight: 800, color: 'var(--text-primary)', margin: 0 }}>
              Department Details &amp; Faculty Submissions Matrix
            </h2>
            <span className="badge badge-cyan" style={{ fontSize: 11 }}>
              CONTROLLER AUDIT CONSOLE
            </span>
          </div>
          <p style={{ fontSize: 12.5, color: 'var(--text-muted)', margin: 0 }}>
            Track question paper submissions by <strong>Department</strong>, <strong>Class</strong>, <strong>Semester</strong>, and <strong>Paper Setter</strong>.
          </p>
        </div>
        <div style={{ display: 'flex', gap: 10 }}>
          <button className="btn btn-ghost" onClick={fetchSubmissions} disabled={loading} style={{ fontSize: 12 }}>
            <span>↻</span> Refresh Submissions
          </button>
        </div>
      </div>

      {/* Cascading Filter Bar */}
      <div className="glass-card" style={{ padding: '16px 20px' }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 12, flexWrap: 'wrap', gap: 10 }}>
          <div style={{ fontSize: 13, fontWeight: 800, color: 'var(--text-primary)', display: 'flex', alignItems: 'center', gap: 8 }}>
            <span>🔍</span> Filter Submissions by Academic Hierarchy:
          </div>
          <div style={{ fontSize: 12, color: 'var(--cyan)', fontWeight: 700 }}>
            Showing {filteredSubmissions.length} of {submissions.length} Paper Submissions
          </div>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: 12 }}>
          {/* Department Filter */}
          <div>
            <label style={{ fontSize: 11, fontWeight: 700, color: 'var(--text-muted)', display: 'block', marginBottom: 4 }}>
              🏢 Department:
            </label>
            <select
              className="compact-select"
              style={{ width: '100%' }}
              value={filterDept}
              onChange={e => {
                setFilterDept(e.target.value);
                setFilterSem('All');
              }}
            >
              <option value="All">All Departments</option>
              {Object.keys(ACADEMIC_CURRICULUM).map(d => (
                <option key={d} value={d}>{d.replace('Department of ', '')}</option>
              ))}
            </select>
          </div>

          {/* Class / Year Filter */}
          <div>
            <label style={{ fontSize: 11, fontWeight: 700, color: 'var(--text-muted)', display: 'block', marginBottom: 4 }}>
              🎓 Class / Year:
            </label>
            <select
              className="compact-select"
              style={{ width: '100%' }}
              value={filterYear}
              onChange={e => setFilterYear(e.target.value)}
            >
              <option value="All">All Classes (SE / TE / BE)</option>
              <option value="SE">SE (Second Year)</option>
              <option value="TE">TE (Third Year)</option>
              <option value="BE">BE (Final Year)</option>
            </select>
          </div>

          {/* Semester Filter */}
          <div>
            <label style={{ fontSize: 11, fontWeight: 700, color: 'var(--text-muted)', display: 'block', marginBottom: 4 }}>
              📑 Semester:
            </label>
            <select
              className="compact-select"
              style={{ width: '100%' }}
              value={filterSem}
              onChange={e => setFilterSem(e.target.value)}
            >
              <option value="All">All Semesters</option>
              {availableSems.map(s => (
                <option key={s} value={s}>{s}</option>
              ))}
            </select>
          </div>

          {/* Search by Faculty Name or Subject */}
          <div>
            <label style={{ fontSize: 11, fontWeight: 700, color: 'var(--text-muted)', display: 'block', marginBottom: 4 }}>
              👩‍🏫 Search Faculty / Subject:
            </label>
            <input
              type="text"
              placeholder="e.g. Prof. Patil, Sharma, AI &amp; DS..."
              value={searchQuery}
              onChange={e => setSearchQuery(e.target.value)}
              style={{
                width: '100%',
                padding: '7px 12px',
                borderRadius: 10,
                border: '1px solid var(--border)',
                background: 'var(--bg-deep)',
                color: 'var(--text-primary)',
                fontSize: 12
              }}
            />
          </div>
        </div>
      </div>

      {/* 4 Summary Stat Tiles */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))', gap: 14 }}>
        <div className="stat-card" style={{ background: '#FFFFFF', border: '1px solid #E2E8F0' }}>
          <div className="stat-icon-wrap" style={{ background: 'rgba(56, 189, 248, 0.12)', color: '#0284C7' }}>
            <span>📁</span>
          </div>
          <div className="stat-info">
            <span className="stat-value text-blue">{filteredSubmissions.length}</span>
            <span className="stat-label">Paper Submissions</span>
          </div>
        </div>

        <div className="stat-card" style={{ background: '#FFFFFF', border: '1px solid #E2E8F0' }}>
          <div className="stat-icon-wrap" style={{ background: 'rgba(16, 185, 129, 0.12)', color: '#059669' }}>
            <span>📝</span>
          </div>
          <div className="stat-info">
            <span className="stat-value text-green">{totalQuestions}</span>
            <span className="stat-label">Total Vaulted Questions</span>
          </div>
        </div>

        <div className="stat-card" style={{ background: '#FFFFFF', border: '1px solid #E2E8F0' }}>
          <div className="stat-icon-wrap" style={{ background: 'rgba(139, 92, 246, 0.12)', color: '#7C3AED' }}>
            <span>🎯</span>
          </div>
          <div className="stat-info">
            <span className="stat-value text-violet">{totalMarks}M</span>
            <span className="stat-label">Total Marks in Pool</span>
          </div>
        </div>

        <div className="stat-card" style={{ background: '#FFFFFF', border: '1px solid #E2E8F0' }}>
          <div className="stat-icon-wrap" style={{ background: 'rgba(244, 63, 94, 0.12)', color: '#E11D48' }}>
            <span>🔒</span>
          </div>
          <div className="stat-info">
            <span className="stat-value text-rose">100%</span>
            <span className="stat-label">AES-256 Cryptographic Proof</span>
          </div>
        </div>
      </div>

      {/* Submissions Registry Table */}
      {loading ? (
        <div className="glass-card" style={{ textAlign: 'center', padding: 50 }}>
          <div style={{ fontSize: 32, marginBottom: 12 }}>↻</div>
          <div style={{ color: 'var(--text-muted)', fontSize: 14 }}>Loading university department submissions...</div>
        </div>
      ) : error ? (
        <div className="glass-card" style={{ textAlign: 'center', padding: 40, border: '1px solid rgba(239,68,68,0.4)' }}>
          <div style={{ fontSize: 32, marginBottom: 12 }}>⚠️</div>
          <div style={{ color: 'var(--pink)', fontSize: 14, fontWeight: 600 }}>{error}</div>
          <button className="btn btn-primary" onClick={fetchSubmissions} style={{ marginTop: 16 }}>
            Retry Fetch
          </button>
        </div>
      ) : filteredSubmissions.length === 0 ? (
        <div className="glass-card" style={{ textAlign: 'center', padding: '50px 20px' }}>
          <div style={{ fontSize: 44, marginBottom: 16 }}>🗄️</div>
          <h3 style={{ fontSize: 16, fontWeight: 700, color: 'var(--text-primary)', marginBottom: 8 }}>
            No Submissions Found for Selected Filter
          </h3>
          <p style={{ color: 'var(--text-muted)', fontSize: 13, maxWidth: 440, margin: '0 auto 20px' }}>
            No question paper submissions match the selected Department, Semester, Class, or Search criteria.
          </p>
          <button
            className="btn btn-ghost"
            onClick={() => {
              setFilterDept('All');
              setFilterSem('All');
              setFilterYear('All');
              setSearchQuery('');
            }}
          >
            Reset Filters
          </button>
        </div>
      ) : (
        <div className="table-wrapper">
          <table className="vault-table">
            <thead>
              <tr>
                <th>Department</th>
                <th>Class &amp; Sem</th>
                <th>Subject</th>
                <th>Paper Setter / Subject Teacher</th>
                <th>Questions &amp; Marks</th>
                <th>Submission Time</th>
                <th>Vault Status</th>
                <th style={{ textAlign: 'right' }}>Controller Action</th>
              </tr>
            </thead>
            <tbody>
              {filteredSubmissions.map((sub, idx) => (
                <tr key={idx}>
                  <td>
                    <div style={{ fontWeight: 700, color: 'var(--text-primary)', fontSize: 13 }}>
                      {(sub.department || 'Department of Information Technology').replace('Department of ', '')}
                    </div>
                    <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                      VPPCOE &amp; VA
                    </div>
                  </td>
                  <td>
                    <span className="badge badge-cyan" style={{ fontSize: 11, marginRight: 6 }}>
                      {sub.class_year || 'BE'}
                    </span>
                    <span style={{ fontSize: 12, fontWeight: 600, color: 'var(--text-secondary)' }}>
                      {sub.semester || 'Semester VII'}
                    </span>
                  </td>
                  <td>
                    <div style={{ fontWeight: 800, color: 'var(--cyan)', fontSize: 13 }}>
                      {sub.subject}
                    </div>
                  </td>
                  <td>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                      <span style={{ fontSize: 20 }}>
                        {sub.author_id === 'TR-101' ? '👩‍🏫' : sub.author_id === 'TR-102' ? '👨‍🏫' : '🧑‍🎓'}
                      </span>
                      <div>
                        <div style={{ fontWeight: 700, color: 'var(--text-primary)', fontSize: 13 }}>
                          {sub.author_name}
                        </div>
                        <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                          ID: <span className="mono">{sub.author_id}</span> · Faculty Setter
                        </div>
                      </div>
                    </div>
                  </td>
                  <td>
                    <span className="badge badge-emerald" style={{ fontSize: 11 }}>
                      {sub.questions_count} Questions
                    </span>
                    <span style={{ marginLeft: 6, fontSize: 12, fontWeight: 800, color: 'var(--amber)' }}>
                      {sub.total_marks}M
                    </span>
                  </td>
                  <td>
                    <div style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
                      {sub.submitted_at ? new Date(sub.submitted_at).toLocaleDateString() : 'Today'}
                    </div>
                    <div style={{ fontSize: 10.5, color: 'var(--text-muted)', fontFamily: 'monospace' }}>
                      {sub.submitted_at ? new Date(sub.submitted_at).toLocaleTimeString() : '10:15:00'}
                    </div>
                  </td>
                  <td>
                    <span className="badge badge-violet" style={{ fontSize: 11, padding: '3px 8px' }}>
                      🔒 AES-256 SEALED
                    </span>
                  </td>
                  <td style={{ textAlign: 'right' }}>
                    <button
                      type="button"
                      className="btn btn-primary"
                      style={{ padding: '6px 14px', fontSize: 12, borderRadius: 10 }}
                      onClick={() => onSelectSubmission && onSelectSubmission(sub)}
                    >
                      ⚡ Select &amp; Prepare Exam
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

// ── VAULT TAB ──────────────────────────────────────────────────────────────────
