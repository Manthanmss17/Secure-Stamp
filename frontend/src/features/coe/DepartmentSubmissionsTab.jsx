import React, { useState, useEffect, useCallback, useMemo } from 'react';
import { AlertTriangle, FileCheck2, Inbox, Lock, RefreshCw, Search, Zap } from 'lucide-react';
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
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      {/* Cascading Filter Bar */}
      <div className="glass-card" style={{ padding: '14px 18px' }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 12, flexWrap: 'wrap', gap: 10, borderBottom: '1px solid var(--rule)', paddingBottom: 10 }}>
          <div style={{ fontSize: 13.5, fontWeight: 700, color: 'var(--ink)', fontFamily: 'var(--font-display)', display: 'inline-flex', alignItems: 'center', gap: 7 }}>
            <Search size={15} strokeWidth={1.75} aria-hidden="true" />
            <span>Filter Submissions by Academic Hierarchy</span>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
            <span className="docket-mono" style={{ fontSize: 11.5, color: 'var(--rosette)', fontWeight: 500 }}>
              Showing {filteredSubmissions.length} of {submissions.length} Paper Submissions
            </span>
            <button
              type="button"
              className="btn btn-ghost"
              onClick={fetchSubmissions}
              disabled={loading}
              style={{ fontSize: 11.5, padding: '5px 10px' }}
            >
              <RefreshCw size={13} strokeWidth={1.75} className={loading ? 'animate-spin' : ''} aria-hidden="true" />
              <span>Refresh Submissions</span>
            </button>
          </div>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(145px, 1fr))', gap: 10 }}>
          {/* Department Filter */}
          <div>
            <label style={{ fontSize: 11, fontWeight: 700, color: 'var(--muted)', display: 'block', marginBottom: 4 }}>
              Department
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
            <label style={{ fontSize: 11, fontWeight: 700, color: 'var(--muted)', display: 'block', marginBottom: 4 }}>
              Class / Year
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
            <label style={{ fontSize: 11, fontWeight: 700, color: 'var(--muted)', display: 'block', marginBottom: 4 }}>
              Semester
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
            <label style={{ fontSize: 11, fontWeight: 700, color: 'var(--muted)', display: 'block', marginBottom: 4 }}>
              Search Faculty / Subject
            </label>
            <input
              type="text"
              className="inp"
              placeholder="e.g. Prof. Patil, AI & DS..."
              value={searchQuery}
              onChange={e => setSearchQuery(e.target.value)}
              style={{
                width: '100%',
                padding: '6px 10px',
                borderRadius: 4,
                fontSize: 12,
              }}
            />
          </div>
        </div>
      </div>

      {/* Submissions Registry Table (6 columns, 1280×720 fit) */}
      {loading ? (
        <div className="glass-card" style={{ textAlign: 'center', padding: 44 }}>
          <RefreshCw size={26} strokeWidth={1.75} className="animate-spin" style={{ marginBottom: 10, color: 'var(--rosette)' }} aria-hidden="true" />
          <div style={{ color: 'var(--muted)', fontSize: 13.5 }}>Loading university department submissions...</div>
        </div>
      ) : error ? (
        <div className="glass-card" style={{ textAlign: 'center', padding: 36, border: '1.5px solid var(--stamp)', background: 'var(--stamp-tint)' }}>
          <AlertTriangle size={28} strokeWidth={1.75} style={{ marginBottom: 10, color: 'var(--stamp)' }} aria-hidden="true" />
          <div style={{ color: 'var(--stamp)', fontSize: 14, fontWeight: 700 }}>{error}</div>
          <button className="btn btn-primary" onClick={fetchSubmissions} style={{ marginTop: 14 }}>
            Retry Fetch
          </button>
        </div>
      ) : filteredSubmissions.length === 0 ? (
        <div className="glass-card" style={{ textAlign: 'center', padding: '44px 20px' }}>
          <Inbox size={32} strokeWidth={1.75} style={{ marginBottom: 12, color: 'var(--muted)' }} aria-hidden="true" />
          <h3 style={{ fontSize: 16, fontWeight: 700, color: 'var(--ink)', fontFamily: 'var(--font-display)', marginBottom: 6 }}>
            No Submissions Found for Selected Filter
          </h3>
          <p style={{ color: 'var(--muted)', fontSize: 13, maxWidth: 440, margin: '0 auto 18px' }}>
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
                <th>Department &amp; Class</th>
                <th>Subject</th>
                <th>Faculty Setter</th>
                <th>Pool</th>
                <th>Vault &amp; Timestamp</th>
                <th style={{ textAlign: 'right' }}>Action</th>
              </tr>
            </thead>
            <tbody>
              {filteredSubmissions.map((sub, idx) => (
                <tr key={idx}>
                  <td>
                    <div style={{ fontWeight: 700, color: 'var(--ink)', fontSize: 12.5 }}>
                      {(sub.department || 'Department of Information Technology').replace('Department of ', '')}
                    </div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 5, marginTop: 3, flexWrap: 'wrap' }}>
                      <span className="badge badge-cyan docket-mono" style={{ fontSize: 10, padding: '1px 5px' }}>
                        {sub.class_year || 'BE'}
                      </span>
                      <span style={{ fontSize: 11, color: 'var(--muted)' }}>
                        {sub.semester || 'Semester VII'}
                      </span>
                    </div>
                  </td>
                  <td>
                    <div style={{ fontWeight: 700, color: 'var(--rosette)', fontSize: 13 }}>
                      {sub.subject}
                    </div>
                  </td>
                  <td>
                    <div style={{ fontWeight: 700, color: 'var(--ink)', fontSize: 12.5 }}>
                      {sub.author_name}
                    </div>
                    <div className="docket-mono" style={{ fontSize: 10.5, color: 'var(--muted)' }}>
                      {sub.author_id}
                    </div>
                  </td>
                  <td>
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 3, alignItems: 'flex-start' }}>
                      <span className="badge badge-emerald docket-mono" style={{ fontSize: 10, padding: '1px 6px' }}>
                        {sub.questions_count} Qs
                      </span>
                      <span className="docket-mono" style={{ fontSize: 11, fontWeight: 500, color: 'var(--warning)' }}>
                        {sub.total_marks}M Total
                      </span>
                    </div>
                  </td>
                  <td>
                    <span className="badge badge-violet docket-mono" style={{ fontSize: 9.5, padding: '2px 6px', marginBottom: 3 }}>
                      <Lock size={11} strokeWidth={1.75} aria-hidden="true" />
                      <span>AES-256 SEALED</span>
                    </span>
                    <div className="docket-mono" style={{ fontSize: 10, color: 'var(--muted)' }}>
                      {sub.submitted_at ? `${new Date(sub.submitted_at).toLocaleDateString()} · ${new Date(sub.submitted_at).toLocaleTimeString()}` : 'Recent'}
                    </div>
                  </td>
                  <td style={{ textAlign: 'right' }}>
                    <button
                      type="button"
                      className="btn btn-primary"
                      style={{ padding: '6px 11px', fontSize: 11.5, borderRadius: 4, background: 'var(--release-gradient)' }}
                      onClick={() => onSelectSubmission && onSelectSubmission(sub)}
                    >
                      <Zap size={13} strokeWidth={1.75} aria-hidden="true" />
                      <span>Select &amp; Prepare</span>
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <div className="docket-mono" style={{ fontSize: 10.5, color: 'var(--muted)', display: 'flex', alignItems: 'center', gap: 6 }}>
        <FileCheck2 size={13} strokeWidth={1.75} aria-hidden="true" />
        <span>Filtered Pool Summary: {totalQuestions} vaulted questions · {totalMarks} marks total · 100% AES-256-GCM sealed</span>
      </div>
    </div>
  );
}

// ── VAULT TAB ──────────────────────────────────────────────────────────────────
