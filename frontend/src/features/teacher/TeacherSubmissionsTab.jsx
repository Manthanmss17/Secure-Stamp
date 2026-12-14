import React, { useState, useEffect, useCallback } from 'react';
import { api } from '../../shared/api';

export default function TeacherSubmissionsTab({ teacherUser, addLog, refreshVault, onGoToSetting }) {
  const [submissions, setSubmissions] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  const fetchSubmissions = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.getMySubmissions(teacherUser?.id || 'TR-101');
      if (res && res.submissions) {
        setSubmissions(res.submissions);
      } else {
        setSubmissions([]);
      }
    } catch (err) {
      setError(err.message || 'Failed to load submissions');
    } finally {
      setLoading(false);
    }
  }, [teacherUser]);

  useEffect(() => {
    fetchSubmissions();
  }, [fetchSubmissions]);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      {/* Top Banner */}
      <div className="glass-card" style={{ padding: '20px 24px', display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 14 }}>
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 4 }}>
            <span style={{ fontSize: 24 }}>📁</span>
            <h2 style={{ fontSize: 18, fontWeight: 800, color: 'var(--text-primary)', margin: 0 }}>
              My Confidential Vaulted Submissions
            </h2>
            <span className="badge badge-cyan" style={{ fontSize: 11 }}>
              ISOLATED FOR {teacherUser?.id || 'FACULTY'}
            </span>
          </div>
          <p style={{ fontSize: 12, color: 'var(--text-muted)', margin: 0 }}>
            Strict Faculty Isolation Active: All questions shown here were authored by <strong>{teacherUser?.name}</strong>. Other faculty members cannot view, edit, or access this repository.
          </p>
        </div>
        <div style={{ display: 'flex', gap: 10 }}>
          <button className="btn btn-ghost" onClick={fetchSubmissions} disabled={loading} style={{ fontSize: 12 }}>
            <span>↻</span> Refresh List
          </button>
          <button className="btn btn-primary" onClick={onGoToSetting} style={{ fontSize: 12 }}>
            <span>➕</span> Set New Questions
          </button>
        </div>
      </div>

      {/* Summary KPI Cards */}
      <div style={{ display: 'flex', gap: 14, flexWrap: 'wrap' }}>
        <div className="stat-card" style={{ flex: '1 1 200px' }}>
          <div className="stat-icon-wrap" style={{ borderColor: 'rgba(59,130,246,0.3)', background: 'rgba(59,130,246,0.1)' }}>
            <span>📚</span>
          </div>
          <div className="stat-info">
            <span className="stat-value text-blue">{submissions.length}</span>
            <span className="stat-label">Subject Batches</span>
          </div>
        </div>
        <div className="stat-card" style={{ flex: '1 1 200px' }}>
          <div className="stat-icon-wrap" style={{ borderColor: 'rgba(16,185,129,0.3)', background: 'rgba(16,185,129,0.1)' }}>
            <span>📝</span>
          </div>
          <div className="stat-info">
            <span className="stat-value text-green">
              {submissions.reduce((acc, s) => acc + (s.questions_count || 0), 0)}
            </span>
            <span className="stat-label">Total Questions Vaulted</span>
          </div>
        </div>
        <div className="stat-card" style={{ flex: '1 1 200px' }}>
          <div className="stat-icon-wrap" style={{ borderColor: 'rgba(139,92,246,0.3)', background: 'rgba(139,92,246,0.1)' }}>
            <span>🎯</span>
          </div>
          <div className="stat-info">
            <span className="stat-value text-violet">
              {submissions.reduce((acc, s) => acc + (s.total_marks || 0), 0)}
            </span>
            <span className="stat-label">Total Marks In Pool</span>
          </div>
        </div>
      </div>

      {/* Submissions List */}
      {loading ? (
        <div className="glass-card" style={{ textAlign: 'center', padding: 40 }}>
          <div style={{ fontSize: 32, marginBottom: 12 }}>↻</div>
          <div style={{ color: 'var(--text-muted)', fontSize: 14 }}>Querying isolated SQLite vault for your submissions...</div>
        </div>
      ) : error ? (
        <div className="glass-card" style={{ textAlign: 'center', padding: 40, border: '1px solid rgba(239,68,68,0.4)' }}>
          <div style={{ fontSize: 32, marginBottom: 12 }}>⚠️</div>
          <div style={{ color: 'var(--pink)', fontSize: 14, fontWeight: 600 }}>{error}</div>
          <button className="btn btn-primary" onClick={fetchSubmissions} style={{ marginTop: 16 }}>
            Retry Fetch
          </button>
        </div>
      ) : submissions.length === 0 ? (
        <div className="glass-card" style={{ textAlign: 'center', padding: '50px 20px' }}>
          <div style={{ fontSize: 44, marginBottom: 16 }}>🗄️</div>
          <h3 style={{ fontSize: 16, fontWeight: 700, color: 'var(--text-primary)', marginBottom: 8 }}>
            No Question Papers Vaulted Yet
          </h3>
          <p style={{ color: 'var(--text-muted)', fontSize: 13, maxWidth: 440, margin: '0 auto 20px' }}>
            You haven't submitted any question papers to the Zero-Knowledge Vault under faculty ID <strong>{teacherUser?.id}</strong>.
          </p>
          <button className="btn btn-primary" onClick={onGoToSetting}>
            <span>📝</span> Open Question Setting Portal
          </button>
        </div>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          {submissions.map((sub, idx) => (
            <div key={idx} className="glass-card" style={{ padding: '20px 24px', display: 'flex', flexDirection: 'column', gap: 14 }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: 10 }}>
                <div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                    <h3 style={{ fontSize: 17, fontWeight: 800, color: 'var(--text-primary)', margin: 0 }}>
                      {sub.subject}
                    </h3>
                    <span className="badge badge-cyan" style={{ fontSize: 10 }}>
                      {sub.questions_count} Questions
                    </span>
                    <span className="badge badge-emerald" style={{ fontSize: 10 }}>
                      {sub.total_marks} Marks
                    </span>
                  </div>
                  <div style={{ fontSize: 12, color: 'var(--text-muted)', marginTop: 4 }}>
                    Vaulted on: {sub.submitted_at ? new Date(sub.submitted_at).toLocaleString() : 'Recently'} · Department: {sub.department || teacherUser?.dept}
                    {(sub.class_year || sub.semester) && (
                      <span style={{ marginLeft: 8, color: '#1E40AF', fontWeight: 700 }}>
                        · Class: {sub.class_year || 'BE'} ({sub.semester || 'Semester VII'})
                      </span>
                    )}
                  </div>
                </div>

                <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                  <span className="badge badge-violet" style={{ fontSize: 11, padding: '4px 10px' }}>
                    🔒 AES-256-GCM + RSA-OAEP
                  </span>
                  <span className="badge badge-online" style={{ fontSize: 11, padding: '4px 10px' }}>
                    VAULT LOCKED
                  </span>
                </div>
              </div>

              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', padding: '10px 14px', background: 'var(--bg-glass)', borderRadius: 10, fontSize: 12, color: 'var(--text-secondary)' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                  <span>🛡️</span>
                  <span>
                    Zero-Knowledge Isolation: Paper ID tagged with <strong>{sub.author_id}</strong> ({sub.author_name}). Other teachers cannot access or preview this paper.
                  </span>
                </div>
                <span style={{ color: 'var(--emerald)', fontWeight: 700 }}>
                  ✓ VERIFIED & STORED
                </span>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
