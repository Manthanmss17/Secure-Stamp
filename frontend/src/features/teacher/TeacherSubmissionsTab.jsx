import React, { useState, useEffect, useCallback } from 'react';
import { BookOpen, CheckCircle2, FileText, FolderLock, Inbox, Lock, Plus, RefreshCw, ShieldCheck, Target } from 'lucide-react';
import { api } from '../../shared/api';
import { ApiErrorAlert } from '../../shared/ui/FeedbackUi';
import { normalizeThrownError } from '../../shared/api/errorMapper';

export default function TeacherSubmissionsTab({ teacherUser, onGoToSetting }) {
  const [submissions, setSubmissions] = useState([]);
  const [loading, setLoading] = useState(true);
  const [errorObj, setErrorObj] = useState(null);

  const fetchSubmissions = useCallback(async () => {
    setLoading(true);
    setErrorObj(null);
    try {
      const res = await api.getMySubmissions(teacherUser?.id || 'TR-101');
      if (res && res.submissions) {
        setSubmissions(res.submissions);
      } else {
        setSubmissions([]);
      }
    } catch (err) {
      setErrorObj(normalizeThrownError(err));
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
      <div className="glass-card docket-double-rule" style={{ padding: '18px 22px', display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 14 }}>
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 4, flexWrap: 'wrap' }}>
            <FolderLock size={20} strokeWidth={1.75} style={{ color: 'var(--ink)' }} aria-hidden="true" />
            <h2 style={{ fontSize: 19, fontWeight: 700, color: 'var(--ink)', fontFamily: 'var(--font-display)', margin: 0 }}>
              My Confidential Vaulted Submissions
            </h2>
            <span className="badge badge-cyan docket-mono" style={{ fontSize: 10.5 }}>
              ISOLATED FOR {teacherUser?.id || 'FACULTY'}
            </span>
          </div>
          <p style={{ fontSize: 12.5, color: 'var(--muted)', margin: 0 }}>
            Strict Faculty Isolation Active: All questions shown here were authored by <strong>{teacherUser?.name}</strong>. Other faculty members cannot view, edit, or access this repository.
          </p>
        </div>
        <div style={{ display: 'flex', gap: 8 }}>
          <button className="btn btn-ghost" onClick={fetchSubmissions} disabled={loading} style={{ fontSize: 12 }}>
            <RefreshCw size={14} strokeWidth={1.75} className={loading ? 'animate-spin' : ''} aria-hidden="true" />
            <span>Refresh List</span>
          </button>
          <button className="btn btn-primary" onClick={onGoToSetting} style={{ fontSize: 12 }}>
            <Plus size={14} strokeWidth={1.75} aria-hidden="true" />
            <span>Set New Questions</span>
          </button>
        </div>
      </div>

      {/* Summary KPI Cards */}
      <div style={{ display: 'flex', gap: 14, flexWrap: 'wrap' }}>
        <div className="stat-card" style={{ flex: '1 1 200px' }}>
          <div className="stat-icon-wrap" style={{ borderColor: 'var(--rule)', background: 'var(--bento-lavender)', color: 'var(--ink)' }}>
            <BookOpen size={18} strokeWidth={1.75} aria-hidden="true" />
          </div>
          <div className="stat-info">
            <span className="stat-value text-blue">{submissions.length}</span>
            <span className="stat-label">Subject Batches</span>
          </div>
        </div>
        <div className="stat-card" style={{ flex: '1 1 200px' }}>
          <div className="stat-icon-wrap" style={{ borderColor: 'var(--success)', background: 'var(--success-tint)', color: 'var(--success)' }}>
            <FileText size={18} strokeWidth={1.75} aria-hidden="true" />
          </div>
          <div className="stat-info">
            <span className="stat-value text-green">
              {submissions.reduce((acc, s) => acc + (s.questions_count || 0), 0)}
            </span>
            <span className="stat-label">Total Questions Vaulted</span>
          </div>
        </div>
        <div className="stat-card" style={{ flex: '1 1 200px' }}>
          <div className="stat-icon-wrap" style={{ borderColor: 'var(--rule)', background: 'var(--warning-tint)', color: 'var(--warning)' }}>
            <Target size={18} strokeWidth={1.75} aria-hidden="true" />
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
          <RefreshCw size={28} strokeWidth={1.75} className="animate-spin" style={{ marginBottom: 12, color: 'var(--rosette)' }} aria-hidden="true" />
          <div style={{ color: 'var(--muted)', fontSize: 14 }}>Querying isolated vault for your submissions...</div>
        </div>
      ) : errorObj ? (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
          <ApiErrorAlert error={errorObj} />
          <div>
            <button className="btn btn-primary" onClick={fetchSubmissions}>
              Retry Fetch
            </button>
          </div>
        </div>
      ) : submissions.length === 0 ? (
        <div className="glass-card" style={{ textAlign: 'center', padding: '44px 20px' }}>
          <Inbox size={32} strokeWidth={1.75} style={{ marginBottom: 12, color: 'var(--muted)' }} aria-hidden="true" />
          <h3 style={{ fontSize: 17, fontWeight: 700, fontFamily: 'var(--font-display)', color: 'var(--ink)', marginBottom: 8 }}>
            No Question Papers Vaulted Yet
          </h3>
          <p style={{ color: 'var(--muted)', fontSize: 13, maxWidth: 440, margin: '0 auto 20px' }}>
            You haven't submitted any question papers to the Zero-Knowledge Vault under faculty ID <strong className="docket-mono">{teacherUser?.id}</strong>.
          </p>
          <button className="btn btn-primary" onClick={onGoToSetting}>
            <FileText size={16} strokeWidth={1.75} aria-hidden="true" />
            <span>Open Question Setting Portal</span>
          </button>
        </div>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          {submissions.map((sub, idx) => (
            <div key={idx} className="glass-card" style={{ padding: '18px 22px', display: 'flex', flexDirection: 'column', gap: 12 }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: 10 }}>
                <div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                    <h3 style={{ fontSize: 17, fontWeight: 700, fontFamily: 'var(--font-display)', color: 'var(--ink)', margin: 0 }}>
                      {sub.subject}
                    </h3>
                    <span className="badge badge-cyan docket-mono" style={{ fontSize: 10 }}>
                      {sub.questions_count} Questions
                    </span>
                    <span className="badge badge-emerald docket-mono" style={{ fontSize: 10 }}>
                      {sub.total_marks} Marks
                    </span>
                  </div>
                  <div style={{ fontSize: 12, color: 'var(--muted)', marginTop: 4 }}>
                    Vaulted on: {sub.submitted_at ? new Date(sub.submitted_at).toLocaleString() : 'Recently'} · Department: {sub.department || teacherUser?.dept}
                    {(sub.class_year || sub.semester) && (
                      <span style={{ marginLeft: 8, color: 'var(--rosette)', fontWeight: 700 }}>
                        · Class: {sub.class_year || 'BE'} ({sub.semester || 'Semester VII'})
                      </span>
                    )}
                  </div>
                </div>

                <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <span className="badge badge-violet docket-mono" style={{ fontSize: 10.5, padding: '4px 9px' }}>
                    <Lock size={12} strokeWidth={1.75} aria-hidden="true" />
                    <span>ML-KEM-768 + AES-256-GCM</span>
                  </span>
                  <span className="badge badge-online docket-mono" style={{ fontSize: 10.5, padding: '4px 9px' }}>
                    VAULT LOCKED
                  </span>
                </div>
              </div>

              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', padding: '9px 12px', background: 'var(--paper-elevated)', border: '1px solid var(--rule)', borderRadius: 4, fontSize: 12, color: 'var(--ink)', gap: 10, flexWrap: 'wrap' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 7 }}>
                  <ShieldCheck size={15} strokeWidth={1.75} style={{ color: 'var(--rosette)', flexShrink: 0 }} aria-hidden="true" />
                  <span>
                    Zero-Knowledge Isolation: Paper ID tagged with <strong className="docket-mono">{sub.author_id}</strong> ({sub.author_name}). Other teachers cannot access or preview this paper.
                  </span>
                </div>
                <span className="docket-mono" style={{ color: 'var(--success)', fontWeight: 500, fontSize: 11, display: 'inline-flex', alignItems: 'center', gap: 5 }}>
                  <CheckCircle2 size={13} strokeWidth={1.75} aria-hidden="true" />
                  <span>VERIFIED &amp; STORED</span>
                </span>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
