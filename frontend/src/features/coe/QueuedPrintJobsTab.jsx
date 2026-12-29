import React, { useState, useEffect, useCallback, useMemo } from 'react';
import { AlertTriangle, BookOpen, CheckCircle2, ClipboardList, Clock, Eye, Inbox, Lock, Plus, Printer, RefreshCw, ShieldAlert, ShieldCheck, X } from 'lucide-react';
import toast from 'react-hot-toast';
import { api } from '../../shared/api';
import { useTestPaperPreview, TestPaperPreviewModal } from '../../shared/ui/PaperPreviewHelpers';

export default function QueuedPrintJobsTab({ serverOnline, addLog, onGoToEdge }) {
  const [jobs, setJobs] = useState([]);
  const [operators, setOperators] = useState([]);
  const [loading, setLoading] = useState(true);
  const [errorMsg, setErrorMsg] = useState('');
  const [adminPassword, setAdminPassword] = useState('');
  const [filterMode, setFilterMode] = useState('all'); // all | pending | unassigned | completed
  const [searchQuery, setSearchQuery] = useState('');
  const [busyJobId, setBusyJobId] = useState('');
  const [reassignDraft, setReassignDraft] = useState({});

  const {
    previewStatus,
    previewJobId,
    previewPdfUrl,
    previewLoading,
    refreshPreviewStatus,
    openTestPaperPreview,
    closeTestPaperPreview,
  } = useTestPaperPreview(serverOnline, adminPassword, addLog);

  const loadQueueData = useCallback(async () => {
    if (!serverOnline) return;
    setLoading(true);
    setErrorMsg('');
    try {
      const [jobsRes, opsRes] = await Promise.all([
        api.listAllPrintJobs(adminPassword),
        api.listOperators(adminPassword),
      ]);
      setJobs(jobsRes.jobs || []);
      setOperators(opsRes.operators || []);
      refreshPreviewStatus();
    } catch (err) {
      setErrorMsg(err.message || 'Failed to load queued print jobs');
    } finally {
      setLoading(false);
    }
  }, [serverOnline, adminPassword, refreshPreviewStatus]);

  useEffect(() => {
    loadQueueData();
  }, [loadQueueData]);

  const handleUnassign = async (job) => {
    setBusyJobId(job.job_id);
    setErrorMsg('');
    try {
      const res = await api.unassignPrintJob(job.job_id, adminPassword);
      const updated = res.job;
      setJobs(prev => prev.map(j => (j.job_id === job.job_id ? updated : j)));
      toast.success(`Unassigned ${job.job_id} from @${job.assigned_operator}`);
      addLog('PROVISION', `COE unassigned print job ${job.job_id} (was assigned to @${job.assigned_operator})`);
    } catch (err) {
      setErrorMsg(err.message || 'Failed to unassign print job');
      toast.error(err.message || 'Failed to unassign print job');
    } finally {
      setBusyJobId('');
    }
  };

  const handleAssign = async (jobId) => {
    const targetOp = (reassignDraft[jobId] || '').trim();
    if (!targetOp) {
      toast.error('Select a Print Operator first');
      return;
    }
    setBusyJobId(jobId);
    setErrorMsg('');
    try {
      const res = await api.assignPrintJob(jobId, targetOp, adminPassword);
      const updated = res.job;
      setJobs(prev => prev.map(j => (j.job_id === jobId ? updated : j)));
      setReassignDraft(prev => ({ ...prev, [jobId]: '' }));
      toast.success(`Assigned ${jobId} to @${targetOp}`);
      addLog('PROVISION', `COE assigned print job ${jobId} to @${targetOp}`);
    } catch (err) {
      setErrorMsg(err.message || 'Failed to assign print job');
      toast.error(err.message || 'Failed to assign print job');
    } finally {
      setBusyJobId('');
    }
  };

  const operatorMap = useMemo(() => {
    const map = {};
    operators.forEach(o => {
      map[o.username] = o;
    });
    return map;
  }, [operators]);

  const counts = useMemo(() => ({
    all: jobs.length,
    pending: jobs.filter(j => j.status === 'pending').length,
    unassigned: jobs.filter(j => j.status === 'pending' && !j.assigned_operator).length,
    completed: jobs.filter(j => j.status === 'completed').length,
  }), [jobs]);

  const filteredJobs = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return jobs.filter(j => {
      if (filterMode === 'pending' && j.status !== 'pending') return false;
      if (filterMode === 'unassigned' && (j.status !== 'pending' || Boolean(j.assigned_operator))) return false;
      if (filterMode === 'completed' && j.status !== 'completed') return false;
      if (!q) return true;
      return (
        String(j.job_id || '').toLowerCase().includes(q) ||
        String(j.exam_title || '').toLowerCase().includes(q) ||
        String(j.assigned_operator || '').toLowerCase().includes(q) ||
        (j.topics || []).some(t => String(t).toLowerCase().includes(q))
      );
    });
  }, [jobs, filterMode, searchQuery]);

  const activeOps = useMemo(() => operators.filter(o => o.active), [operators]);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      <TestPaperPreviewModal
        jobId={previewJobId}
        pdfUrl={previewPdfUrl}
        onClose={closeTestPaperPreview}
      />
      {/* Header Controls Card */}
      <div style={{ background: '#FFFFFF', borderRadius: 6, border: '1px solid var(--rule)', padding: '16px 20px', display: 'flex', flexDirection: 'column', gap: 12 }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 12 }}>
          <div>
            <h3 style={{ margin: 0, fontSize: 17, fontWeight: 700, fontFamily: 'var(--font-display)', color: 'var(--ink)', display: 'inline-flex', alignItems: 'center', gap: 7 }}>
              <ClipboardList size={17} strokeWidth={1.75} aria-hidden="true" />
              <span>Queued Exam Papers &amp; Print Operator Assignments</span>
            </h3>
            <p style={{ margin: '3px 0 0', fontSize: 12.5, color: 'var(--muted)' }}>
              Inspect all queued papers, see which Print Operator holds each job, and unassign or reassign pending jobs at any time.
            </p>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
              <span style={{ fontSize: 12, fontWeight: 700, color: 'var(--muted)' }}>Admin Key:</span>
              <input
                type="password"
                className="inp"
                style={{ width: 92, padding: '6px 10px', fontSize: 12, textAlign: 'center', borderRadius: 4 }}
                value={adminPassword}
                onChange={e => setAdminPassword(e.target.value)}
              />
            </div>
            <button
              type="button"
              className="btn btn-ghost"
              style={{ fontSize: 12, padding: '6px 12px', borderRadius: 4 }}
              onClick={loadQueueData}
              disabled={loading || !serverOnline}
            >
              <RefreshCw size={13} strokeWidth={1.75} className={loading ? 'animate-spin' : ''} aria-hidden="true" />
              <span>{loading ? 'Refreshing...' : 'Refresh Queue'}</span>
            </button>
            {onGoToEdge && (
              <button
                type="button"
                className="btn btn-primary"
                style={{ fontSize: 12, padding: '6px 12px', borderRadius: 4, background: 'var(--release-gradient)', color: '#FFFFFF', fontWeight: 700 }}
                onClick={onGoToEdge}
              >
                <Plus size={14} strokeWidth={1.75} aria-hidden="true" />
                <span>Queue New Paper</span>
              </button>
            )}
          </div>
        </div>

        {/* Summary Filter Pills + Search */}
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10, paddingTop: 10, borderTop: '1px solid var(--rule)' }}>
          <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
            {[
              { id: 'all', label: `All (${counts.all})` },
              { id: 'pending', label: `Pending (${counts.pending})` },
              { id: 'unassigned', label: `Unassigned (${counts.unassigned})` },
              { id: 'completed', label: `Completed (${counts.completed})` },
            ].map(tab => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setFilterMode(tab.id)}
                style={{
                  padding: '5px 11px',
                  borderRadius: 4,
                  fontSize: 12,
                  fontWeight: 700,
                  cursor: 'pointer',
                  border: filterMode === tab.id ? '1.5px solid var(--ink)' : '1px solid var(--rule)',
                  background: filterMode === tab.id ? 'var(--ink)' : '#FFFFFF',
                  color: filterMode === tab.id ? '#FFFFFF' : 'var(--muted)',
                }}
              >
                {tab.label}
              </button>
            ))}
          </div>
          <input
            type="text"
            className="inp"
            style={{ minWidth: 230, fontSize: 12, padding: '6px 10px', borderRadius: 4 }}
            value={searchQuery}
            onChange={e => setSearchQuery(e.target.value)}
            placeholder="Filter by Job ID, exam title, or @operator..."
          />
        </div>
      </div>

      {errorMsg && (
        <div style={{ padding: '12px 16px', background: 'var(--stamp-tint)', border: '1px solid var(--stamp)', borderRadius: 4, color: 'var(--stamp)', fontSize: 13, fontWeight: 700, display: 'flex', alignItems: 'center', gap: 8 }}>
          <AlertTriangle size={15} strokeWidth={1.75} aria-hidden="true" />
          <span>{errorMsg}</span>
        </div>
      )}

      {loading && jobs.length === 0 ? (
        <div style={{ background: '#FFFFFF', borderRadius: 6, border: '1px solid var(--rule)', padding: 36, textAlign: 'center', color: 'var(--muted)', fontSize: 14 }}>
          Loading queued print jobs...
        </div>
      ) : filteredJobs.length === 0 ? (
        <div style={{ background: '#FFFFFF', borderRadius: 6, border: '1px dashed var(--field-border)', padding: 40, textAlign: 'center', color: 'var(--muted)' }}>
          <Inbox size={32} strokeWidth={1.75} style={{ marginBottom: 8 }} aria-hidden="true" />
          <div style={{ fontSize: 16, fontWeight: 700, fontFamily: 'var(--font-display)', color: 'var(--ink)' }}>No Matching Print Jobs</div>
          <div style={{ fontSize: 12.5, marginTop: 4 }}>
            Queue an exam paper from the Edge Print Node tab or change the filter above.
          </div>
        </div>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          {filteredJobs.map(job => {
            const quota = job.difficulty_quota || { easy: 0, medium: 0, hard: 0 };
            const isCompleted = job.status === 'completed';
            const assignedOp = job.assigned_operator || '';
            const opInfo = assignedOp ? operatorMap[assignedOp] : null;
            const isBusy = busyJobId === job.job_id;

            return (
              <div
                key={job.job_id}
                style={{
                  background: '#FFFFFF',
                  borderRadius: 6,
                  border: `1.5px solid ${!assignedOp && !isCompleted ? 'var(--warning)' : 'var(--rule)'}`,
                  padding: '16px 20px',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 12
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: 12 }}>
                  <div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                      <span className="docket-mono" style={{ fontSize: 11.5, fontWeight: 500, color: 'var(--rosette)' }}>{job.job_id}</span>
                      <span className="docket-mono" style={{
                        background: isCompleted ? 'var(--success-tint)' : 'var(--warning-tint)',
                        color: isCompleted ? 'var(--success)' : 'var(--warning)',
                        border: `1px solid ${isCompleted ? 'var(--success)' : 'var(--warning)'}`,
                        padding: '1px 7px',
                        borderRadius: 4,
                        fontSize: 10,
                        fontWeight: 500,
                        textTransform: 'uppercase'
                      }}>
                        {job.status}
                      </span>
                      <span className="docket-mono" style={{
                        display: 'inline-flex',
                        alignItems: 'center',
                        gap: 4,
                        background: job.signature_valid === false ? 'var(--stamp-tint)' : 'var(--success-tint)',
                        color: job.signature_valid === false ? 'var(--stamp)' : 'var(--success)',
                        border: `1px solid ${job.signature_valid === false ? 'var(--stamp)' : 'var(--success)'}`,
                        padding: '1px 7px',
                        borderRadius: 4,
                        fontSize: 10,
                        fontWeight: 500
                      }}>
                        {job.signature_valid === false ? <ShieldAlert size={11} strokeWidth={1.75} aria-hidden="true" /> : <ShieldCheck size={11} strokeWidth={1.75} aria-hidden="true" />}
                        <span>{job.signature_valid === false ? 'HMAC Mismatch' : 'HMAC Signed'}</span>
                      </span>
                    </div>
                    <h4 style={{ margin: '5px 0 2px', fontSize: 16, fontWeight: 700, fontFamily: 'var(--font-display)', color: 'var(--ink)' }}>
                      {job.exam_title}
                    </h4>
                    <div className="docket-mono" style={{ fontSize: 11, color: 'var(--muted)', display: 'flex', flexWrap: 'wrap', gap: 10 }}>
                      <span>Created: {job.created_at ? new Date(job.created_at).toLocaleString() : 'N/A'}</span>
                      {job.not_before && <span>· Valid from: {new Date(job.not_before).toLocaleString()}</span>}
                      {job.exp && <span>· Expires: {new Date(job.exp).toLocaleString()}</span>}
                      {job.completed_at ? <span>· Completed: {new Date(job.completed_at).toLocaleString()}</span> : null}
                    </div>
                    <div className="docket-mono" style={{ marginTop: 6, display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap', fontSize: 10.5, fontWeight: 500 }}>
                      <span style={{ padding: '2px 7px', borderRadius: 4, background: 'var(--success-tint)', color: 'var(--success)', border: '1px solid var(--success)' }}>Signed</span>
                      <span style={{ color: 'var(--muted)' }}>→</span>
                      <span style={{ padding: '2px 7px', borderRadius: 4, background: assignedOp ? 'var(--bento-lavender)' : 'var(--warning-tint)', color: assignedOp ? 'var(--ink)' : 'var(--warning)', border: `1px solid ${assignedOp ? 'var(--rule)' : 'var(--warning)'}` }}>
                        {assignedOp ? 'Assigned' : 'Pending Assignment'}
                      </span>
                      <span style={{ color: 'var(--muted)' }}>→</span>
                      <span style={{ padding: '2px 7px', borderRadius: 4, background: isCompleted ? 'var(--success-tint)' : 'var(--paper-elevated)', color: isCompleted ? 'var(--success)' : 'var(--muted)', border: `1px solid ${isCompleted ? 'var(--success)' : 'var(--rule)'}` }}>
                        {isCompleted ? 'Completed' : (String(job.status || '').toUpperCase() || 'QUEUED')}
                      </span>
                      {job.exp && Date.now() > new Date(job.exp).getTime() && !isCompleted && (
                        <span style={{ padding: '2px 7px', borderRadius: 4, background: 'var(--stamp-tint)', color: 'var(--stamp)', border: '1px solid var(--stamp)', display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                          <Clock size={11} strokeWidth={1.75} aria-hidden="true" />
                          <span>Window Expired</span>
                        </span>
                      )}
                    </div>
                  </div>

                  {/* Assigned Operator Badge & Copies */}
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                    <span className="docket-mono" style={{
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: 5,
                      background: assignedOp ? 'var(--bento-lavender)' : 'var(--warning-tint)',
                      color: assignedOp ? 'var(--ink)' : 'var(--warning)',
                      border: `1px solid ${assignedOp ? 'var(--ink)' : 'var(--warning)'}`,
                      padding: '4px 10px',
                      borderRadius: 4,
                      fontSize: 11,
                      fontWeight: 500
                    }}>
                      {assignedOp ? <Printer size={12} strokeWidth={1.75} aria-hidden="true" /> : <AlertTriangle size={12} strokeWidth={1.75} aria-hidden="true" />}
                      <span>
                        {assignedOp
                          ? `Assigned to: @${assignedOp}${opInfo?.full_name ? ` (${opInfo.full_name})` : ''}`
                          : 'Unassigned (Held in COE Queue)'}
                      </span>
                    </span>
                    <span className="docket-mono" style={{
                      background: 'var(--paper-elevated)',
                      border: '1px solid var(--rule)',
                      color: 'var(--ink)',
                      padding: '4px 9px',
                      borderRadius: 4,
                      fontSize: 11,
                      fontWeight: 500
                    }}>
                      {job.copies} {job.copies === 1 ? 'Copy' : 'Copies'}
                    </span>
                  </div>
                </div>

                {/* Topics + Quota + Operator Note */}
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, alignItems: 'center', fontSize: 12 }}>
                  {(job.topics || []).map((t, idx) => (
                    <span key={idx} style={{ background: 'var(--paper-elevated)', border: '1px solid var(--rule)', color: 'var(--ink)', padding: '2px 8px', borderRadius: 4, fontWeight: 700, display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                      <BookOpen size={12} strokeWidth={1.75} aria-hidden="true" />
                      <span>{t}</span>
                    </span>
                  ))}
                  <span className="docket-mono" style={{ background: 'var(--paper-elevated)', border: '1px solid var(--rule)', color: 'var(--ink)', padding: '2px 8px', borderRadius: 4, fontWeight: 500, fontSize: 11 }}>
                    {job.total_questions} Qs (E:{quota.easy ?? 0} / M:{quota.medium ?? 0} / H:{quota.hard ?? 0})
                  </span>
                  {job.operator_note && (
                    <span style={{ background: 'var(--warning-tint)', border: '1px solid var(--warning)', color: 'var(--warning)', padding: '2px 8px', borderRadius: 4, fontWeight: 600 }}>
                      Note: {job.operator_note}
                    </span>
                  )}
                </div>

                {/* Unassign / Reassign Actions for Pending Jobs */}
                {!isCompleted ? (
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10, paddingTop: 10, borderTop: '1px solid var(--rule)' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                      <select
                        className="inp"
                        style={{ fontSize: 12, padding: '6px 10px', borderRadius: 4 }}
                        value={reassignDraft[job.job_id] || ''}
                        onChange={e => setReassignDraft(prev => ({ ...prev, [job.job_id]: e.target.value }))}
                        disabled={isBusy}
                      >
                        <option value="">-- {assignedOp ? 'Reassign to another operator' : 'Assign to operator'} --</option>
                        {activeOps.map(op => (
                          <option key={op.username} value={op.username}>
                            @{op.username} ({op.full_name || op.username})
                          </option>
                        ))}
                      </select>
                      <button
                        type="button"
                        className="btn btn-primary"
                        style={{
                          fontSize: 12,
                          padding: '6px 12px',
                          borderRadius: 4,
                          fontWeight: 700,
                          background: !(reassignDraft[job.job_id] || '').trim() || isBusy ? 'var(--rule)' : 'var(--release-gradient)',
                          color: '#FFFFFF',
                        }}
                        disabled={!(reassignDraft[job.job_id] || '').trim() || isBusy}
                        onClick={() => handleAssign(job.job_id)}
                      >
                        {assignedOp ? 'Reassign' : 'Assign Operator'}
                      </button>
                    </div>

                    {assignedOp && (
                      <button
                        type="button"
                        className="btn btn-ghost"
                        style={{
                          fontSize: 12,
                          fontWeight: 700,
                          color: 'var(--stamp)',
                          background: 'var(--stamp-tint)',
                          border: '1px solid var(--stamp)',
                          padding: '6px 12px',
                          borderRadius: 4,
                        }}
                        disabled={isBusy}
                        onClick={() => handleUnassign(job)}
                      >
                        <X size={13} strokeWidth={1.75} aria-hidden="true" />
                        <span>{isBusy ? 'Updating...' : `Unassign from @${assignedOp}`}</span>
                      </button>
                    )}
                  </div>
                ) : (
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10, paddingTop: 8, borderTop: '1px solid var(--rule)' }}>
                    <div style={{ fontSize: 11.5, color: 'var(--success)', fontWeight: 700, display: 'inline-flex', alignItems: 'center', gap: 5 }}>
                      <Lock size={13} strokeWidth={1.75} aria-hidden="true" />
                      <span>Printed &amp; Locked — Completed jobs cannot be unassigned.</span>
                    </div>
                    {previewStatus.enabled && previewStatus.available_jobs.some(av => av.job_id === job.job_id) && (
                      <button
                        type="button"
                        className="btn btn-primary"
                        style={{
                          fontSize: 11.5,
                          fontWeight: 700,
                          padding: '6px 12px',
                          borderRadius: 4,
                          background: previewLoading ? 'var(--rule)' : 'var(--warning)',
                          color: '#FFFFFF',
                        }}
                        disabled={previewLoading}
                        onClick={() => openTestPaperPreview(job.job_id)}
                      >
                        <Eye size={13} strokeWidth={1.75} aria-hidden="true" />
                        <span>{previewLoading ? 'Loading PDF...' : 'Preview Generated Paper (Testing Only)'}</span>
                      </button>
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}

// ── FORENSIC BACKTRACKING ENGINE TAB (DOCUMENT FINGERPRINTING & TRACE) ────────
