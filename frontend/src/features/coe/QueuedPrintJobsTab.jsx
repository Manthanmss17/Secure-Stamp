import React, { useState, useEffect, useCallback, useMemo } from 'react';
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
      <div style={{ background: '#FFFFFF', borderRadius: 16, border: '1px solid #E2E8F0', padding: '18px 22px', boxShadow: '0 4px 16px -2px rgba(15, 37, 71, 0.04)', display: 'flex', flexDirection: 'column', gap: 14 }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 12 }}>
          <div>
            <h3 style={{ margin: 0, fontSize: 16, fontWeight: 800, color: '#0F172A' }}>
              📋 Queued Exam Papers &amp; Print Operator Assignments
            </h3>
            <p style={{ margin: '3px 0 0', fontSize: 12.5, color: '#64748B' }}>
              Inspect all queued papers, see which Print Operator holds each job, and unassign or reassign pending jobs at any time.
            </p>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
              <span style={{ fontSize: 12, fontWeight: 600, color: '#475569' }}>Admin Key:</span>
              <input
                type="password"
                className="inp"
                style={{ width: 92, padding: '6px 10px', fontSize: 12.5, textAlign: 'center', background: '#F8FAFC', border: '1px solid #CBD5E1', borderRadius: 8 }}
                value={adminPassword}
                onChange={e => setAdminPassword(e.target.value)}
              />
            </div>
            <button
              type="button"
              className="btn btn-ghost"
              style={{ fontSize: 12.5, padding: '7px 14px', border: '1px solid #CBD5E1', borderRadius: 8 }}
              onClick={loadQueueData}
              disabled={loading || !serverOnline}
            >
              {loading ? '↻ Refreshing...' : '↻ Refresh Queue'}
            </button>
            {onGoToEdge && (
              <button
                type="button"
                className="btn btn-primary"
                style={{ fontSize: 12.5, padding: '7px 14px', borderRadius: 8, background: 'linear-gradient(135deg, #059669, #0D9488)', color: '#FFFFFF', fontWeight: 800 }}
                onClick={onGoToEdge}
              >
                + Queue New Paper
              </button>
            )}
          </div>
        </div>

        {/* Summary Filter Pills + Search */}
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10, paddingTop: 6, borderTop: '1px solid #F1F5F9' }}>
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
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
                  padding: '6px 12px',
                  borderRadius: 999,
                  fontSize: 12,
                  fontWeight: 700,
                  cursor: 'pointer',
                  border: filterMode === tab.id ? '1.5px solid #2563EB' : '1px solid #CBD5E1',
                  background: filterMode === tab.id ? '#EFF6FF' : '#FFFFFF',
                  color: filterMode === tab.id ? '#1D4ED8' : '#475569',
                }}
              >
                {tab.label}
              </button>
            ))}
          </div>
          <input
            type="text"
            className="inp"
            style={{ minWidth: 230, fontSize: 12.5, padding: '7px 12px', borderRadius: 8, border: '1px solid #CBD5E1', background: '#F8FAFC' }}
            value={searchQuery}
            onChange={e => setSearchQuery(e.target.value)}
            placeholder="Filter by Job ID, exam title, or @operator..."
          />
        </div>
      </div>

      {errorMsg && (
        <div style={{ padding: '12px 16px', background: '#FFF1F2', border: '1px solid #FECDD3', borderRadius: 12, color: '#E11D48', fontSize: 13, fontWeight: 600 }}>
          ⚠️ {errorMsg}
        </div>
      )}

      {loading && jobs.length === 0 ? (
        <div style={{ background: '#FFFFFF', borderRadius: 16, border: '1px solid #E2E8F0', padding: 36, textAlign: 'center', color: '#64748B', fontSize: 14 }}>
          Loading queued print jobs...
        </div>
      ) : filteredJobs.length === 0 ? (
        <div style={{ background: '#FFFFFF', borderRadius: 16, border: '1px dashed #CBD5E1', padding: 40, textAlign: 'center', color: '#64748B' }}>
          <div style={{ fontSize: 32, marginBottom: 8 }}>📭</div>
          <div style={{ fontSize: 15, fontWeight: 800, color: '#0F172A' }}>No Matching Print Jobs</div>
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
                  borderRadius: 14,
                  border: `1.5px solid ${!assignedOp && !isCompleted ? '#FCD34D' : '#E2E8F0'}`,
                  padding: '16px 20px',
                  boxShadow: '0 4px 14px -4px rgba(15, 23, 42, 0.05)',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 12
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: 12 }}>
                  <div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                      <span className="mono" style={{ fontSize: 12, fontWeight: 800, color: '#2563EB' }}>{job.job_id}</span>
                      <span style={{
                        background: isCompleted ? '#DCFCE7' : '#FEF3C7',
                        color: isCompleted ? '#166534' : '#B45309',
                        padding: '2px 8px',
                        borderRadius: 6,
                        fontSize: 10.5,
                        fontWeight: 800,
                        textTransform: 'uppercase'
                      }}>
                        {job.status}
                      </span>
                      <span style={{
                        background: job.signature_valid === false ? '#FEE2E2' : '#ECFDF5',
                        color: job.signature_valid === false ? '#B91C1C' : '#047857',
                        padding: '2px 8px',
                        borderRadius: 6,
                        fontSize: 10.5,
                        fontWeight: 800
                      }}>
                        {job.signature_valid === false ? '⛔ HMAC Mismatch' : '✅ HMAC Signed'}
                      </span>
                    </div>
                    <h4 style={{ margin: '5px 0 2px', fontSize: 15.5, fontWeight: 800, color: '#0F172A' }}>
                      {job.exam_title}
                    </h4>
                    <div style={{ fontSize: 11.5, color: '#64748B', display: 'flex', flexWrap: 'wrap', gap: 10 }}>
                      <span>Created: {job.created_at ? new Date(job.created_at).toLocaleString() : 'N/A'}</span>
                      {job.not_before && <span>· Valid from: {new Date(job.not_before).toLocaleString()}</span>}
                      {job.exp && <span>· Expires: {new Date(job.exp).toLocaleString()}</span>}
                      {job.completed_at ? <span>· Completed: {new Date(job.completed_at).toLocaleString()}</span> : null}
                    </div>
                    <div style={{ marginTop: 6, display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap', fontSize: 11, fontWeight: 700 }}>
                      <span style={{ padding: '2px 7px', borderRadius: 999, background: '#ECFDF5', color: '#047857' }}>✓ Signed</span>
                      <span style={{ color: '#94A3B8' }}>→</span>
                      <span style={{ padding: '2px 7px', borderRadius: 999, background: assignedOp ? '#DBEAFE' : '#FEF3C7', color: assignedOp ? '#1E40AF' : '#92400E' }}>
                        {assignedOp ? '✓ Assigned' : 'Pending Assignment'}
                      </span>
                      <span style={{ color: '#94A3B8' }}>→</span>
                      <span style={{ padding: '2px 7px', borderRadius: 999, background: isCompleted ? '#DCFCE7' : '#F1F5F9', color: isCompleted ? '#166534' : '#475569' }}>
                        {isCompleted ? '✓ Completed' : (String(job.status || '').toUpperCase() || 'QUEUED')}
                      </span>
                      {job.exp && Date.now() > new Date(job.exp).getTime() && !isCompleted && (
                        <span style={{ padding: '2px 7px', borderRadius: 999, background: '#FEE2E2', color: '#B91C1C' }}>
                          ⏰ Window Expired
                        </span>
                      )}
                    </div>
                  </div>

                  {/* Assigned Operator Badge & Copies */}
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                    <span style={{
                      background: assignedOp ? '#DBEAFE' : '#FEF3C7',
                      color: assignedOp ? '#1E40AF' : '#92400E',
                      border: `1px solid ${assignedOp ? '#93C5FD' : '#F59E0B'}`,
                      padding: '5px 12px',
                      borderRadius: 999,
                      fontSize: 12,
                      fontWeight: 800
                    }}>
                      {assignedOp
                        ? `🖨️ Assigned to: @${assignedOp}${opInfo?.full_name ? ` (${opInfo.full_name})` : ''}`
                        : '⚠️ Unassigned (Held in COE Queue)'}
                    </span>
                    <span style={{
                      background: '#F1F5F9',
                      color: '#0F172A',
                      padding: '5px 10px',
                      borderRadius: 999,
                      fontSize: 12,
                      fontWeight: 800
                    }}>
                      {job.copies} {job.copies === 1 ? 'Copy' : 'Copies'}
                    </span>
                  </div>
                </div>

                {/* Topics + Quota + Operator Note */}
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, alignItems: 'center', fontSize: 12 }}>
                  {(job.topics || []).map((t, idx) => (
                    <span key={idx} style={{ background: '#F8FAFC', border: '1px solid #E2E8F0', color: '#334155', padding: '3px 8px', borderRadius: 6, fontWeight: 700 }}>
                      📚 {t}
                    </span>
                  ))}
                  <span style={{ background: '#F8FAFC', border: '1px solid #E2E8F0', color: '#334155', padding: '3px 8px', borderRadius: 6, fontWeight: 700 }}>
                    {job.total_questions} Qs (E:{quota.easy ?? 0} / M:{quota.medium ?? 0} / H:{quota.hard ?? 0})
                  </span>
                  {job.operator_note && (
                    <span style={{ background: '#FFFBEB', border: '1px solid #FCD34D', color: '#92400E', padding: '3px 9px', borderRadius: 6, fontWeight: 600 }}>
                      📌 {job.operator_note}
                    </span>
                  )}
                </div>

                {/* Unassign / Reassign Actions for Pending Jobs */}
                {!isCompleted ? (
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10, paddingTop: 10, borderTop: '1px solid #F1F5F9' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                      <select
                        className="inp"
                        style={{ fontSize: 12, padding: '6px 10px', borderRadius: 8, border: '1px solid #CBD5E1', background: '#F8FAFC' }}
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
                          borderRadius: 8,
                          fontWeight: 700,
                          background: !(reassignDraft[job.job_id] || '').trim() || isBusy ? '#94A3B8' : '#2563EB',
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
                          fontWeight: 800,
                          color: '#DC2626',
                          background: '#FFF1F2',
                          border: '1px solid #FECACA',
                          padding: '6px 14px',
                          borderRadius: 8,
                        }}
                        disabled={isBusy}
                        onClick={() => handleUnassign(job)}
                      >
                        {isBusy ? 'Updating...' : `✖ Unassign from @${assignedOp}`}
                      </button>
                    )}
                  </div>
                ) : (
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10, paddingTop: 6, borderTop: '1px solid #F1F5F9' }}>
                    <div style={{ fontSize: 11.5, color: '#15803D', fontWeight: 700 }}>
                      🔒 Printed &amp; Locked — Completed jobs cannot be unassigned.
                    </div>
                    {previewStatus.enabled && previewStatus.available_jobs.some(av => av.job_id === job.job_id) && (
                      <button
                        type="button"
                        className="btn btn-primary"
                        style={{
                          fontSize: 11.5,
                          fontWeight: 800,
                          padding: '6px 12px',
                          borderRadius: 8,
                          background: previewLoading ? '#94A3B8' : 'linear-gradient(135deg, #D97706, #B45309)',
                          color: '#FFFFFF',
                        }}
                        disabled={previewLoading}
                        onClick={() => openTestPaperPreview(job.job_id)}
                      >
                        {previewLoading ? '↻ Loading PDF...' : '👁️ Preview Generated Paper (Testing Only)'}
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
