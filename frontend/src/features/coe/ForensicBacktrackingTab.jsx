import React, { useState, useEffect, useRef, useCallback } from 'react';
import { RefreshCw, ScrollText, Trash2 } from 'lucide-react';
import toast from 'react-hot-toast';
import { api } from '../../shared/api';

const FORENSIC_STATUS_STYLE = {
  VERIFIED: { bg: '#ECFDF5', color: '#047857', border: '#6EE7B7', label: 'VERIFIED' },
  UNIDENTIFIED: { bg: '#F8FAFC', color: '#475569', border: '#CBD5E1', label: 'UNIDENTIFIED' },
};

function formatStoredPrintDateTime(rawTs) {
  if (!rawTs || typeof rawTs !== 'string' || !rawTs.trim()) {
    return { print_date: 'Not Available', print_time: 'Not Available' };
  }
  let s = rawTs.trim();
  if (/^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?$/.test(s)) {
    s = `${s.replace(' ', 'T')}Z`;
  } else if (/^\d{4}-\d{2}-\d{2} /.test(s)) {
    s = s.replace(' ', 'T');
  }
  const parsed = new Date(s);
  if (Number.isNaN(parsed.getTime())) {
    return { print_date: 'Not Available', print_time: 'Not Available' };
  }
  const printDate = new Intl.DateTimeFormat('en-GB', {
    timeZone: 'Asia/Kolkata',
    day: 'numeric',
    month: 'long',
    year: 'numeric',
  }).format(parsed);
  const printTime = `${new Intl.DateTimeFormat('en-GB', {
    timeZone: 'Asia/Kolkata',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hourCycle: 'h23',
  }).format(parsed)} IST`;
  return { print_date: printDate, print_time: printTime };
}

function resolveFinalAttribution(report) {
  if (!report) return null;
  if (report.final_attribution && typeof report.final_attribution === 'object') {
    const fa = report.final_attribution;
    if (fa.attributed && (!fa.print_date || !fa.print_time)) {
      const fb = formatStoredPrintDateTime(fa.print_timestamp || report.original_batch?.completed_at || report.original_batch?.original_batch_timestamp);
      return { ...fa, print_date: fa.print_date || fb.print_date, print_time: fa.print_time || fb.print_time };
    }
    return fa;
  }
  const attributed = (report.verification_status === 'VERIFIED' || report.verification_status === 'PROBABLE_MATCH') && Boolean(report.original_batch);
  if (!attributed) {
    return {
      attributed: false,
      status: 'UNIDENTIFIED',
      message: 'Unable to establish reliable attribution.',
      print_date: 'Not Available',
      print_time: 'Not Available',
    };
  }
  const batch = report.original_batch || {};
  const ext = report.fingerprint_extraction || {};
  const completedAtt = Array.isArray(batch.attempts) ? [...batch.attempts].reverse().find(a => a?.completed_at)?.completed_at : null;
  const dt = formatStoredPrintDateTime(batch.completed_at || completedAtt || batch.original_batch_timestamp);
  return {
    attributed: true,
    status: 'VERIFIED',
    message: 'VERIFIED',
    exam_id: batch.job_id || undefined,
    exam_title: batch.exam_title && batch.exam_title !== 'Unknown' ? batch.exam_title : undefined,
    subject: batch.subject && batch.subject !== 'Unknown' ? batch.subject : undefined,
    batch_id: batch.batch_id || ext.batch_id || undefined,
    printer_id: batch.printer_id || undefined,
    fingerprint_id: batch.fingerprint_id || ext.fingerprint_id || undefined,
    print_date: dt.print_date,
    print_time: dt.print_time,
  };
}

export default function ForensicBacktrackingTab({ serverOnline, addLog, currentUser }) {
  const [adminPassword, setAdminPassword] = useState('');
  const [selectedFile, setSelectedFile] = useState(null);
  const [dragActive, setDragActive] = useState(false);
  const [persistToHistory, setPersistToHistory] = useState(false);
  const [tracing, setTracing] = useState(false);
  const [traceStage, setTraceStage] = useState('');
  const [traceProgress, setTraceProgress] = useState(0);
  const [errorMsg, setErrorMsg] = useState('');
  const [activeReport, setActiveReport] = useState(null);
  const [historyItems, setHistoryItems] = useState([]);
  const [registeredBatches, setRegisteredBatches] = useState([]);
  const [historyLoading, setHistoryLoading] = useState(false);
  const [filters, setFilters] = useState({
    verification_status: '',
    exam_title: '',
    subject: '',
    batch_id: '',
    fingerprint_id: '',
    date_from: '',
    date_to: '',
  });
  const fileInputRef = useRef(null);

  const loadForensicData = useCallback(async () => {
    if (!serverOnline) return;
    setHistoryLoading(true);
    try {
      const [histRes, fpRes] = await Promise.all([
        api.getForensicHistory(filters, adminPassword),
        api.listFingerprints(adminPassword),
      ]);
      setHistoryItems(histRes.investigations || []);
      setRegisteredBatches(fpRes.batches || []);
    } catch (err) {
      setErrorMsg(err.message || 'Failed to load forensic backtracking data');
    } finally {
      setHistoryLoading(false);
    }
  }, [serverOnline, filters, adminPassword]);

  useEffect(() => {
    loadForensicData();
  }, [loadForensicData]);

  const handleFilePick = (file) => {
    if (!file) return;
    const ext = file.name.split('.').pop()?.toLowerCase() || '';
    if (!['jpg', 'jpeg', 'png', 'pdf'].includes(ext)) {
      toast.error('Unsupported file type. Upload JPG, JPEG, PNG, or PDF.');
      return;
    }
    setSelectedFile(file);
    setErrorMsg('');
  };

  const handleRunTrace = async () => {
    if (!selectedFile) {
      toast.error('Select or drop a leaked exam paper image or PDF first');
      return;
    }
    if (!serverOnline) {
      toast.error('Backend server is offline');
      return;
    }
    setTracing(true);
    setErrorMsg('');
    setTraceProgress(12);
    setTraceStage('Uploading document for analysis...');
    let progressTimer = null;
    try {
      progressTimer = setInterval(() => {
        setTraceProgress(prev => {
          if (prev >= 92) return prev;
          const next = prev < 45 ? prev + 11 : prev < 75 ? prev + 6 : prev + 2;
          if (next >= 72) {
            setTraceStage('Authenticating recovered fingerprint against registered print batches...');
          } else if (next >= 38) {
            setTraceStage('Scanning uploaded document for embedded batch & question fingerprints...');
          }
          return Math.min(92, next);
        });
      }, 320);
      const res = await api.traceForensicDocument(
        selectedFile,
        {
          enableExperimentalText: true,
          investigatorId: currentUser?.id || 'COE-CHIEF',
          persist: persistToHistory,
        },
        adminPassword
      );
      clearInterval(progressTimer);
      progressTimer = null;
      setTraceProgress(100);
      const report = res.report;
      const finalAttr = resolveFinalAttribution(report);
      setActiveReport(report);
      setSelectedFile(null);
      if (fileInputRef.current) fileInputRef.current.value = '';
      setTraceStage('');
      setTraceProgress(0);
      if (finalAttr?.attributed) {
        toast.success(`Attribution VERIFIED${persistToHistory ? '' : ' (view-only)'}`);
      } else {
        toast.info('Unable to establish reliable attribution.');
      }
      addLog?.('AUDIT', `Forensic trace ${report.investigation_id}: ${finalAttr?.attributed ? 'VERIFIED' : 'Unable to establish reliable attribution.'}`);
      if (persistToHistory) {
        await loadForensicData();
      }
    } catch (err) {
      setTraceStage('');
      setTraceProgress(0);
      setErrorMsg(err.message || 'Forensic trace failed');
      toast.error(err.message || 'Forensic trace failed');
    } finally {
      if (progressTimer) clearInterval(progressTimer);
      setTracing(false);
    }
  };

  const handleOpenHistoryItem = async (invId) => {
    try {
      const res = await api.getForensicInvestigation(invId, adminPassword);
      if (res.investigation?.report_payload) {
        setActiveReport(res.investigation.report_payload);
      }
    } catch (err) {
      toast.error(err.message || 'Failed to load investigation report');
    }
  };

  const handleDeleteHistoryItem = async (invId) => {
    try {
      await api.deleteForensicInvestigation(invId, adminPassword);
      toast.success(`Deleted record ${invId}`);
      if (activeReport?.investigation_id === invId) {
        setActiveReport(null);
      }
      await loadForensicData();
    } catch (err) {
      toast.error(err.message || 'Failed to delete record');
    }
  };

  const handleClearHistory = async () => {
    const entered = window.prompt('Re-enter your COE account password to issue a one-time purge confirmation token:');
    if (!entered || !entered.trim()) {
      return;
    }
    try {
      const res = await api.clearForensicHistory(filters.verification_status || '', entered);
      toast.success(`Cleared ${res.deleted ?? 0} investigation record(s)`);
      setActiveReport(null);
      await loadForensicData();
    } catch (err) {
      toast.error(err.message || 'Failed to clear investigation history');
    }
  };

  const examFilterOptions = Array.from(new Set([
    ...registeredBatches.map(b => b.exam_title).filter(Boolean),
    ...historyItems.map(h => h.report_payload?.original_batch?.exam_title).filter(Boolean),
  ])).sort();

  const subjectFilterOptions = Array.from(new Set([
    ...registeredBatches.map(b => b.subject).filter(Boolean),
    ...registeredBatches.flatMap(b => Array.isArray(b.topics) ? b.topics : []).filter(Boolean),
    ...historyItems.map(h => h.report_payload?.original_batch?.subject).filter(Boolean),
    ...historyItems.flatMap(h => Array.isArray(h.report_payload?.original_batch?.topics) ? h.report_payload.original_batch.topics : []).filter(Boolean),
  ])).sort();

  const batchFilterOptions = Array.from(new Set([
    ...registeredBatches.map(b => b.batch_id).filter(Boolean),
    ...historyItems.map(h => h.matched_batch_id).filter(Boolean),
  ]));

  const fingerprintFilterOptions = Array.from(new Set([
    ...registeredBatches.map(b => b.fingerprint_id).filter(Boolean),
    ...historyItems.map(h => h.matched_fingerprint_id).filter(Boolean),
  ]));

  const handleDownloadReport = async (invId, fmt) => {
    try {
      const blob = await api.downloadForensicReport(invId, fmt, adminPassword);
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `${invId}_forensic_report.${fmt}`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      toast.success(`Downloaded ${fmt.toUpperCase()} forensic report`);
    } catch (err) {
      toast.error(err.message || 'Report download failed');
    }
  };

  const finalAttribution = resolveFinalAttribution(activeReport);
  const statusMeta = finalAttribution?.attributed ? FORENSIC_STATUS_STYLE.VERIFIED : FORENSIC_STATUS_STYLE.UNIDENTIFIED;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      <div
        role="note"
        style={{
          background: '#FFFBEB',
          border: '1.5px solid #F59E0B',
          borderRadius: 12,
          padding: '12px 16px',
          color: '#78350F',
          fontSize: 12.5,
          lineHeight: 1.5,
        }}
      >
        <strong>⚠️ Indicative forensic telemetry — not cryptographic proof.</strong> Embedded batch and question
        watermarks narrow down leak triage alongside signed audit logs, but heavy photocopying, cropping, or mobile
        re-photography can degrade recovery confidence.
      </div>
      {/* ── UPLOAD & TRACE LAUNCH CARD ── */}
      <div style={{ background: '#FFFFFF', borderRadius: 16, border: '1px solid #E2E8F0', padding: '20px 24px', boxShadow: '0 4px 16px -2px rgba(15, 37, 71, 0.04)', display: 'flex', flexDirection: 'column', gap: 14 }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 12 }}>
          <div>
            <h3 style={{ margin: 0, fontSize: 16, fontWeight: 800, color: '#0F172A' }}>
              🔍 Digital Document Forensic Backtracking Engine
            </h3>
            <p style={{ margin: '3px 0 0', fontSize: 12.5, color: '#64748B' }}>
              Upload a leaked photograph, scanned image, photocopy, or PDF to identify and verify the original registered print batch.
            </p>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <span style={{ fontSize: 12, fontWeight: 600, color: '#475569' }}>Admin Key:</span>
            <input
              type="password"
              className="inp"
              style={{ width: 92, padding: '6px 10px', fontSize: 12.5, textAlign: 'center', background: '#F8FAFC', border: '1px solid #CBD5E1', borderRadius: 8 }}
              value={adminPassword}
              onChange={e => setAdminPassword(e.target.value)}
            />
          </div>
        </div>

        {/* Drag and Drop Area */}
        <div
          onDragOver={e => { e.preventDefault(); if (!tracing) setDragActive(true); }}
          onDragLeave={() => setDragActive(false)}
          onDrop={e => {
            e.preventDefault();
            setDragActive(false);
            if (tracing) return;
            const f = e.dataTransfer?.files?.[0];
            handleFilePick(f);
          }}
          onClick={() => { if (!tracing) fileInputRef.current?.click(); }}
          style={{
            border: `2px dashed ${dragActive ? '#2563EB' : selectedFile ? '#10B981' : '#CBD5E1'}`,
            background: dragActive ? '#EFF6FF' : selectedFile ? '#ECFDF5' : '#F8FAFC',
            borderRadius: 14,
            padding: '26px 20px',
            textAlign: 'center',
            cursor: tracing ? 'not-allowed' : 'pointer',
            opacity: tracing ? 0.72 : 1,
            transition: 'all 0.15s ease',
          }}
        >
          <input
            ref={fileInputRef}
            type="file"
            accept=".jpg,.jpeg,.png,.pdf,image/jpeg,image/png,application/pdf"
            style={{ display: 'none' }}
            onChange={e => handleFilePick(e.target.files?.[0])}
          />
          <div style={{ fontSize: 30, marginBottom: 6 }}>{selectedFile ? '📄' : '📤'}</div>
          <div style={{ fontSize: 14, fontWeight: 800, color: '#0F172A' }}>
            {selectedFile
              ? `${selectedFile.name} (${Math.max(1, Math.round(selectedFile.size / 1024))} KB)`
              : 'Drag & drop leaked examination paper here, or click to browse'}
          </div>
          <div style={{ fontSize: 12, color: '#64748B', marginTop: 4 }}>
            Supported types: JPG, JPEG, PNG, Scanned PDF (Multipage), Photographs &amp; Photocopies
          </div>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 12 }}>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 16, alignItems: 'center' }}>
            <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 12.5, color: '#334155', cursor: 'pointer' }}>
              <input
                type="checkbox"
                checked={persistToHistory}
                onChange={e => setPersistToHistory(e.target.checked)}
              />
              <span>Save record to Forensic Investigation History (uncheck for view-only trace)</span>
            </label>
          </div>

          <button
            type="button"
            className="btn btn-primary"
            disabled={!selectedFile || tracing || !serverOnline}
            onClick={handleRunTrace}
            style={{
              padding: '10px 22px',
              fontSize: 13.5,
              fontWeight: 800,
              borderRadius: 10,
              background: (!selectedFile || tracing) ? '#94A3B8' : 'linear-gradient(135deg, #2563EB, #1D4ED8)',
              color: '#FFFFFF',
            }}
          >
            {tracing ? `↻ Analyzing (${traceProgress}%)...` : '🔬 Run Forensic Backtracking'}
          </button>
        </div>

        {(tracing || traceStage) && (
          <div style={{ padding: '12px 14px', background: '#EFF6FF', border: '1px solid #BFDBFE', borderRadius: 10, display: 'flex', flexDirection: 'column', gap: 8 }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10, fontSize: 12.5, fontWeight: 700, color: '#1D4ED8' }}>
              <span>⏳ {traceStage || 'Processing leaked document...'}</span>
              <span style={{ fontVariantNumeric: 'tabular-nums', whiteSpace: 'nowrap' }}>{traceProgress}%</span>
            </div>
            <div style={{ width: '100%', height: 8, background: '#DBEAFE', borderRadius: 4, overflow: 'hidden' }}>
              <div
                style={{
                  width: `${Math.max(8, traceProgress)}%`,
                  height: '100%',
                  background: 'linear-gradient(90deg, #2563EB, #3B82F6, #0EA5E9)',
                  borderRadius: 4,
                  transition: 'width 0.25s ease-out',
                }}
              />
            </div>
          </div>
        )}

        {errorMsg && (
          <div style={{ padding: '10px 14px', background: '#FFF1F2', border: '1px solid #FECDD3', borderRadius: 10, fontSize: 12.5, fontWeight: 700, color: '#BE123C' }}>
            ⚠️ {errorMsg}
          </div>
        )}
      </div>

      {/* ── ACTIVE FORENSIC ATTRIBUTION RESULT ── */}
      {activeReport && finalAttribution && (
        <div style={{ background: '#FFFFFF', borderRadius: 16, border: `1.5px solid ${statusMeta.border}`, padding: '22px 24px', boxShadow: '0 6px 20px -4px rgba(15, 23, 42, 0.08)', display: 'flex', flexDirection: 'column', gap: 16 }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 12, paddingBottom: 12, borderBottom: '1px solid #F1F5F9' }}>
            <div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
                <span className="mono" style={{ fontSize: 13, fontWeight: 800, color: '#0F172A' }}>{activeReport.investigation_id}</span>
                <span style={{ background: statusMeta.bg, color: statusMeta.color, border: `1px solid ${statusMeta.border}`, padding: '4px 12px', borderRadius: 4, fontSize: 12, fontWeight: 800 }}>
                  {finalAttribution.attributed ? 'Attribution status: VERIFIED' : 'Unable to establish reliable attribution.'}
                </span>
              </div>
              <div style={{ fontSize: 12, color: '#64748B', marginTop: 4 }}>
                Uploaded: <strong>{activeReport.uploaded_document?.filename}</strong> ({activeReport.uploaded_document?.page_count || 1} page(s)){activeReport.uploaded_document?.upload_timestamp ? ` · ${new Date(activeReport.uploaded_document.upload_timestamp).toLocaleString()}` : ''}
              </div>
            </div>

            {persistToHistory && activeReport.investigation_id && (
              <div style={{ display: 'flex', gap: 8 }}>
                <button
                  type="button"
                  className="btn btn-ghost"
                  style={{ fontSize: 12, fontWeight: 700, padding: '7px 12px', border: '1px solid #CBD5E1', borderRadius: 8 }}
                  onClick={() => handleDownloadReport(activeReport.investigation_id, 'html')}
                >
                  ⬇ Download HTML Report
                </button>
                <button
                  type="button"
                  className="btn btn-ghost"
                  style={{ fontSize: 12, fontWeight: 700, padding: '7px 12px', border: '1px solid #CBD5E1', borderRadius: 8 }}
                  onClick={() => handleDownloadReport(activeReport.investigation_id, 'json')}
                >
                  ⬇ Download JSON
                </button>
              </div>
            )}
          </div>

          {finalAttribution.attributed ? (
            <div style={{ padding: '18px 20px', borderRadius: 12, background: '#ECFDF5', border: '1px solid #A7F3D0' }}>
              <div style={{ fontSize: 13.5, fontWeight: 800, color: '#065F46', marginBottom: 12 }}>
                ✅ Verified Print Batch Attribution
              </div>
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(230px, 1fr))', gap: '10px 18px', fontSize: 13, color: '#0F172A' }}>
                <div><strong>Attribution Status:</strong> VERIFIED</div>
                {finalAttribution.exam_id && (
                  <div><strong>Exam ID:</strong> <span className="mono">{finalAttribution.exam_id}</span></div>
                )}
                {finalAttribution.exam_title && (
                  <div><strong>Exam Title:</strong> {finalAttribution.exam_title}</div>
                )}
                {finalAttribution.subject && (
                  <div><strong>Subject:</strong> {finalAttribution.subject}</div>
                )}
                {finalAttribution.batch_id && (
                  <div><strong>Batch ID:</strong> <span className="mono">{finalAttribution.batch_id}</span></div>
                )}
                {finalAttribution.fingerprint_id && (
                  <div><strong>Fingerprint ID:</strong> <span className="mono">{finalAttribution.fingerprint_id}</span></div>
                )}
                <div><strong>Print Date:</strong> {finalAttribution.print_date || 'Not Available'}</div>
                <div><strong>Print Time:</strong> {finalAttribution.print_time || 'Not Available'}</div>
              </div>
            </div>
          ) : (
            <div style={{ padding: '18px 20px', borderRadius: 12, background: '#F8FAFC', border: '1px solid #CBD5E1', color: '#334155', fontSize: 13.5, fontWeight: 700 }}>
              Unable to establish reliable attribution.
            </div>
          )}
        </div>
      )}

      {/* ── INVESTIGATION HISTORY WITH FILTERS ── */}
      <div style={{ background: '#FFFFFF', borderRadius: 6, border: '1px solid var(--rule)', padding: '18px 22px', display: 'flex', flexDirection: 'column', gap: 12 }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10 }}>
          <h3 style={{ margin: 0, fontSize: 16, fontWeight: 700, fontFamily: 'var(--font-display)', color: 'var(--ink)', display: 'inline-flex', alignItems: 'center', gap: 7 }}>
            <ScrollText size={16} strokeWidth={1.75} aria-hidden="true" />
            <span>Forensic Investigation History ({historyItems.length})</span>
          </h3>
          <div style={{ display: 'flex', gap: 8 }}>
            <button
              type="button"
              className="btn btn-ghost"
              style={{ fontSize: 12, padding: '6px 12px', border: '1px solid var(--field-border)', borderRadius: 4 }}
              onClick={() => setFilters({ verification_status: '', exam_title: '', subject: '', batch_id: '', fingerprint_id: '', date_from: '', date_to: '' })}
            >
              Reset Filters
            </button>
            <button
              type="button"
              className="btn btn-ghost"
              style={{ fontSize: 12, padding: '6px 12px', border: '1px solid var(--stamp)', color: 'var(--stamp)', background: 'var(--stamp-tint)', borderRadius: 4 }}
              onClick={handleClearHistory}
              disabled={historyItems.length === 0 || historyLoading || !serverOnline}
              title="Delete stored investigation history records"
            >
              <Trash2 size={13} strokeWidth={1.75} aria-hidden="true" />
              <span>{filters.verification_status ? `Delete All ${filters.verification_status}` : 'Clear History'}</span>
            </button>
            <button
              type="button"
              className="btn btn-ghost"
              style={{ fontSize: 12, padding: '6px 12px', border: '1px solid var(--field-border)', borderRadius: 4 }}
              onClick={loadForensicData}
              disabled={historyLoading || !serverOnline}
            >
              <RefreshCw size={13} strokeWidth={1.75} className={historyLoading ? 'animate-spin' : ''} aria-hidden="true" />
              <span>{historyLoading ? 'Loading...' : 'Refresh'}</span>
            </button>
          </div>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(160px, 1fr))', gap: 8 }}>
          <select
            className="inp"
            style={{ fontSize: 12, padding: '7px 10px', borderRadius: 8, border: '1px solid #CBD5E1', background: '#F8FAFC' }}
            value={filters.verification_status}
            onChange={e => setFilters(prev => ({ ...prev, verification_status: e.target.value }))}
          >
            <option value="">All Attribution Outcomes</option>
            <option value="VERIFIED">VERIFIED</option>
            <option value="UNIDENTIFIED">UNIDENTIFIED</option>
          </select>
          <select
            className="inp"
            style={{ fontSize: 12, padding: '7px 10px', borderRadius: 8, border: '1px solid #CBD5E1', background: '#F8FAFC' }}
            value={filters.exam_title}
            onChange={e => setFilters(prev => ({ ...prev, exam_title: e.target.value }))}
          >
            <option value="">All Exam Titles</option>
            {examFilterOptions.map(ex => (
              <option key={ex} value={ex}>{ex}</option>
            ))}
          </select>
          <select
            className="inp"
            style={{ fontSize: 12, padding: '7px 10px', borderRadius: 8, border: '1px solid #CBD5E1', background: '#F8FAFC' }}
            value={filters.subject}
            onChange={e => setFilters(prev => ({ ...prev, subject: e.target.value }))}
          >
            <option value="">All Subjects</option>
            {subjectFilterOptions.map(sbj => (
              <option key={sbj} value={sbj}>{sbj}</option>
            ))}
          </select>
          <select
            className="inp"
            style={{ fontSize: 12, padding: '7px 10px', borderRadius: 8, border: '1px solid #CBD5E1', background: '#F8FAFC' }}
            value={filters.batch_id}
            onChange={e => setFilters(prev => ({ ...prev, batch_id: e.target.value }))}
          >
            <option value="">All Batch IDs</option>
            {batchFilterOptions.map(bid => (
              <option key={bid} value={bid}>{bid}</option>
            ))}
          </select>
          <select
            className="inp"
            style={{ fontSize: 12, padding: '7px 10px', borderRadius: 8, border: '1px solid #CBD5E1', background: '#F8FAFC' }}
            value={filters.fingerprint_id}
            onChange={e => setFilters(prev => ({ ...prev, fingerprint_id: e.target.value }))}
          >
            <option value="">All Fingerprint IDs</option>
            {fingerprintFilterOptions.map(fid => (
              <option key={fid} value={fid}>{fid}</option>
            ))}
          </select>
          <input
            type="date"
            className="inp"
            style={{ fontSize: 12, padding: '7px 10px', borderRadius: 8, border: '1px solid #CBD5E1', background: '#F8FAFC' }}
            value={filters.date_from}
            onChange={e => setFilters(prev => ({ ...prev, date_from: e.target.value }))}
            title="Investigation Date From"
          />
        </div>

        {historyItems.length === 0 ? (
          <div style={{ padding: 24, textAlign: 'center', color: '#64748B', fontSize: 13, border: '1px dashed #CBD5E1', borderRadius: 12 }}>
            No forensic investigations recorded matching the current filters.
          </div>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            {historyItems.map(item => {
              const itemAttr = (item.verification_status === 'VERIFIED' || item.verification_status === 'PROBABLE_MATCH') && Boolean(item.matched_batch_id);
              const sm = itemAttr ? FORENSIC_STATUS_STYLE.VERIFIED : FORENSIC_STATUS_STYLE.UNIDENTIFIED;
              return (
                <div
                  key={item.investigation_id}
                  style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10, padding: '10px 14px', borderRadius: 10, border: '1px solid #E2E8F0', background: '#F8FAFC' }}
                >
                  <div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                      <span className="mono" style={{ fontSize: 12, fontWeight: 800, color: '#2563EB' }}>{item.investigation_id}</span>
                      <span style={{ background: sm.bg, color: sm.color, border: `1px solid ${sm.border}`, padding: '2px 8px', borderRadius: 4, fontSize: 10.5, fontWeight: 800 }}>
                        {itemAttr ? 'VERIFIED' : 'Unable to establish reliable attribution.'}
                      </span>
                      <span style={{ fontSize: 12, fontWeight: 700, color: '#0F172A' }}>{item.original_filename}</span>
                    </div>
                    <div style={{ fontSize: 11.5, color: '#64748B', marginTop: 2 }}>
                      {item.created_at ? new Date(item.created_at).toLocaleString() : ''}
                      {itemAttr && item.matched_batch_id ? (
                        <> · Batch: <span className="mono">{item.matched_batch_id}</span></>
                      ) : null}
                    </div>
                  </div>
                  <div style={{ display: 'flex', gap: 6 }}>
                    <button
                      type="button"
                      className="btn btn-ghost"
                      style={{ fontSize: 11.5, padding: '5px 10px', border: '1px solid #CBD5E1', borderRadius: 8, background: '#FFFFFF' }}
                      onClick={() => handleOpenHistoryItem(item.investigation_id)}
                    >
                      View Report
                    </button>
                    <button
                      type="button"
                      className="btn btn-ghost"
                      style={{ fontSize: 11.5, padding: '5px 10px', border: '1px solid #CBD5E1', borderRadius: 8, background: '#FFFFFF' }}
                      onClick={() => handleDownloadReport(item.investigation_id, 'html')}
                    >
                      ⬇ HTML
                    </button>
                    <button
                      type="button"
                      className="btn btn-ghost"
                      style={{ fontSize: 11.5, padding: '5px 10px', border: '1px solid #FECACA', color: '#DC2626', borderRadius: 8, background: '#FFF1F2' }}
                      onClick={() => handleDeleteHistoryItem(item.investigation_id)}
                      title={`Delete ${item.investigation_id}`}
                    >
                      🗑 Delete
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
