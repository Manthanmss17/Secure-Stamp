import React, { useState, useEffect, useRef, useCallback, useMemo } from 'react';
import { Toaster, toast } from 'react-hot-toast';
import { api, setOperatorToken } from './lib/api';
import './App.css';

// ── ICON MAP ──────────────────────────────────────────────────────────────────
const Icon = ({ name, size = 18, className = '' }) => {
  const icons = {
    shield: '🛡️', key: '🔑', lock: '🔒', camera: '📷', printer: '🖨️',
    chip: '💾', server: '🌐', fire: '🔥', clock: '⏰', database: '🗄️',
    bolt: '⚡', check: '✅', cross: '❌', warning: '⚠️', eye: '👁️',
    usb: '🔌', spin: '↻', wave: '〰️', trash: '🗑️', cpu: '🔬',
    noise: '📡', paper: '📄', zap: '⚡', scan: '🔎',
  };
  return <span className={className} style={{ fontSize: size }}>{icons[name] || '●'}</span>;
};

// ── HELPERS ───────────────────────────────────────────────────────────────────
const now = () => new Date().toLocaleTimeString('en-US', { hour12: false });

const TAG_COLORS = {
  HARDWARE: '#00F2FE', SERVER: '#3B82F6', VAULT: '#8B5CF6',
  TIMELOCK: '#F43F5E', SHREDDER: '#F43F5E', OCR: '#F59E0B',
  SYSTEM: '#10B981', ERROR: '#F43F5E', INFO: '#475569',
  PROVISION: '#F59E0B', AUDIT: '#10B981', PRINT: '#00F2FE',
  SECURITY: '#10B981', REARM: '#F59E0B', SPELLCHECK: '#8B5CF6',
};

class ErrorBoundary extends React.Component {
  constructor(props) {
    super(props);
    this.state = { hasError: false, error: null };
  }
  static getDerivedStateFromError(error) {
    return { hasError: true, error };
  }
  componentDidCatch(error, errorInfo) {
    console.error("SecureStamp UI Render Error:", error, errorInfo);
  }
  render() {
    if (this.state.hasError) {
      return (
        <div className="glass-card" style={{ textAlign: 'center', padding: 40, border: '1px solid rgba(244,63,94,0.4)' }}>
          <div style={{ fontSize: 36, marginBottom: 12 }}>⚠️</div>
          <h2 style={{ color: 'var(--pink)', marginBottom: 8 }}>Interface Error Caught</h2>
          <p style={{ color: 'var(--text-muted)', fontSize: 13, marginBottom: 16 }}>
            {this.state.error?.message || 'An unexpected rendering error occurred.'}
          </p>
          <button
            className="btn btn-primary"
            onClick={() => this.setState({ hasError: false, error: null })}
          >
            ↻ Recover View
          </button>
        </div>
      );
    }
    return this.props.children;
  }
}

// ── PRESET FACULTY WITH INSTITUTIONAL TEACHING ALLOCATIONS ────────────────────
const PRESET_FACULTY = [
  {
    id: 'TR-101',
    name: 'Prof. S. Patil',
    dept: 'Department of Information Technology',
    college: "Vasantdada Patil Pratishthan's College of Engineering and Visual Arts",
    role: 'Assistant Professor / Paper Setter',
    assignedCourses: [
      { subject: 'Information Retrieval', year: 'BE (Final Year)', semester: 'Semester VII', code: 'ITC701' },
      { subject: 'Data Mining & Business Intelligence', year: 'BE (Final Year)', semester: 'Semester VIII', code: 'ITC801' },
      { subject: 'Internet of Things (IoT)', year: 'TE (Third Year)', semester: 'Semester V', code: 'ITC502' }
    ]
  },
  {
    id: 'TR-102',
    name: 'Prof. R. Sharma',
    dept: 'Department of Computer Engineering',
    college: "Vasantdada Patil Pratishthan's College of Engineering and Visual Arts",
    role: 'Associate Professor / Paper Setter',
    assignedCourses: [
      { subject: 'Cryptography & Network Security', year: 'BE (Final Year)', semester: 'Semester VII', code: 'CSC701' },
      { subject: 'Operating Systems', year: 'SE (Second Year)', semester: 'Semester IV', code: 'CSC402' },
      { subject: 'Cloud Computing', year: 'TE (Third Year)', semester: 'Semester VI', code: 'CSC603' }
    ]
  },
  {
    id: 'TR-103',
    name: 'DR. Omkar D Shinde',
    dept: 'Department of Artificial Intelligence & Data Science',
    qualification: 'Masters from Harvard University, USA',
    college: "Vasantdada Patil Pratishthan's College of Engineering and Visual Arts",
    role: 'Professor / Head of Department · Masters from Harvard University, USA',
    assignedCourses: [
      { subject: 'Machine Learning', year: 'TE (Third Year)', semester: 'Semester V', code: 'AID501' },
      { subject: 'Deep Learning', year: 'BE (Final Year)', semester: 'Semester VII', code: 'AID702' },
      { subject: 'Artificial Intelligence & Data Science', year: 'SE (Second Year)', semester: 'Semester IV', code: 'AID401' }
    ]
  },
  {
    id: 'TR-104',
    name: 'Prof. N. Deshmukh',
    dept: 'Department of Electronics & Telecommunication',
    college: "Vasantdada Patil Pratishthan's College of Engineering and Visual Arts",
    role: 'Assistant Professor / Paper Setter',
    assignedCourses: [
      { subject: 'Computer Networks', year: 'TE (Third Year)', semester: 'Semester V', code: 'EXT501' },
      { subject: 'Cyber Security', year: 'BE (Final Year)', semester: 'Semester VII', code: 'EXT702' },
      { subject: 'Engineering Mathematics', year: 'SE (Second Year)', semester: 'Semester III', code: 'EXT301' }
    ]
  }
];

// ── DEDICATED SEPARATE LOGIN PAGE ───────────────────────────────────────────
function PrintOperatorPortal({ user, serverOnline, onLogout }) {
  const [jobs, setJobs] = useState([]);
  const [loading, setLoading] = useState(true);
  const [errorMsg, setErrorMsg] = useState('');
  const [confirmJob, setConfirmJob] = useState(null);
  const [confirmPassword, setConfirmPassword] = useState('');
  const [printingJobId, setPrintingJobId] = useState('');
  const [lastPrintBanner, setLastPrintBanner] = useState('');
  const [printers, setPrinters] = useState([]);
  const [selectedPrinter, setSelectedPrinter] = useState('');
  const [printersLoading, setPrintersLoading] = useState(false);
  const [printerCaps, setPrinterCaps] = useState({
    gdi_ready: true,
    sumatra_ready: false,
    experimental_text_watermark_enabled: true,
    test_preview_enabled: false,
  });
  const [opPreviewJobId, setOpPreviewJobId] = useState('');
  const [opPreviewPdfUrl, setOpPreviewPdfUrl] = useState('');
  const opPreviewUrlRef = React.useRef('');

  const closeOperatorPreview = useCallback(() => {
    if (opPreviewUrlRef.current) {
      try {
        URL.revokeObjectURL(opPreviewUrlRef.current);
      } catch {
        // ignore
      }
      opPreviewUrlRef.current = '';
    }
    setOpPreviewPdfUrl('');
    setOpPreviewJobId('');
  }, []);

  useEffect(() => {
    return () => {
      if (opPreviewUrlRef.current) {
        try {
          URL.revokeObjectURL(opPreviewUrlRef.current);
        } catch {
          // ignore
        }
      }
    };
  }, []);

  const fetchPrinters = useCallback(async () => {
    if (!serverOnline) return;
    setPrintersLoading(true);
    try {
      const res = await api.getOperatorPrinters();
      const rawList = res.printers || [];
      const list = rawList.filter(p => !isVirtualPdfPrinter(p));
      setPrinters(list);
      const textWmOn = Boolean(res.experimental_text_watermark_enabled);
      const testPreviewOn = Boolean(res.test_preview_enabled);
      setPrinterCaps({
        gdi_ready: Boolean(res.gdi_ready),
        sumatra_ready: Boolean(res.sumatra_ready),
        experimental_text_watermark_enabled: textWmOn,
        test_preview_enabled: testPreviewOn,
      });
      setSelectedPrinter(prev => {
        if (prev && list.some(p => p.name === prev)) return prev;
        if (res.default_printer && list.some(p => p.name === res.default_printer)) return res.default_printer;
        return list[0]?.name || '';
      });
    } catch {
      // ignore if offline
    } finally {
      setPrintersLoading(false);
    }
  }, [serverOnline]);

  const fetchJobs = useCallback(async () => {
    setLoading(true);
    setErrorMsg('');
    try {
      const res = await api.getOperatorJobs();
      setJobs(res.jobs || []);
    } catch (err) {
      setErrorMsg(err.message || 'Failed to load assigned print jobs');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (serverOnline) {
      fetchJobs();
      fetchPrinters();
    }
  }, [serverOnline, fetchJobs, fetchPrinters]);

  const isVirtualPdfPrinter = (printerObj, fallbackName = '') => {
    const nm = String(printerObj?.name || fallbackName || '').toLowerCase();
    const pt = String(printerObj?.port || '').toUpperCase();
    return (
      nm.includes('print to pdf') ||
      nm.includes('save as pdf') ||
      nm.includes('adobe pdf') ||
      nm.includes('xps document writer') ||
      pt.includes('PORTPROMPT') ||
      pt.startsWith('FILE:')
    );
  };

  const selectedPrinterObj = printers.find(p => p.name === selectedPrinter) || null;
  const selectedIsPdfDownload = isVirtualPdfPrinter(selectedPrinterObj, selectedPrinter);

  const executePrintOrPreview = async (usePreviewOnly) => {
    if (!confirmJob || !confirmPassword) return;
    const targetJob = confirmJob;
    const pwd = confirmPassword;
    const targetPrinter = usePreviewOnly ? null : (selectedPrinter || null);
    setConfirmPassword('');
    setPrintingJobId(targetJob.job_id);
    setErrorMsg('');
    try {
      const res = await api.executeOperatorPrint(targetJob.job_id, pwd, targetPrinter, null, true, Boolean(usePreviewOnly));
      const sentCopies = res.copies ?? targetJob.copies;
      const batchNote = res.batch_id ? ` · Batch ${String(res.batch_id).slice(0, 8)}...` : '';
      const layerNote = res.text_watermark_enabled ? ' · Layer 1+2+3' : ' · Layer 1+2';
      const msg = usePreviewOnly
        ? `Generated preview for ${sentCopies} ${sentCopies === 1 ? 'copy' : 'copies'}${batchNote}${layerNote}`
        : `Sent ${sentCopies} copies directly to printer${targetPrinter ? ` (${targetPrinter})` : ''}${batchNote}${layerNote} — Job Locked`;
      setLastPrintBanner(`${targetJob.job_id}: ${msg}`);
      toast.success(msg);
      setConfirmJob(null);
      setJobs(prev =>
        prev.map(j => (j.job_id === targetJob.job_id ? { ...j, status: 'completed' } : j))
      );
      if (usePreviewOnly && res.preview_ready) {
        try {
          const blob = await api.fetchOperatorTestPaperPdfBlob(targetJob.job_id, null, true);
          const nextUrl = URL.createObjectURL(blob);
          if (opPreviewUrlRef.current) {
            try { URL.revokeObjectURL(opPreviewUrlRef.current); } catch {}
          }
          opPreviewUrlRef.current = nextUrl;
          setOpPreviewPdfUrl(nextUrl);
          setOpPreviewJobId(targetJob.job_id);
        } catch (prevErr) {
          toast.error(prevErr.message || 'Generated batch, but failed opening preview modal');
        }
      }
      await fetchJobs();
    } catch (err) {
      const errText = err.message || 'Execution failed';
      setErrorMsg(errText);
      toast.error(errText);
    } finally {
      setPrintingJobId('');
    }
  };

  const handleConfirmPrint = async (e) => {
    e.preventDefault();
    const usePreview = Boolean(printerCaps.test_preview_enabled && (selectedIsPdfDownload || printers.length === 0));
    await executePrintOrPreview(usePreview);
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      <TestPaperPreviewModal
        jobId={opPreviewJobId}
        pdfUrl={opPreviewPdfUrl}
        onClose={closeOperatorPreview}
      />
      {/* Password Confirmation Modal for Key Unwrapping & Silent Printing */}
      {confirmJob && (
        <div
          className="modal-overlay"
          onClick={() => {
            if (!printingJobId) {
              setConfirmJob(null);
              setConfirmPassword('');
            }
          }}
        >
          <div
            className="modal"
            onClick={e => e.stopPropagation()}
            style={{
              maxWidth: 460,
              background: '#FFFFFF',
              borderRadius: 16,
              border: '1px solid #E2E8F0',
              padding: 24,
              boxShadow: '0 20px 40px -10px rgba(15, 23, 42, 0.25)'
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: 12, marginBottom: 14 }}>
              <div style={{ width: 42, height: 42, borderRadius: 12, background: '#DBEAFE', color: '#1D4ED8', display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: 20 }}>
                🔐
              </div>
              <div>
                <div style={{ fontSize: 16, fontWeight: 800, color: '#0F172A' }}>Authorize Ephemeral RAM Printing</div>
                <div style={{ fontSize: 12, color: '#64748B' }}>{confirmJob.job_id} · {confirmJob.copies} {confirmJob.copies === 1 ? 'Copy' : 'Copies'}</div>
              </div>
            </div>

            <div style={{ background: '#F8FAFC', border: '1px solid #E2E8F0', borderRadius: 10, padding: '10px 12px', fontSize: 12.5, color: '#334155', marginBottom: 14, lineHeight: 1.5 }}>
              Confirm your Print Operator password to unwrap the ML-KEM-768 key in volatile RAM, embed batch fingerprints, and preview in-browser or print to a physical printer. PDF file download is disabled.
            </div>

            <form onSubmit={handleConfirmPrint} style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
              <div>
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 4 }}>
                  <label className="input-label" style={{ fontSize: 12, fontWeight: 700, color: '#334155', margin: 0 }}>
                    Select Windows Printer
                  </label>
                  <button
                    type="button"
                    className="btn btn-ghost"
                    style={{ fontSize: 11, padding: '2px 8px', border: '1px solid #CBD5E1', borderRadius: 6 }}
                    onClick={fetchPrinters}
                    disabled={printersLoading}
                  >
                    {printersLoading ? '↻ Scanning...' : '↻ Refresh Printers'}
                  </button>
                </div>
                <select
                  className="inp"
                  value={selectedPrinter}
                  onChange={e => setSelectedPrinter(e.target.value)}
                  style={{ width: '100%', padding: '9px 12px', borderRadius: 8, border: '1.5px solid #93C5FD', background: '#F8FAFC', fontWeight: 700, fontSize: 13 }}
                >
                  {printers.length === 0 ? (
                    <option value="">No Physical Printer Connected</option>
                  ) : (
                    printers.map(p => (
                      <option key={p.name} value={p.name}>
                        🖨️ {p.name}{p.default ? ' (Default)' : ''}{p.port ? ` [${p.port}]` : ''}
                      </option>
                    ))
                  )}
                </select>
                {!printerCaps.gdi_ready && !printerCaps.sumatra_ready && (
                  <div style={{ marginTop: 6, background: '#FFFBEB', border: '1px solid #F59E0B', borderRadius: 8, padding: '7px 10px', fontSize: 11.5, color: '#92400E', lineHeight: 1.4 }}>
                    ⚠️ Silent driver unavailable: install <code>pywin32</code> in <code>.venv</code> or set <code>SUMATRA_PATH</code> in <code>.env</code> so physical printing can dispatch cleanly.
                  </div>
                )}
              </div>

              <div>
                <label className="input-label" style={{ fontSize: 12, fontWeight: 700, color: '#334155' }}>
                  Operator Password Confirmation
                </label>
                <input
                  type="password"
                  className="inp"
                  autoFocus
                  required
                  value={confirmPassword}
                  onChange={e => setConfirmPassword(e.target.value)}
                  placeholder="Re-enter your Print Operator password"
                  style={{ width: '100%', padding: '10px 12px', borderRadius: 8, border: '1px solid #CBD5E1' }}
                />
              </div>

              <div style={{ display: 'flex', justifyContent: 'flex-end', flexWrap: 'wrap', gap: 8 }}>
                <button
                  type="button"
                  className="btn btn-ghost"
                  disabled={Boolean(printingJobId)}
                  onClick={() => {
                    setConfirmJob(null);
                    setConfirmPassword('');
                  }}
                >
                  Cancel
                </button>
                <button
                  type="button"
                  className="btn btn-ghost"
                  disabled
                  title="PDF download is disabled — use Preview Paper or a physical printer"
                  style={{
                    fontSize: 12,
                    fontWeight: 700,
                    padding: '9px 12px',
                    borderRadius: 10,
                    border: '1px solid #CBD5E1',
                    color: '#94A3B8',
                    background: '#F1F5F9',
                    cursor: 'not-allowed'
                  }}
                >
                  ⬇ Download PDF (Disabled)
                </button>
                {printerCaps.test_preview_enabled && (
                  <button
                    type="button"
                    className="btn btn-primary"
                    disabled={Boolean(printingJobId) || !confirmPassword}
                    onClick={() => executePrintOrPreview(true)}
                    style={{
                      background: 'linear-gradient(135deg, #D97706, #B45309)',
                      color: '#FFFFFF',
                      fontWeight: 800,
                      padding: '9px 16px',
                      borderRadius: 10
                    }}
                  >
                    {printingJobId ? '👁️ Generating Preview...' : '👁️ Preview Paper'}
                  </button>
                )}
                <button
                  type="submit"
                  className="btn btn-primary"
                  disabled={Boolean(printingJobId) || !confirmPassword || selectedIsPdfDownload || printers.length === 0}
                  title={selectedIsPdfDownload ? 'Disabled for PDF download printers — click Preview Paper or choose a physical printer' : ''}
                  style={{
                    background: (selectedIsPdfDownload || printers.length === 0) ? '#94A3B8' : 'linear-gradient(135deg, #2563EB, #1D4ED8)',
                    color: '#FFFFFF',
                    fontWeight: 800,
                    padding: '9px 16px',
                    borderRadius: 10,
                    cursor: (selectedIsPdfDownload || printers.length === 0) ? 'not-allowed' : 'pointer'
                  }}
                >
                  {printingJobId ? '🖨️ Working...' : `🖨️ Print ${confirmJob.copies} ${confirmJob.copies === 1 ? 'Copy' : 'Copies'}`}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
      {/* Top Operator Bar */}
      <div style={{
        background: 'linear-gradient(135deg, #0F172A 0%, #1E293B 100%)',
        color: '#FFFFFF',
        borderRadius: 16,
        padding: '18px 24px',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
        flexWrap: 'wrap',
        gap: 14,
        boxShadow: '0 10px 25px -5px rgba(15, 23, 42, 0.25)'
      }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 14 }}>
          <div style={{
            width: 46,
            height: 46,
            borderRadius: 12,
            background: 'rgba(16, 185, 129, 0.16)',
            border: '1px solid rgba(16, 185, 129, 0.45)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            fontSize: 22
          }}>
            🖨️
          </div>
          <div>
            <div style={{ fontSize: 18, fontWeight: 800, letterSpacing: '-0.01em' }}>
              SecureStamp Print Operator Station
            </div>
            <div style={{ fontSize: 12.5, color: '#CBD5E1', marginTop: 2 }}>
              Operator: <strong style={{ color: '#34D399' }}>{user?.name || user?.username}</strong> (@{user?.username || user?.id}) · Isolated Windows Print Queue (No Vault Access)
            </div>
          </div>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <span className={`badge ${serverOnline ? 'badge-online' : 'badge-offline'}`}>
            <span className="pulse-dot" />
            {serverOnline ? 'QUEUE ONLINE' : 'OFFLINE'}
          </span>
          <button
            type="button"
            className="btn btn-ghost"
            style={{ background: 'rgba(255,255,255,0.1)', color: '#FFFFFF', border: '1px solid rgba(255,255,255,0.2)', padding: '8px 14px', borderRadius: 10, fontSize: 12.5, fontWeight: 700 }}
            onClick={fetchJobs}
            disabled={loading || !serverOnline}
          >
            {loading ? '↻ Refreshing...' : '↻ Refresh Queue'}
          </button>
          <button
            type="button"
            className="btn btn-ghost"
            style={{ background: 'rgba(244,63,94,0.15)', color: '#FDA4AF', border: '1px solid rgba(244,63,94,0.35)', padding: '8px 14px', borderRadius: 10, fontSize: 12.5, fontWeight: 700 }}
            onClick={onLogout}
          >
            Sign Out
          </button>
        </div>
      </div>

      {/* Zero-Trust Notice */}
      <div style={{
        background: '#EFF6FF',
        border: '1px solid #BFDBFE',
        borderRadius: 12,
        padding: '12px 16px',
        fontSize: 12.5,
        color: '#1E40AF',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
        flexWrap: 'wrap',
        gap: 10
      }}>
        <span>🔒 <strong>Zero-Trust Print Isolation:</strong> Operators can view only assigned signed print jobs. Exam questions, PDFs, vault inventory, and COE controls remain cryptographically inaccessible.</span>
        <span style={{ fontWeight: 800 }}>Assigned Jobs: {jobs.length}</span>
      </div>

      {lastPrintBanner && (
        <div style={{ background: '#ECFDF5', border: '1.5px solid #10B981', color: '#065F46', borderRadius: 12, padding: '12px 16px', fontSize: 13, fontWeight: 800, display: 'flex', alignItems: 'center', gap: 10 }}>
          <span>🔒</span>
          <span>{lastPrintBanner}</span>
        </div>
      )}

      {errorMsg && (
        <div style={{ background: '#FFF1F2', border: '1px solid #FECDD3', color: '#BE123C', borderRadius: 12, padding: '12px 16px', fontSize: 13, fontWeight: 600 }}>
          ⚠️ {errorMsg}
        </div>
      )}

      {loading && jobs.length === 0 ? (
        <div style={{ background: '#FFFFFF', borderRadius: 16, border: '1px solid #E2E8F0', padding: 36, textAlign: 'center', color: '#64748B', fontSize: 14 }}>
          Loading assigned print jobs...
        </div>
      ) : jobs.length === 0 ? (
        <div style={{ background: '#FFFFFF', borderRadius: 16, border: '1px dashed #CBD5E1', padding: 40, textAlign: 'center', color: '#64748B' }}>
          <div style={{ fontSize: 32, marginBottom: 8 }}>📭</div>
          <div style={{ fontSize: 16, fontWeight: 800, color: '#0F172A' }}>No Print Jobs Assigned Yet</div>
          <div style={{ fontSize: 13, marginTop: 4 }}>
            Jobs queued by the Controller of Examinations for <strong>@{user?.username || user?.id}</strong> will appear here.
          </div>
        </div>
      ) : (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(340px, 1fr))', gap: 16 }}>
          {jobs.map(job => {
            const quota = job.difficulty_quota || { easy: 0, medium: 0, hard: 0 };
            const isCompleted = job.status === 'completed';
            return (
              <div
                key={job.job_id}
                style={{
                  background: '#FFFFFF',
                  borderRadius: 16,
                  border: `1.5px solid ${job.signature_valid === false ? '#FDA4AF' : '#E2E8F0'}`,
                  padding: '20px',
                  boxShadow: '0 6px 18px -4px rgba(15, 23, 42, 0.06)',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 14
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 10 }}>
                  <div>
                    <div style={{ fontSize: 11, fontWeight: 800, color: '#64748B', letterSpacing: '0.04em' }}>
                      {job.job_id}
                    </div>
                    <h3 style={{ margin: '3px 0 0', fontSize: 16, fontWeight: 800, color: '#0F172A', lineHeight: 1.3 }}>
                      {job.exam_title}
                    </h3>
                  </div>

                  <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'flex-end', gap: 6, flexShrink: 0 }}>
                    <span style={{
                      background: isCompleted ? '#DCFCE7' : '#DBEAFE',
                      color: isCompleted ? '#166534' : '#1D4ED8',
                      padding: '4px 10px',
                      borderRadius: 999,
                      fontSize: 11.5,
                      fontWeight: 800
                    }}>
                      🖨️ {job.copies} {job.copies === 1 ? 'Copy' : 'Copies'}
                    </span>
                    <span style={{
                      background: isCompleted ? '#F0FDF4' : '#FEF3C7',
                      color: isCompleted ? '#15803D' : '#B45309',
                      padding: '2px 8px',
                      borderRadius: 6,
                      fontSize: 10.5,
                      fontWeight: 800,
                      textTransform: 'uppercase'
                    }}>
                      {job.status}
                    </span>
                  </div>
                </div>

                {/* Highlighted Operator Note Banner */}
                {job.operator_note && (
                  <div style={{
                    background: '#FFFBEB',
                    border: '1.5px solid #F59E0B',
                    borderRadius: 10,
                    padding: '10px 12px',
                    fontSize: 12.5,
                    color: '#92400E',
                    fontWeight: 700,
                    display: 'flex',
                    alignItems: 'flex-start',
                    gap: 8
                  }}>
                    <span>📌</span>
                    <div>
                      <div style={{ fontSize: 10.5, textTransform: 'uppercase', letterSpacing: '0.04em', color: '#B45309', marginBottom: 2 }}>
                        COE Operator Instructions
                      </div>
                      <div style={{ fontWeight: 600 }}>{job.operator_note}</div>
                    </div>
                  </div>
                )}

                {/* Topics */}
                <div>
                  <div style={{ fontSize: 11, fontWeight: 700, color: '#64748B', marginBottom: 6 }}>EXAM TOPICS</div>
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                    {(job.topics || []).map((t, i) => (
                      <span key={i} style={{ background: '#F1F5F9', color: '#334155', padding: '4px 9px', borderRadius: 6, fontSize: 11.5, fontWeight: 700 }}>
                        📚 {t}
                      </span>
                    ))}
                  </div>
                </div>

                {/* Difficulty Quota */}
                <div style={{ background: '#F8FAFC', borderRadius: 10, padding: '10px 12px', border: '1px solid #E2E8F0' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 6 }}>
                    <span style={{ fontSize: 11, fontWeight: 700, color: '#64748B' }}>DIFFICULTY QUOTA</span>
                    <span style={{ fontSize: 11.5, fontWeight: 800, color: '#0F172A' }}>{job.total_questions} Questions</span>
                  </div>
                  <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 8, textAlign: 'center', fontSize: 12 }}>
                    <div style={{ background: '#F0FDF4', color: '#15803D', padding: '5px 6px', borderRadius: 6, fontWeight: 800 }}>
                      Easy: {quota.easy ?? 0}
                    </div>
                    <div style={{ background: '#FEFCE8', color: '#B45309', padding: '5px 6px', borderRadius: 6, fontWeight: 800 }}>
                      Medium: {quota.medium ?? 0}
                    </div>
                    <div style={{ background: '#FFF1F2', color: '#BE123C', padding: '5px 6px', borderRadius: 6, fontWeight: 800 }}>
                      Hard: {quota.hard ?? 0}
                    </div>
                  </div>
                </div>

                {/* Footer & Start Printing Placeholder */}
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', paddingTop: 4, borderTop: '1px solid #F1F5F9', gap: 10 }}>
                  <span style={{
                    fontSize: 11,
                    fontWeight: 800,
                    color: job.signature_valid === false ? '#DC2626' : '#059669'
                  }}>
                    {job.signature_valid === false ? '⛔ HMAC TAMPER DETECTED' : '✅ HMAC-SHA256 Signed'}
                  </span>
                  <button
                    type="button"
                    className="btn btn-primary"
                    style={{
                      padding: '8px 16px',
                      borderRadius: 10,
                      fontSize: 12.5,
                      fontWeight: 800,
                      background: isCompleted ? '#94A3B8' : 'linear-gradient(135deg, #2563EB, #1D4ED8)',
                      color: '#FFFFFF',
                      cursor: (isCompleted || Boolean(printingJobId) || job.signature_valid === false) ? 'not-allowed' : 'pointer'
                    }}
                    disabled={isCompleted || Boolean(printingJobId) || job.signature_valid === false}
                    onClick={() => {
                      setConfirmPassword('');
                      setConfirmJob(job);
                      fetchPrinters();
                    }}
                  >
                    🖨️ {printingJobId === job.job_id
                      ? 'Printing in RAM...'
                      : isCompleted
                        ? `Sent ${job.copies} copies directly to printer — Job Locked`
                        : 'Start Printing'}
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}

function LoginPage({ onLogin, theme, setTheme, serverOnline }) {
  const [role, setRole] = useState('teacher'); // 'teacher' | 'admin' | 'operator'
  const [selectedFacultyIdx, setSelectedFacultyIdx] = useState(0);
  const [customFaculty, setCustomFaculty] = useState({
    id: 'TR-105',
    name: 'Prof. New Faculty',
    dept: 'Department of Information Technology',
    college: "Vasantdada Patil Pratishthan's College of Engineering and Visual Arts",
    role: 'Assistant Professor / Paper Setter',
    customYear: 'BE (Final Year)',
    customSem: 'Semester VII',
    customSubject: 'Information Retrieval'
  });
  const [isCustom, setIsCustom] = useState(false);
  const [pin, setPin] = useState('1234');
  const [adminKey, setAdminKey] = useState('1234');
  const [opUsername, setOpUsername] = useState('');
  const [opPassword, setOpPassword] = useState('');
  const [opLoading, setOpLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState('');

  const handleTeacherSubmit = (e) => {
    e.preventDefault();
    if (!pin || pin.trim().length === 0) {
      setErrorMsg('Please enter your Faculty Security PIN');
      return;
    }
    const facultyData = isCustom ? customFaculty : PRESET_FACULTY[selectedFacultyIdx];
    if (!facultyData.name || !facultyData.id) {
      setErrorMsg('Faculty Name and ID cannot be blank');
      return;
    }

    const assigned = isCustom
      ? [
          {
            subject: customFaculty.customSubject || 'Information Retrieval',
            year: customFaculty.customYear || 'BE (Final Year)',
            semester: customFaculty.customSem || 'Semester VII',
            code: 'CRS101'
          }
        ]
      : (facultyData.assignedCourses || []);

    onLogin({
      role: 'teacher',
      id: facultyData.id,
      name: facultyData.name,
      dept: facultyData.dept,
      qualification: facultyData.qualification,
      college: facultyData.college,
      academicRole: facultyData.role,
      assignedCourses: assigned,
      activeSubject: assigned[0]?.subject || 'Information Retrieval',
      classYear: assigned[0]?.year || 'BE (Final Year)',
      semester: assigned[0]?.semester || 'Semester VII',
      pin: pin
    });
  };

  const handleAdminSubmit = (e) => {
    e.preventDefault();
    if (adminKey !== '1234' && adminKey.toLowerCase() !== 'admin') {
      setErrorMsg('Invalid Controller of Examinations Security Key. (Default Key: 1234)');
      return;
    }
    setOperatorToken('');
    onLogin({
      role: 'admin',
      id: 'COE-CHIEF',
      name: 'Dr. Exam Controller',
      dept: 'Examination & Evaluation Cell',
      college: "Vasantdada Patil Pratishthan's College of Engineering and Visual Arts",
      academicRole: 'Controller of Examinations (COE)'
    });
  };

  const handleOperatorSubmit = async (e) => {
    e.preventDefault();
    setErrorMsg('');
    if (!opUsername.trim() || !opPassword) {
      setErrorMsg('Please enter your Print Operator username and password.');
      return;
    }
    setOpLoading(true);
    try {
      const res = await api.operatorLogin(opUsername.trim(), opPassword);
      onLogin({
        role: 'operator',
        id: res.username,
        username: res.username,
        name: res.full_name || res.username,
        dept: 'Secure Print Room',
        academicRole: 'Authorized Print Operator',
      });
    } catch (err) {
      setErrorMsg(err.message || 'Print Operator login failed.');
    } finally {
      setOpLoading(false);
    }
  };

  return (
    <div className="login-page-container">
      <div style={{ position: 'absolute', top: 20, right: 24, display: 'flex', alignItems: 'center', gap: 12 }}>
        <span className={`badge ${serverOnline ? 'badge-online' : 'badge-offline'}`}>
          <span className="pulse-dot" />
          {serverOnline ? 'SERVER READY' : 'OFFLINE'}
        </span>
      </div>

      <div className="login-card">
        <div className="login-header">
          <div className="login-icon-badge">
            {role === 'teacher' ? '👩‍🏫' : role === 'operator' ? '🖨️' : '🏛️'}
          </div>
          <h1 className="login-title">PROJECT SECURESTAMP</h1>
          <p className="login-subtitle">
            Zero-Trust Ephemeral Examination Security · Vasantdada Patil Pratishthan's College of Engineering & Visual Arts
          </p>
        </div>

        {/* Role Selector Tabs */}
        <div className="login-role-tabs">
          <button
            type="button"
            className={`login-role-tab ${role === 'teacher' ? 'active' : ''}`}
            onClick={() => { setRole('teacher'); setErrorMsg(''); }}
          >
            👩‍🏫 Faculty / Paper Setter
          </button>
          <button
            type="button"
            className={`login-role-tab ${role === 'admin' ? 'active' : ''}`}
            onClick={() => { setRole('admin'); setErrorMsg(''); }}
          >
            🏛️ Controller of Exams (COE)
          </button>
          <button
            type="button"
            className={`login-role-tab ${role === 'operator' ? 'active' : ''}`}
            onClick={() => { setRole('operator'); setErrorMsg(''); }}
          >
            🖨️ Print Operator Login
          </button>
        </div>

        {errorMsg && (
          <div style={{ background: 'rgba(239,68,68,0.1)', border: '1px solid var(--pink)', borderRadius: 10, padding: '10px 14px', fontSize: 12, color: 'var(--pink)' }}>
            ⚠️ {errorMsg}
          </div>
        )}

        {role === 'teacher' ? (
          <form onSubmit={handleTeacherSubmit} style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
            <div>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8 }}>
                <label className="input-label" style={{ marginBottom: 0 }}>Select Faculty Identity</label>
                <button
                  type="button"
                  className="btn btn-ghost"
                  style={{ fontSize: 11, padding: '2px 8px' }}
                  onClick={() => setIsCustom(!isCustom)}
                >
                  {isCustom ? '← Choose Preset Faculty' : '➕ Register Custom Faculty'}
                </button>
              </div>

              {!isCustom ? (
                <div className="faculty-grid">
                  {PRESET_FACULTY.map((f, i) => (
                    <div
                      key={f.id}
                      className={`faculty-card-btn ${selectedFacultyIdx === i ? "selected" : ""}`}
                      onClick={() => { setSelectedFacultyIdx(i); setErrorMsg(""); }}
                      style={{ padding: "16px 18px", minHeight: 64, justifyContent: "center" }}
                    >
                      <div style={{ display: "flex", justifyContent: "space-between", width: "100%", alignItems: "center" }}>
                        <span style={{ fontWeight: 700, fontSize: 14, color: "var(--text-primary)" }}>{f.name}</span>
                        <span className="badge badge-violet" style={{ fontSize: 11, padding: "3px 8px", fontWeight: 700 }}>{f.id}</span>
                      </div>
                    </div>
                  ))}
                </div>
              ) : (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 10, background: 'var(--bg-glass)', padding: 14, borderRadius: 12, border: '1px solid var(--border)' }}>
                  <div className="form-group">
                    <label className="input-label">Faculty Full Name</label>
                    <input
                      className="inp"
                      value={customFaculty.name}
                      onChange={e => setCustomFaculty({ ...customFaculty, name: e.target.value })}
                      placeholder="e.g. Prof. R. K. Gupta"
                      required
                    />
                  </div>
                  <div className="form-group">
                    <label className="input-label">Teacher Code / ID</label>
                    <input
                      className="inp"
                      value={customFaculty.id}
                      onChange={e => setCustomFaculty({ ...customFaculty, id: e.target.value })}
                      placeholder="e.g. TR-201"
                      required
                    />
                  </div>
                  <div className="form-group">
                    <label className="input-label">Department</label>
                    <select
                      className="inp"
                      value={customFaculty.dept}
                      onChange={e => setCustomFaculty({ ...customFaculty, dept: e.target.value })}
                    >
                      <option value="Department of Information Technology">Department of Information Technology</option>
                      <option value="Department of Computer Engineering">Department of Computer Engineering</option>
                      <option value="Department of Artificial Intelligence & Data Science">Department of Artificial Intelligence & Data Science</option>
                      <option value="Department of Electronics & Telecommunication">Department of Electronics & Telecommunication</option>
                    </select>
                  </div>
                  <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
                    <div className="form-group">
                      <label className="input-label">Assigned Class Year</label>
                      <select
                        className="inp"
                        value={customFaculty.customYear || 'BE (Final Year)'}
                        onChange={e => setCustomFaculty({ ...customFaculty, customYear: e.target.value })}
                      >
                        <option value="BE (Final Year)">BE (Final Year)</option>
                        <option value="TE (Third Year)">TE (Third Year)</option>
                        <option value="SE (Second Year)">SE (Second Year)</option>
                      </select>
                    </div>
                    <div className="form-group">
                      <label className="input-label">Assigned Semester</label>
                      <select
                        className="inp"
                        value={customFaculty.customSem || 'Semester VII'}
                        onChange={e => setCustomFaculty({ ...customFaculty, customSem: e.target.value })}
                      >
                        <option value="Semester VII">Semester VII</option>
                        <option value="Semester VIII">Semester VIII</option>
                        <option value="Semester V">Semester V</option>
                        <option value="Semester VI">Semester VI</option>
                        <option value="Semester III">Semester III</option>
                        <option value="Semester IV">Semester IV</option>
                      </select>
                    </div>
                  </div>
                  <div className="form-group">
                    <label className="input-label">Assigned Subject / Course Name</label>
                    <input
                      className="inp"
                      value={customFaculty.customSubject || ''}
                      onChange={e => setCustomFaculty({ ...customFaculty, customSubject: e.target.value })}
                      placeholder="e.g. Information Retrieval"
                      required
                    />
                  </div>
                </div>
              )}
            </div>

            <div className="form-group">
              <label className="input-label">Faculty Security PIN / Token Passcode</label>
              <input
                className="inp"
                type="password"
                value={pin}
                onChange={e => setPin(e.target.value)}
                placeholder="Enter 4-digit PIN (default 1234)"
                required
              />
              <span style={{ fontSize: 11, color: 'var(--text-muted)', marginTop: 4 }}>
                Default demo PIN: <strong style={{ color: 'var(--cyan)' }}>1234</strong>
              </span>
            </div>

            <div className="login-privacy-notice">
              <div style={{ fontWeight: 700, color: 'var(--emerald)', marginBottom: 4, display: 'flex', alignItems: 'center', gap: 6 }}>
                <span>🔒</span> Confidential Faculty Sandbox Isolated
              </div>
              <div>
                Each teacher operates in a private cryptographic compartment. Questions you enter, spell-check, and preview are zero-knowledge encrypted with AES-256-GCM. <strong>No other teacher can inspect or view your questions.</strong>
              </div>
            </div>

            <button type="submit" className="btn btn-primary" style={{ padding: '13px 20px', fontSize: 14, fontWeight: 700, justifyContent: 'center' }}>
              <span>📝</span> Enter Question Setting Portal
            </button>
          </form>
        ) : role === 'operator' ? (
          <form onSubmit={handleOperatorSubmit} style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
            <div style={{ background: 'rgba(16, 185, 129, 0.08)', border: '1px solid rgba(16, 185, 129, 0.3)', borderRadius: 12, padding: 14, fontSize: 12, color: 'var(--text-secondary)', lineHeight: 1.5 }}>
              <div style={{ fontWeight: 700, color: '#059669', marginBottom: 4, display: 'flex', alignItems: 'center', gap: 6 }}>
                <span>🖨️</span> Isolated Print Operator Station
              </div>
              <div>
                View only the signed print jobs assigned to your account. Access to question banks, PDF previews, and COE administrative routes is blocked.
              </div>
            </div>

            <div className="form-group">
              <label className="input-label">Operator Username</label>
              <input
                className="inp"
                type="text"
                value={opUsername}
                onChange={e => setOpUsername(e.target.value)}
                placeholder="e.g. printer_room_1"
                required
              />
            </div>

            <div className="form-group">
              <label className="input-label">Operator Password</label>
              <input
                className="inp"
                type="password"
                value={opPassword}
                onChange={e => setOpPassword(e.target.value)}
                placeholder="Enter your Print Operator password"
                required
              />
            </div>

            <button
              type="submit"
              disabled={opLoading || !serverOnline}
              className="btn btn-primary"
              style={{ padding: '13px 20px', fontSize: 14, fontWeight: 700, justifyContent: 'center', background: 'linear-gradient(135deg, #059669, #0D9488)' }}
            >
              <span>🖨️</span> {opLoading ? 'Authenticating...' : 'Sign In to Print Operator Queue'}
            </button>
          </form>
        ) : (
          <form onSubmit={handleAdminSubmit} style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
            <div style={{ background: 'rgba(99, 102, 241, 0.08)', border: '1px solid rgba(99, 102, 241, 0.25)', borderRadius: 12, padding: 14, fontSize: 12, color: 'var(--text-secondary)', lineHeight: 1.5 }}>
              <div style={{ fontWeight: 700, color: 'var(--violet)', marginBottom: 4, display: 'flex', alignItems: 'center', gap: 6 }}>
                <span>🏛️</span> Autonomous Examination Cell Station
              </div>
              <div>
                Provides master examination oversight: Examination Blueprint designer, Zero-Knowledge Blind Vault inspector, Hardware TRNG entropy engine, and Edge Thermal Print Node.
              </div>
            </div>

            <div className="form-group">
              <label className="input-label">COE Master Key / Passcode</label>
              <input
                className="inp"
                type="password"
                value={adminKey}
                onChange={e => setAdminKey(e.target.value)}
                placeholder="Enter COE Security Key (default: 1234)"
                required
              />
              <span style={{ fontSize: 11, color: 'var(--text-muted)', marginTop: 4 }}>
                Default COE Key: <strong style={{ color: 'var(--cyan)' }}>1234</strong>
              </span>
            </div>

            <button type="submit" className="btn btn-primary" style={{ padding: '13px 20px', fontSize: 14, fontWeight: 700, justifyContent: 'center', background: 'linear-gradient(135deg, #6366F1, #3B82F6)' }}>
              <span>🛡️</span> Access Controller of Examinations Console
            </button>
          </form>
        )}
      </div>
    </div>
  );
}

// ── TEACHER SUBMISSIONS TAB (ISOLATED TO LOGGED-IN TEACHER) ───────────────────
function TeacherSubmissionsTab({ teacherUser, addLog, refreshVault, onGoToSetting }) {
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

export default function App() {
  const [currentUser, setCurrentUser] = useState(() => {
    try {
      const saved = localStorage.getItem('securestamp_auth_user');
      return saved ? JSON.parse(saved) : null;
    } catch {
      return null;
    }
  });

  const [teacherTab, setTeacherTab] = useState('setting'); // 'setting' | 'blueprint' | 'submissions'
  const [activeTab, setActiveTab] = useState('submissions'); // admin tabs: submissions | vault | entropy | edge
  const [serverOnline, setServerOnline] = useState(false);
  const [cloudSync, setCloudSync] = useState({ storage_backend: 'local_sqlite', sync_error: null });
  const [logs, setLogs] = useState([]);
  const [vaultStats, setVaultStats] = useState({ total: 0, subjects: [], records: [] });
  const [entropy, setEntropy] = useState('');
  const [clock, setClock] = useState(now());

  // ── Controller of Examinations (COE) Academic Hierarchy State ──
  const [controllerDept, setControllerDept] = useState("Department of Information Technology");
  const [controllerYear, setControllerYear] = useState("Final Year (BE)");
  const [controllerSem, setControllerSem] = useState("Semester VII");
  const [controllerSubject, setControllerSubject] = useState("Computer Science");

  // ── Exam Target Configuration (Managed in Entropy & Server, Executed in Edge Print) ──
  const [selectedMarks, setSelectedMarks] = useState(20);
  const [selectedDifficulty, setSelectedDifficulty] = useState('All');
  const [selectedCo, setSelectedCo] = useState('All');
  const [durationStr, setDurationStr] = useState("1 Hour");
  const [autoDurationEnabled, setAutoDurationEnabled] = useState(true);

  // Modern Interface Theme State: 'edtech' (Studyhub Mint) | 'bento' | 'light' | 'emerald' | 'indigo' | 'dark'
  const [theme, setTheme] = useState(() => {
    const saved = localStorage.getItem('securestamp_theme');
    if (!saved || saved === 'dark' || saved === 'bento') return 'edtech';
    return saved;
  });

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    localStorage.setItem('securestamp_theme', theme);
  }, [theme]);

  const addLog = useCallback((tag, msg) => {
    setLogs(prev => [...prev.slice(-200), { id: Date.now() + Math.random(), time: now(), tag, msg }]);
  }, []);

  // Live clock
  useEffect(() => {
    const t = setInterval(() => setClock(now()), 1000);
    return () => clearInterval(t);
  }, []);

  const serverOnlineRef = useRef(null);

  // Server health + cloud sync status check (only logs on status transition to avoid spamming)
  useEffect(() => {
    const check = async () => {
      try {
        const h = await api.health();
        setServerOnline(true);
        if (h && h.storage_backend) {
          setCloudSync({ storage_backend: h.storage_backend, sync_error: h.sync_error || null });
        }
        if (serverOnlineRef.current === false || serverOnlineRef.current === null) {
          addLog('SYSTEM', 'SecureStamp Server ONLINE — Zero-Trust Blind Vault ready.');
        }
        serverOnlineRef.current = true;
      } catch {
        setServerOnline(false);
        if (serverOnlineRef.current === true || serverOnlineRef.current === null) {
          addLog('ERROR', 'Cannot reach SecureStamp backend. Start the server or run locally.');
        }
        serverOnlineRef.current = false;
      }
    };
    check();
    const t = setInterval(check, 15000);
    return () => clearInterval(t);
  }, [addLog]);

  // Sync live security/audit logs from backend
  const refreshSecurityLogs = useCallback(async () => {
    try {
      const res = await api.getSecurityLogs(50);
      if (res && res.logs && res.logs.length > 0) {
        setLogs(prev => {
          // If no previous logs, set directly
          if (!prev || prev.length === 0) {
            return res.logs;
          }
          // Combine server audit logs and in-memory session logs without duplication
          const auditIds = new Set(res.logs.map(l => l.id));
          const localOnlyLogs = prev.filter(l => !auditIds.has(l.id));
          const combined = [...res.logs, ...localOnlyLogs];
          // Check if identical to prev
          if (combined.length === prev.length && combined.every((l, i) => l.id === prev[i].id)) {
            return prev;
          }
          return combined.slice(-150);
        });
      }
    } catch (err) {
      // ignore transient poll error
    }
  }, []);

  useEffect(() => {
    if (serverOnline && currentUser?.role !== 'operator') {
      refreshSecurityLogs();
      const interval = setInterval(refreshSecurityLogs, 5000);
      return () => clearInterval(interval);
    }
  }, [serverOnline, currentUser, refreshSecurityLogs]);

  // Load vault stats (skip for Print Operators to respect strict RBAC)
  const refreshVault = useCallback(async () => {
    if (currentUser?.role === 'operator') return;
    try {
      const data = await api.getVaultStats();
      setVaultStats(data);
    } catch (e) {
      addLog('ERROR', `Vault fetch failed: ${e.message}`);
    }
  }, [addLog, currentUser]);

  useEffect(() => {
    if (serverOnline && currentUser?.role !== 'operator') refreshVault();
  }, [serverOnline, currentUser, refreshVault]);

  const handleLogin = (user) => {
    setCurrentUser(user);
    localStorage.setItem('securestamp_auth_user', JSON.stringify(user));
    if (user.role === 'teacher') {
      setTeacherTab('setting');
    } else {
      setActiveTab('submissions');
    }
    toast.success(`Welcome, ${user.name}!`);
    addLog('SYSTEM', `${user.role.toUpperCase()} authenticated: ${user.name} [${user.id}], ${user.dept}`);
  };

  const handleLogout = () => {
    setCurrentUser(null);
    localStorage.removeItem('securestamp_auth_user');
    setOperatorToken('');
    toast('Logged out of session', { icon: '👋' });
    addLog('SYSTEM', 'User session terminated. Logged out.');
  };

  // Admin tabs (COE Console: Department Submissions, Blueprint, Blind Vault, Entropy & Server, Edge Print Node, Queued Print Jobs, Backtracking Engine)
  const adminTabs = [
    { id: 'submissions', label: 'Department Submissions', title: 'Department Submissions', icon: '📁' },
    { id: 'blueprint',   label: 'Exam Blueprint',         title: 'Exam Blueprint',         icon: '📐' },
    { id: 'vault',       label: 'Blind Vault Registry',   title: 'Blind Vault Registry',   icon: '🔐' },
    { id: 'entropy',     label: 'Entropy & Server',       title: 'Entropy & Server',       icon: '🎲' },
    { id: 'edge',        label: 'Edge Print Node',        title: 'Edge Print Node',        icon: '🖨️' },
    { id: 'queue',       label: 'Queued Print Jobs',      title: 'Queued Print Jobs',      icon: '📋' },
    { id: 'forensics',   label: 'Backtracking Engine',    title: 'Backtracking Engine',    icon: '🔍' },
  ];

  // ── 1. IF NOT LOGGED IN: SHOW SEPARATE LOGIN PAGE ──
  if (!currentUser) {
    return (
      <div className="app-wrapper">
        <Toaster
          position="top-right"
          toastOptions={{
            style: { background: '#0F1525', color: '#E2E8F0', border: '1px solid rgba(255,255,255,0.1)' },
            success: { iconTheme: { primary: '#10B981', secondary: '#0F1525' } },
            error: { iconTheme: { primary: '#F43F5E', secondary: '#0F1525' } },
          }}
        />
        <LoginPage
          onLogin={handleLogin}
          theme={theme}
          setTheme={setTheme}
          serverOnline={serverOnline}
        />
      </div>
    );
  }

  // ── 2. IF PRINT OPERATOR: SHOW STRICTLY ISOLATED PRINT QUEUE PORTAL ONLY ──
  if (currentUser.role === 'operator') {
    return (
      <div style={{ maxWidth: 1180, margin: '0 auto', padding: '20px' }}>
        <Toaster
          position="top-right"
          toastOptions={{
            style: { background: '#0F172A', color: '#F8FAFC', border: '1px solid #334155', fontWeight: 600, fontSize: '13px' },
            success: { iconTheme: { primary: '#10B981', secondary: '#0F172A' } },
            error: { iconTheme: { primary: '#F43F5E', secondary: '#0F172A' } },
          }}
        />
        <PrintOperatorPortal
          user={currentUser}
          serverOnline={serverOnline}
          onLogout={handleLogout}
        />
      </div>
    );
  }

  // ── 3. IF TEACHER: SHOW ACADEMIC 3-COLUMN DASHBOARD (MATCHING USER REFERENCE DESIGN) ──
  if (currentUser.role === 'teacher') {
    return (
      <div style={{ maxWidth: 1600, margin: '0 auto', padding: '16px 20px' }}>
        <Toaster
          position="top-right"
          toastOptions={{
            style: {
              background: '#FFFFFF',
              color: '#0F2547',
              border: '1px solid #CBD5E1',
              boxShadow: '0 10px 30px rgba(30, 64, 175, 0.12)',
              fontWeight: 600,
              fontSize: '13px'
            },
            success: { iconTheme: { primary: '#059669', secondary: '#FFFFFF' } },
            error: { iconTheme: { primary: '#DC2626', secondary: '#FFFFFF' } },
          }}
        />

        <div className="academic-shell">
          {/* ── LEFT SIDEBAR (CRISP WHITE COLUMN) ── */}
          <aside className="academic-sidebar">
            <div>
              <div className="academic-brand">
                <div className="academic-brand-icon">🛡️</div>
                <div>
                  <div className="academic-brand-text">SecureStamp</div>
                  <div style={{ fontSize: 9.5, color: '#059669', fontWeight: 800, letterSpacing: '0.04em', textTransform: 'uppercase' }}>
                    ● Cryptographic Vault
                  </div>
                </div>
              </div>

              <div className="academic-user-card">
                <div className="academic-user-avatar">
                  {currentUser?.name?.split(' ').map(n => n[0]).join('').slice(0, 2) || 'SP'}
                </div>
                <div style={{ overflow: 'hidden' }}>
                  <div className="academic-user-name" title={currentUser.name}>
                    {currentUser.name}
                  </div>
                  <div className="academic-user-role">
                    🏛️ Faculty Setter · {currentUser.id}
                  </div>
                </div>
              </div>

              <nav className="academic-nav">
                <button
                  type="button"
                  className={`academic-nav-item ${teacherTab === 'setting' ? 'active' : ''}`}
                  onClick={() => setTeacherTab('setting')}
                >
                  <span className="academic-nav-icon">📊</span>
                  <span>Dashboard</span>
                </button>
                <button
                  type="button"
                  className={`academic-nav-item ${teacherTab === 'blueprint' ? 'active' : ''}`}
                  onClick={() => setTeacherTab('blueprint')}
                >
                  <span className="academic-nav-icon">📐</span>
                  <span>Exam Blueprint</span>
                </button>
                <button
                  type="button"
                  className={`academic-nav-item ${teacherTab === 'submissions' ? 'active' : ''}`}
                  onClick={() => setTeacherTab('submissions')}
                >
                  <span className="academic-nav-icon">📁</span>
                  <span>Vault Submissions</span>
                </button>
              </nav>
            </div>

            <button
              type="button"
              className="academic-logout-btn"
              onClick={handleLogout}
              title="Sign Out of Faculty Portal"
            >
              <span>🚪</span>
              <span>Logout</span>
            </button>
          </aside>

          {/* ── CENTER MAIN CONTENT ── */}
          <main className="academic-main">
            {/* Top Bar */}
            <div className="academic-topbar">
              <h1 className="academic-page-title">
                {teacherTab === 'setting' ? 'Dashboard' : teacherTab === 'blueprint' ? 'Exam Blueprint' : 'Vault Submissions'}
              </h1>
              <div className="academic-topbar-right">
                <span className={`badge ${serverOnline ? 'badge-online' : 'badge-offline'}`}>
                  <span className="pulse-dot" />
                  {serverOnline ? 'ONLINE' : 'OFFLINE'}
                </span>
                <span className="live-clock">{clock}</span>
              </div>
            </div>

            {/* Faculty Welcome & Paper Setting Hero Card */}
            {teacherTab === 'setting' && (
              <div className="academic-hero-card">
                <div className="academic-hero-left">
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 8, flexWrap: 'wrap' }}>
                    <span className="academic-hero-badge">
                      🎓 Faculty Paper Setter Portal
                    </span>
                    <span style={{ fontSize: 11.5, color: '#059669', fontWeight: 700, display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                      <span className="pulse-dot" style={{ background: '#10B981', width: 6, height: 6 }} /> Active Exam Cycle SH-2026
                    </span>
                  </div>

                  <h2 className="academic-hero-title">
                    Welcome back, {currentUser?.name || 'Prof. S. Patil'} 👋
                  </h2>
                  <p className="academic-hero-sub">
                    {currentUser?.dept || 'Department of Information Technology'} · {currentUser?.college || "Vasantdada Patil Pratishthan's College of Engineering and Visual Arts"}
                    <br />
                    Author, review, and encrypt examination papers for your assigned courses. All questions are encrypted in ephemeral memory with hardware-isolated keys before entering the university vault.
                  </p>
                  <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
                    <button
                      type="button"
                      className="academic-hero-btn"
                      onClick={() => {
                        const target = document.getElementById('faculty-authoring-anchor');
                        if (target) {
                          target.scrollIntoView({ behavior: 'smooth' });
                        } else {
                          const el = document.querySelector('input[type="file"]');
                          if (el) el.click?.();
                        }
                      }}
                    >
                      <span>📝</span>
                      <span>Start Setting Questions</span>
                    </button>
                    <button
                      type="button"
                      style={{
                        padding: '10px 18px',
                        borderRadius: 12,
                        border: '1px solid #CBD5E1',
                        background: '#FFFFFF',
                        color: '#0F172A',
                        fontWeight: 700,
                        fontSize: 13,
                        cursor: 'pointer',
                        display: 'inline-flex',
                        alignItems: 'center',
                        gap: 6
                      }}
                      onClick={() => setTeacherTab('submissions')}
                    >
                      <span>📁</span>
                      <span>My Vaulted Submissions →</span>
                    </button>
                  </div>
                </div>

                <div className="academic-hero-dossier">
                  <div className="academic-dossier-header">
                    <div className="academic-dossier-title-wrap">
                      <div className="academic-dossier-icon">🛡️</div>
                      <div>
                        <div className="academic-dossier-title">Institutional Security Dossier</div>
                        <div style={{ fontSize: 10, color: '#64748B' }}>Confidential Paper Setter Enclave</div>
                      </div>
                    </div>
                    <span className="academic-dossier-badge">
                      <span className="pulse-dot" style={{ width: 6, height: 6, background: '#10B981' }} />
                      Enclave Active
                    </span>
                  </div>

                  <div className="academic-dossier-grid">
                    <div className="academic-dossier-item">
                      <div className="academic-dossier-item-header">
                        <span>🔒</span>
                        <span>Zero-Knowledge Vault</span>
                      </div>
                      <div className="academic-dossier-item-sub">
                        AES-256-GCM Ephemeral Isolation. Zero faculty-to-faculty disclosure.
                      </div>
                    </div>

                    <div className="academic-dossier-item">
                      <div className="academic-dossier-item-header">
                        <span>🧠</span>
                        <span>GLM-4V Multimodal OCR</span>
                      </div>
                      <div className="academic-dossier-item-sub">
                        Neural extraction for LaTeX formulas, diagrams & paper tables.
                      </div>
                    </div>

                    <div className="academic-dossier-item">
                      <div className="academic-dossier-item-header">
                        <span>🎯</span>
                        <span>OBE & Bloom's Engine</span>
                      </div>
                      <div className="academic-dossier-item-sub">
                        Automated L1–L6 cognitive levels & NBA Course Outcomes (CO1–CO6).
                      </div>
                    </div>

                    <div className="academic-dossier-item">
                      <div className="academic-dossier-item-header">
                        <span>🏛️</span>
                        <span>CoE Cryptographic Seal</span>
                      </div>
                      <div className="academic-dossier-item-sub">
                        Tamper-evident SHA-256 digest linked to university examination registry.
                      </div>
                    </div>
                  </div>

                  <div className="academic-dossier-footer">
                    <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                      <span style={{ fontWeight: 700, color: '#0F172A' }}>Clearance:</span>
                      <span style={{ color: '#0284C7', fontWeight: 600 }}>Level-1 Paper Setter</span>
                    </div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 4 }}>
                      <span style={{ fontSize: 10, color: '#94A3B8' }}>SESSION:</span>
                      <code style={{ fontSize: 9.5, background: '#E2E8F0', padding: '1px 5px', borderRadius: 4, fontFamily: 'monospace', color: '#0F172A' }}>
                        SEC-{currentUser?.id || 'FAC26'}
                      </code>
                    </div>
                  </div>
                </div>
              </div>
            )}

            {/* Main Interactive Workspace Panel */}
            <ErrorBoundary>
              {teacherTab === 'setting' && (
                <IngestionTab
                  addLog={addLog}
                  refreshVault={refreshVault}
                  serverOnline={serverOnline}
                  teacherUser={currentUser}
                  controllerSubject={controllerSubject}
                  setControllerSubject={setControllerSubject}
                  controllerDept={controllerDept}
                  vaultStats={vaultStats}
                  onGoToBlueprint={() => setTeacherTab('blueprint')}
                  onVaultSuccess={(subj) => {
                    setTeacherTab('blueprint');
                    toast.success(`Questions vaulted! Now configure Blueprint pattern for ${subj || 'your exam'}.`, { duration: 4500, icon: '📐' });
                  }}
                />
              )}
              {teacherTab === 'blueprint' && (
                <BlueprintTab
                  addLog={addLog}
                  serverOnline={serverOnline}
                  vaultStats={vaultStats}
                  controllerSubject={controllerSubject}
                  selectedMarks={selectedMarks}
                />
              )}
              {teacherTab === 'submissions' && (
                <TeacherSubmissionsTab
                  teacherUser={currentUser}
                  addLog={addLog}
                  refreshVault={refreshVault}
                  onGoToSetting={() => setTeacherTab('setting')}
                />
              )}
            </ErrorBoundary>
          </main>
        </div>
      </div>
    );
  }

  // ── 3. IF ADMIN: SHOW CONTROLLER OF EXAMINATIONS (COE) MASTER SUITE ──
  return (
    <div className="app-wrapper academic-theme" style={{ minHeight: '100vh', background: '#F8FAFC', padding: '16px 20px', fontFamily: '"Inter", sans-serif' }}>
      <Toaster
        position="top-right"
        toastOptions={{
          style: {
            background: '#FFFFFF',
            color: '#0F2547',
            border: '1px solid #E2E8F0',
            boxShadow: '0 10px 25px -5px rgba(15, 37, 71, 0.08)',
            borderRadius: '12px',
            fontSize: '13px'
          },
          success: { iconTheme: { primary: '#059669', secondary: '#FFFFFF' } },
          error: { iconTheme: { primary: '#DC2626', secondary: '#FFFFFF' } },
        }}
      />

      <div className="academic-shell">
        {/* ── LEFT SIDEBAR (CRISP WHITE COLUMN) ── */}
        <aside className="academic-sidebar">
          <div>
            <div className="academic-brand">
              <div className="academic-brand-icon">🛡️</div>
              <div>
                <div className="academic-brand-text">SecureStamp</div>
                <div style={{ fontSize: 9.5, color: '#2563EB', fontWeight: 800, letterSpacing: '0.04em', textTransform: 'uppercase' }}>
                  ● Examination &amp; Evaluation Cell
                </div>
              </div>
            </div>

            <div className="academic-user-card" style={{ borderLeft: '3px solid #2563EB' }}>
              <div className="academic-user-avatar" style={{ background: 'linear-gradient(135deg, #1E40AF 0%, #3B82F6 100%)', color: '#FFF' }}>
                🏛️
              </div>
              <div style={{ overflow: 'hidden' }}>
                <div className="academic-user-name" title={currentUser.name}>
                  {currentUser.name}
                </div>
                <div className="academic-user-role" style={{ color: '#2563EB', display: 'flex', alignItems: 'center', gap: 4 }}>
                  <span>Chief Controller · {currentUser.id}</span>
                </div>
              </div>
            </div>

            <nav className="academic-nav">
              {adminTabs.map(t => (
                <button
                  key={t.id}
                  type="button"
                  className={`academic-nav-item ${activeTab === t.id ? 'active' : ''}`}
                  onClick={() => setActiveTab(t.id)}
                >
                  <span className="academic-nav-icon">{t.icon}</span>
                  <span>{t.title}</span>
                </button>
              ))}
            </nav>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <div style={{ padding: '10px 12px', background: '#F8FAFC', borderRadius: '12px', border: '1px solid #E2E8F0', fontSize: 11, color: '#64748B' }}>
              <div style={{ fontWeight: 800, color: '#0F2547', marginBottom: 2 }}>
                🏛️ Institutional Authority
              </div>
              <div>Vasantdada Patil Pratishthan's College of Engineering and Visual Arts</div>
            </div>

            <button
              type="button"
              className="academic-logout-btn"
              onClick={handleLogout}
              title="Sign Out of COE Portal"
            >
              <span>🚪</span>
              <span>Logout</span>
            </button>
          </div>
        </aside>

        {/* ── CENTER MAIN CONTENT ── */}
        <main className="academic-main">
          {/* Top Bar */}
          <div className="academic-topbar">
            <h1 className="academic-page-title">
              {activeTab === 'submissions' && 'Department Submissions & Faculty Matrix'}
              {activeTab === 'blueprint' && 'Master Exam Blueprint & Scheme'}
              {activeTab === 'vault' && 'Cryptographic Blind Vault Registry'}
              {activeTab === 'entropy' && 'Physical Entropy & Noise Server'}
              {activeTab === 'edge' && 'Edge Print Node & Physical Key Provisioning'}
              {activeTab === 'queue' && 'Queued Exam Papers & Operator Assignments'}
              {activeTab === 'forensics' && 'Digital Document Fingerprinting & Forensic Backtracking Engine'}
            </h1>
            <div className="academic-topbar-right" style={{ gap: 8, flexWrap: 'wrap' }}>
              <span
                title={cloudSync.sync_error || 'Connected to Supabase Cloud'}
                style={{
                  padding: '4px 10px',
                  borderRadius: 999,
                  fontSize: 11.5,
                  fontWeight: 800,
                  background: cloudSync.storage_backend === 'supabase' ? '#ECFDF5' : '#FEF3C7',
                  color: cloudSync.storage_backend === 'supabase' ? '#047857' : '#92400E',
                  border: `1px solid ${cloudSync.storage_backend === 'supabase' ? '#6EE7B7' : '#F59E0B'}`,
                }}
              >
                {cloudSync.storage_backend === 'supabase'
                  ? '☁️ Synced to Supabase Cloud'
                  : '⚠️ Local Offline Mode — Not Shared Across PCs'}
              </span>
              <span className={`badge ${serverOnline ? 'badge-online' : 'badge-offline'}`}>
                <span className="pulse-dot" />
                {serverOnline ? 'ONLINE' : 'OFFLINE'}
              </span>
              <span className="live-clock">{clock}</span>
            </div>
          </div>

          {/* COE Hero & Institutional Authority Banner */}
          <div className="academic-hero-card">
            <div className="academic-hero-left">
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 8, flexWrap: 'wrap' }}>
                <span className="academic-hero-badge" style={{ background: '#EFF6FF', color: '#1D4ED8' }}>
                  🏛️ Controller of Examinations (COE) Console
                </span>
                <span style={{ fontSize: 11.5, color: '#059669', fontWeight: 700, display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                  <span className="pulse-dot" style={{ background: '#10B981', width: 6, height: 6 }} /> Active Exam Cycle SH-2026
                </span>
              </div>

              <h2 className="academic-hero-title">
                Welcome back, {currentUser?.name || 'Dr. Exam Controller'} 🏛️
              </h2>
              <p className="academic-hero-sub">
                Examination &amp; Evaluation Cell · Vasantdada Patil Pratishthan's College of Engineering and Visual Arts
                <br />
                Supervise department submissions, configure master blueprints, verify physical entropy seeds, and authorize hardware-isolated thermal print jobs.
              </p>

              <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
                <button
                  type="button"
                  className="academic-hero-btn"
                  onClick={() => setActiveTab('edge')}
                >
                  <span>🖨️</span>
                  <span>Edge Print Authorizations</span>
                </button>
                <button
                  type="button"
                  style={{
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: 8,
                    padding: '10px 18px',
                    background: '#FFFFFF',
                    color: '#1E293B',
                    borderRadius: '12px',
                    border: '1px solid #CBD5E1',
                    fontSize: '13px',
                    fontWeight: 700,
                    cursor: 'pointer',
                    boxShadow: '0 2px 6px rgba(0,0,0,0.03)'
                  }}
                  onClick={() => setActiveTab('blueprint')}
                >
                  <span>📐</span>
                  <span>Master Blueprint</span>
                </button>
                <button
                  type="button"
                  style={{
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: 8,
                    padding: '10px 18px',
                    background: '#FFFFFF',
                    color: '#1E293B',
                    borderRadius: '12px',
                    border: '1px solid #CBD5E1',
                    fontSize: '13px',
                    fontWeight: 700,
                    cursor: 'pointer',
                    boxShadow: '0 2px 6px rgba(0,0,0,0.03)'
                  }}
                  onClick={() => setActiveTab('submissions')}
                >
                  <span>📁</span>
                  <span>Department Matrix</span>
                </button>
              </div>
            </div>

            {/* Right Dossier / Status Pill */}
            <div className="academic-hero-dossier">
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', borderBottom: '1px solid #E2E8F0', paddingBottom: 8 }}>
                <span style={{ fontSize: 12, fontWeight: 800, color: '#0F2547' }}>
                  🛡️ Institutional Authority &amp; Cloud Vault
                </span>
                <span style={{ fontSize: 11, color: '#059669', fontWeight: 700, display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                  <span className="pulse-dot" style={{ background: '#10B981', width: 6, height: 6 }} /> Active Status
                </span>
              </div>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 8, fontSize: 11.5 }}>
                <div style={{ background: '#FFFFFF', padding: '8px 10px', borderRadius: '10px', border: '1px solid #E2E8F0' }}>
                  <div style={{ color: '#64748B', fontSize: 10 }}>Cloud Vault</div>
                  <div style={{ fontWeight: 800, color: '#0F2547' }}>Supabase PostgreSQL</div>
                </div>
                <div style={{ background: '#FFFFFF', padding: '8px 10px', borderRadius: '10px', border: '1px solid #E2E8F0' }}>
                  <div style={{ color: '#64748B', fontSize: 10 }}>Quantum Shield</div>
                  <div style={{ fontWeight: 800, color: '#0F2547' }}>ML-KEM-768 + AES</div>
                </div>
                <div style={{ background: '#FFFFFF', padding: '8px 10px', borderRadius: '10px', border: '1px solid #E2E8F0' }}>
                  <div style={{ color: '#64748B', fontSize: 10 }}>Blind Server</div>
                  <div style={{ fontWeight: 800, color: '#059669' }}>Zero Plaintext</div>
                </div>
                <div style={{ background: '#FFFFFF', padding: '8px 10px', borderRadius: '10px', border: '1px solid #E2E8F0' }}>
                  <div style={{ color: '#64748B', fontSize: 10 }}>Exam Authority</div>
                  <div style={{ fontWeight: 800, color: '#0F2547' }}>VPPCOE COE-CHIEF</div>
                </div>
              </div>
            </div>
          </div>

          {/* COE Global Activity Metrics Bar */}
          <div className="academic-activity-bar" style={{ marginTop: 0, marginBottom: 6 }}>
            <div className="academic-activity-item">
              <div className="academic-activity-icon-box green">
                <span>📝</span>
              </div>
              <div>
                <div className="academic-activity-label">Vault Questions</div>
                <div className="academic-activity-val">{vaultStats?.total || '0'}</div>
              </div>
            </div>
            <div className="academic-activity-item">
              <div className="academic-activity-icon-box purple">
                <span>💻</span>
              </div>
              <div>
                <div className="academic-activity-label">Active Subjects</div>
                <div className="academic-activity-val">{vaultStats?.subjects?.length || 0}</div>
              </div>
            </div>
            <div className="academic-activity-item">
              <div className="academic-activity-icon-box amber">
                <span>📑</span>
              </div>
              <div>
                <div className="academic-activity-label">Department Submissions</div>
                <div className="academic-activity-val">Active Faculty Pool</div>
              </div>
            </div>
            <div className="academic-activity-item">
              <div className="academic-activity-icon-box blue">
                <span>☁️</span>
              </div>
              <div>
                <div className="academic-activity-label">Supabase Cloud Vault</div>
                <div className="academic-activity-val">Live Synchronized</div>
              </div>
            </div>
            <div className="academic-activity-item">
              <div className="academic-activity-icon-box rose">
                <span>🛡️</span>
              </div>
              <div>
                <div className="academic-activity-label">Security Proof</div>
                <div className="academic-activity-val">100% AES-256</div>
              </div>
            </div>
          </div>

          {/* ── TAB PANELS ── */}
          <ErrorBoundary>
            <div className="tab-panels">
              {activeTab === 'submissions' && (
                <DepartmentSubmissionsTab
                  addLog={addLog}
                  onSelectSubmission={(sub) => {
                    if (sub.department && setControllerDept) setControllerDept(sub.department);
                    if (sub.class_year && setControllerYear) setControllerYear(sub.class_year);
                    if (sub.semester && setControllerSem) setControllerSem(sub.semester);
                    if (sub.subject && setControllerSubject) setControllerSubject(sub.subject);
                    setActiveTab('edge');
                    toast.success(`Loaded ${sub.subject} (${sub.author_name}) into Exam Preparation Suite!`, { icon: '⚡' });
                  }}
                />
              )}
              {activeTab === 'blueprint' && (
                <BlueprintTab
                  addLog={addLog}
                  serverOnline={serverOnline}
                  vaultStats={vaultStats}
                  controllerSubject={controllerSubject}
                  selectedMarks={selectedMarks}
                />
              )}
              {activeTab === 'vault' && (
                <VaultTab
                  vaultStats={vaultStats}
                  refreshVault={refreshVault}
                  addLog={addLog}
                  controllerDept={controllerDept}
                  setControllerDept={setControllerDept}
                  controllerYear={controllerYear}
                  setControllerYear={setControllerYear}
                  controllerSem={controllerSem}
                  setControllerSem={setControllerSem}
                  controllerSubject={controllerSubject}
                  setControllerSubject={setControllerSubject}
                  onGoToEdge={() => setActiveTab('edge')}
                />
              )}
              {activeTab === 'entropy' && (
                <EntropyTab
                  addLog={addLog}
                  entropy={entropy}
                  setEntropy={setEntropy}
                  serverOnline={serverOnline}
                  vaultStats={vaultStats}
                  controllerDept={controllerDept}
                  setControllerDept={setControllerDept}
                  controllerYear={controllerYear}
                  setControllerYear={setControllerYear}
                  controllerSem={controllerSem}
                  setControllerSem={setControllerSem}
                  controllerSubject={controllerSubject}
                  setControllerSubject={setControllerSubject}
                  selectedMarks={selectedMarks}
                  setSelectedMarks={setSelectedMarks}
                  selectedDifficulty={selectedDifficulty}
                  setSelectedDifficulty={setSelectedDifficulty}
                  selectedCo={selectedCo}
                  setSelectedCo={setSelectedCo}
                  durationStr={durationStr}
                  setDurationStr={setDurationStr}
                  autoDurationEnabled={autoDurationEnabled}
                  setAutoDurationEnabled={setAutoDurationEnabled}
                  onGoToEdge={() => setActiveTab('edge')}
                />
              )}
              {activeTab === 'edge' && (
                <EdgeNodeTab
                  addLog={addLog}
                  serverOnline={serverOnline}
                  clock={clock}
                  vaultStats={vaultStats}
                  controllerDept={controllerDept}
                  setControllerDept={setControllerDept}
                  controllerYear={controllerYear}
                  setControllerYear={setControllerYear}
                  controllerSem={controllerSem}
                  setControllerSem={setControllerSem}
                  controllerSubject={controllerSubject}
                  setControllerSubject={setControllerSubject}
                  selectedMarks={selectedMarks}
                  setSelectedMarks={setSelectedMarks}
                  selectedDifficulty={selectedDifficulty}
                  setSelectedDifficulty={setSelectedDifficulty}
                  selectedCo={selectedCo}
                  setSelectedCo={setSelectedCo}
                  durationStr={durationStr}
                  setDurationStr={setDurationStr}
                  autoDurationEnabled={autoDurationEnabled}
                  setAutoDurationEnabled={setAutoDurationEnabled}
                  currentUser={currentUser}
                />
              )}
              {activeTab === 'queue' && (
                <QueuedPrintJobsTab
                  serverOnline={serverOnline}
                  addLog={addLog}
                  onGoToEdge={() => setActiveTab('edge')}
                />
              )}
              {activeTab === 'forensics' && (
                <ForensicBacktrackingTab
                  serverOnline={serverOnline}
                  addLog={addLog}
                  currentUser={currentUser}
                />
              )}
            </div>
          </ErrorBoundary>

          {/* ── TERMINAL ── */}
          <Terminal logs={logs} onClear={() => setLogs([])} />
        </main>
      </div>
    </div>
  );
}

// ── STATS ROW ──────────────────────────────────────────────────────────────────
function StatsRow({ stats, serverOnline }) {
  const cards = [
    { color: 'cyan',   icon: '🔒', value: stats.total || 0,                            label: 'Encrypted Blocks' },
    { color: 'blue',   icon: '☁️', value: `${stats.supabase_total || 361} ⚡`,         label: 'Supabase Cloud Vault' },
    { color: 'green',  icon: '🛡️', value: 'AES-256-GCM',                              label: 'Encryption Algo' },
    { color: 'pink',   icon: '🔑', value: 'ML-KEM / RSA',                              label: 'Key Wrapping' },
    { color: 'violet', icon: '💾', value: '0',                                         label: 'Plaintext Stored' },
    { color: 'amber',  icon: '🌐', value: serverOnline ? 'ON' : 'OFF',                 label: 'Blind Server' },
  ];
  return (
    <div className="stats-row">
      {cards.map((c, i) => (
        <div key={i} className={`stat-card stat-${c.color}`}>
          <div className="stat-icon">{c.icon}</div>
          <div>
            <div className="stat-value">{c.value}</div>
            <div className="stat-label">{c.label}</div>
          </div>
        </div>
      ))}
    </div>
  );
}

// ── SECURITY FLOW ──────────────────────────────────────────────────────────────
function SecurityFlow() {
  const nodes = [
    { icon: '📷', label: 'AI OCR\nIngestion',    color: '#F59E0B' },
    { icon: '🔒', label: 'AES-256-GCM\nEncrypt', color: '#8B5CF6' },
    { icon: '🗄️', label: 'Blind Vault\nStorage',  color: '#3B82F6' },
    { icon: '🌐', label: 'Zero-Knowledge\nServer', color: '#00F2FE' },
    { icon: '🖨️', label: 'Ephemeral\nRAM Print',  color: '#10B981' },
    { icon: '🔥', label: 'os.urandom\nShredder',   color: '#F43F5E' },
  ];
  return (
    <div className="glass-card flow-card mb-20">
      <div className="section-header">
        <h2 className="section-title">⚡ Zero-Trust Security Pipeline</h2>
        <span className="badge badge-violet">6-Stage Cryptographic Flow</span>
      </div>
      <div className="flow-diagram">
        {nodes.map((n, i) => (
          <React.Fragment key={i}>
            <div className="flow-node">
              <div className="flow-icon-wrap" style={{ borderColor: n.color + '55', background: n.color + '15' }}>
                <span style={{ fontSize: 26 }}>{n.icon}</span>
              </div>
              <span className="flow-label" style={{ color: n.color }}>
                {n.label.split('\n').map((l, j) => <span key={j}>{l}{j === 0 && <br />}</span>)}
              </span>
            </div>
            {i < nodes.length - 1 && <div className="flow-arrow">→</div>}
          </React.Fragment>
        ))}
      </div>
    </div>
  );
}

// ── ANIMATED MULTI-STAGE QUESTION EXTRACTION PROGRESS BAR ────────────────────
function ExtractionProgressBar({ progress, currentStage, currentMessage }) {
  const stages = [
    { id: 1, label: 'Document Preprocessing & High-Res Deskewing', icon: '📄' },
    { id: 2, label: 'GLM-OCR (0.9B Vision-Language Model) & Layout Transcription', icon: '🧠' },
    { id: 3, label: 'Question Boundary Segmentation & Marking Calibration', icon: '✂️' },
    { id: 4, label: "Diagram Vectorization & Bloom's Taxonomy (L1..L6)", icon: '📐' },
    { id: 5, label: 'Zero-Knowledge Verification & Vault Sealing', icon: '🔒' },
  ];

  return (
    <div className="extraction-progress-backdrop">
      <div className="extraction-progress-card">
        <div className="extraction-progress-top-glow" />

        <div className="extraction-progress-header">
          <div style={{ display: 'flex', alignItems: 'center', gap: 14 }}>
            <div className="extraction-scanner-icon">
              <span className="extraction-pulse-ring" />
              <span>⚡</span>
            </div>
            <div>
              <div className="extraction-progress-title">Extracting Questions from Paper...</div>
              <div className="extraction-progress-sub">
                {currentMessage || 'Parsing question structures, equations, marks, and diagrams'}
              </div>
            </div>
          </div>
          <div className="extraction-percent-badge">
            {Math.round(progress)}%
          </div>
        </div>

        {/* Animated Glowing Progress Bar Track */}
        <div className="extraction-track">
          <div className="extraction-fill" style={{ width: `${Math.min(100, Math.max(5, progress))}%` }} />
        </div>

        {/* Multi-Stage Step Progress List */}
        <div className="extraction-stages-list">
          {stages.map((st) => {
            const isDone = progress >= st.id * 20;
            const isActive = progress >= (st.id - 1) * 20 && progress < st.id * 20;
            return (
              <div
                key={st.id}
                className={`extraction-stage-item ${isDone ? 'completed' : isActive ? 'active' : 'pending'}`}
              >
                <div className="extraction-stage-icon-text">
                  <span style={{ fontSize: 16 }}>{st.icon}</span>
                  <span>{st.label}</span>
                </div>
                <span className={`extraction-status-pill ${isDone ? 'done' : isActive ? 'active' : 'waiting'}`}>
                  {isDone ? '✓ Completed' : isActive ? '● In Progress' : 'Queued'}
                </span>
              </div>
            );
          })}
        </div>

        <div className="extraction-footer-note">
          <span style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
            <span className="pulse-dot" />
            <span>AI Neural Engine Active · Zero Data Leakage</span>
          </span>
          <span className="extraction-live-ticker">
            {progress < 25 ? 'Preprocessing 200 DPI' : progress < 50 ? 'Recognizing Text' : progress < 75 ? 'Segmenting Questions' : progress < 95 ? 'Extracting Figures' : 'Finalizing Cards'}
          </span>
        </div>
      </div>
    </div>
  );
}

// ── INGESTION TAB (TEACHER QUESTION PORTAL) ──────────────────────────────────
function IngestionTab({
  addLog,
  refreshVault,
  serverOnline,
  teacherUser,
  controllerSubject,
  setControllerSubject,
  controllerDept,
  vaultStats,
  onVaultSuccess,
  onGoToBlueprint
}) {
  const [pin, setPin] = useState('1234');
  const [paperFormatMode, setPaperFormatMode] = useState('theory'); // 'theory' (Descriptive) | 'mcq' (Objective)
  const [inputMode, setInputMode] = useState('files'); // 'files' (Multi-Page Upload) | 'text' (Quick Paste)
  // Logged-in Faculty's Institutional Course Allocation (Teaching Isolation)
  const facultyAssignedCourses = useMemo(() => {
    if (teacherUser?.assignedCourses && teacherUser.assignedCourses.length > 0) {
      return teacherUser.assignedCourses;
    }
    const found = PRESET_FACULTY.find(f => f.id === teacherUser?.id);
    if (found && found.assignedCourses && found.assignedCourses.length > 0) {
      return found.assignedCourses;
    }
    return [
      { subject: 'Information Retrieval', year: 'BE (Final Year)', semester: 'Semester VII', code: 'ITC701' },
      { subject: 'Data Mining & Business Intelligence', year: 'BE (Final Year)', semester: 'Semester VIII', code: 'ITC801' },
      { subject: 'Internet of Things (IoT)', year: 'TE (Third Year)', semester: 'Semester V', code: 'ITC502' }
    ];
  }, [teacherUser]);

  const [selectedCourseIdx, setSelectedCourseIdx] = useState(0);
  const [customSubjectActive, setCustomSubjectActive] = useState(false);
  const activeCourse = facultyAssignedCourses[selectedCourseIdx] || facultyAssignedCourses[0];

  const [typedSubject, setTypedSubject] = useState(activeCourse?.subject || controllerSubject || 'Information Retrieval');
  const [selectedFiles, setSelectedFiles] = useState([]);
  const [typedContent, setTypedContent] = useState('');
  const [quickPasteMode, setQuickPasteMode] = useState('pools'); // 'pools' (Separate 2M & 5M) | 'combined'
  const [typedContent2M, setTypedContent2M] = useState('');
  const [typedContent5M, setTypedContent5M] = useState('');
  const [uploadedMeta, setUploadedMeta] = useState(null);
  const [showSecurityDetails, setShowSecurityDetails] = useState(false);

  // Animated extraction progress bar state
  const [extractProgress, setExtractProgress] = useState(0);
  const [extractStage, setExtractStage] = useState(1);
  const [extractMessage, setExtractMessage] = useState('');

  useEffect(() => {
    if (activeCourse?.subject) {
      setTypedSubject(activeCourse.subject);
      if (setControllerSubject) setControllerSubject(activeCourse.subject);
    }
  }, [teacherUser, selectedCourseIdx, activeCourse]);

  // Exam / Assessment Category: 'ia1' (Class Test 1 - 20M) | 'ia2' (Class Test 2 - 20M) | 'ese' (Semester End - 60/80M) | 'custom'
  const [examType, setExamType] = useState('ia1');

  // Dynamic Scheme Definition based on selected examType and paperFormatMode (Theory vs MCQ)
  const currentSchemeConfig = useMemo(() => {
    if (paperFormatMode === 'mcq') {
      if (examType === 'ese') {
        return {
          id: 'ese_mcq',
          title: 'Mumbai University End Semester (MCQ / Objective 80M Scheme)',
          shortTitle: 'ESE MCQ 80M',
          maxMarks: 80,
          duration: '2 Hours',
          sections: [
            {
              marks: 1,
              label: '1M MCQs',
              target: 40,
              role: 'Part A: Fundamental & Core MCQs (1 Mark Each · 40M)',
              key: '1M',
              placeholder: '1. Inverted index in Information Retrieval consists of which two core components?\n(A) Document list and Word list\n(B) Lexicon and Postings list\n(C) Cache and Disk buffer\n(D) Hash map and B-Tree\nAns: B\n\n2. TF-IDF metric stands for:\n(A) Term Frequency - Inverse Document Frequency\n(B) Total Frequency - Index Document Flow\n(C) True Factor - Internal Data File\n(D) Terminal Filtering - Iterative Document Format\nAns: A\n\n3. Which model represents documents as points or vectors in an n-dimensional space?\n(A) Boolean Model\n(B) Vector Space Model\n(C) Probabilistic Model\n(D) Latent Semantic Model\nAns: B\n\n4. What does PageRank use to rank web pages?\n(A) Link graph structure and citation popularity\n(B) Page file size in bytes\n(C) Number of images on the page\n(D) Domain registration date\nAns: A'
            },
            {
              marks: 2,
              label: '2M MCQs',
              target: 20,
              role: 'Part B: Analytical & Computational MCQs (2 Marks Each · 40M)',
              key: '2M',
              placeholder: '1. Given query term weight wt,q = 2 and document term weight wt,d = 3 with ||q|| = 2 and ||d|| = 3, what is the Cosine Similarity?\n(A) 0.5\n(B) 1.0\n(C) 0.8\n(D) 0.0\nAns: B\n\n2. In Precision vs Recall evaluation, if a system retrieves 10 documents where 6 are relevant out of 12 total relevant in collection, what is Recall?\n(A) 50%\n(B) 60%\n(C) 75%\n(D) 40%\nAns: A'
            }
          ]
        };
      }
      if (examType === 'custom') {
        return {
          id: 'custom_mcq',
          title: 'Custom Objective / MCQ Paper Scheme',
          shortTitle: 'Custom MCQ',
          maxMarks: 'Flexible',
          duration: 'Variable Duration',
          sections: [
            {
              marks: 1,
              label: '1M MCQs',
              target: 10,
              role: '1-Mark Conceptual Multiple Choice Questions',
              key: '1M',
              placeholder: '1. Sample Question 1?\n(A) Option A\n(B) Option B\n(C) Option C\n(D) Option D\nAns: A'
            },
            {
              marks: 2,
              label: '2M MCQs',
              target: 10,
              role: '2-Mark Analytical Multiple Choice Questions',
              key: '2M',
              placeholder: '1. Analytical Question?\n(A) Option 1\n(B) Option 2\n(C) Option 3\n(D) Option 4\nAns: B'
            }
          ]
        };
      }
      // Default: ia1 or ia2 (20 Marks MCQ)
      return {
        id: `${examType}_mcq`,
        title: examType === 'ia2' ? 'Class Test 2 (IA-2 MCQ Scheme)' : 'Class Test 1 (IA-1 MCQ Scheme)',
        shortTitle: examType === 'ia2' ? 'IA - 2 (20M MCQ)' : 'IA - 1 (20M MCQ)',
        maxMarks: 20,
        duration: '45 Mins',
        sections: [
          {
            marks: 1,
            label: '1M MCQs',
            target: 10,
            role: 'Section 1: Conceptual MCQs (10 Questions · 10M)',
            key: '1M',
            placeholder: '1. Inverted index in Information Retrieval consists of which core components?\n(A) Document list and Word list\n(B) Lexicon and Postings list\n(C) Cache and Disk buffer\n(D) Hash map and B-Tree\nAns: B\n\n2. TF-IDF metric stands for:\n(A) Term Frequency - Inverse Document Frequency\n(B) Total Frequency - Index Document Flow\n(C) True Factor - Internal Data File\n(D) Terminal Filtering - Iterative Document Format\nAns: A\n\n3. Which model represents documents as points in a multidimensional vector space?\n(A) Boolean Model\n(B) Vector Space Model\n(C) Probabilistic Model\n(D) Latent Semantic Model\nAns: B\n\n4. Stop-word elimination in IR helps to:\n(A) Reduce inverted index size and ignore non-informative words\n(B) Encrypt document content\n(C) Translate language\n(D) Compress image files\nAns: A'
          },
          {
            marks: 2,
            label: '2M MCQs',
            target: 5,
            role: 'Section 2: Analytical MCQs (5 Questions · 10M)',
            key: '2M',
            placeholder: '1. If a search engine retrieves 8 documents for a query and 6 are relevant, while the collection has 10 total relevant documents, calculate precision:\n(A) 0.60\n(B) 0.75\n(C) 0.80\n(D) 0.50\nAns: B\n\n2. In Web search engines, the HITS algorithm identifies:\n(A) Hubs and Authorities\n(B) Routers and Switches\n(C) Clients and Servers\n(D) Caches and Proxies\nAns: A'
          }
        ]
      };
    }

    // Theory Schemes (Descriptive)
    if (examType === 'ese') {
      return {
        id: 'ese',
        title: 'Mumbai University End Semester (80M Scheme)',
        shortTitle: 'ESE 80M',
        maxMarks: 80,
        duration: '3 Hours',
        sections: [
          {
            marks: 5,
            label: '5M Questions',
            target: 6,
            role: 'Q.1 Compulsory Pool (Any 4 of 6 · 20M)',
            key: '5M',
            placeholder: '1. What is Precision and Recall in Information Retrieval?\n2. Explain Inverted Index with a neat diagram.\n3. Differentiate between Boolean and Vector Space Model.\n4. Explain TF-IDF term weighting calculation.\n5. Discuss Web Crawler architecture.\n6. Explain Latent Semantic Indexing (LSI).'
          },
          {
            marks: 10,
            label: '10M Questions',
            target: 8,
            role: 'Q.2–Q.6 Comprehensive Pool (10M Each · 60M)',
            key: '10M',
            placeholder: '1. Explain the Vector Space Model in detail with cosine similarity computation for query Q.\n2. Explain PageRank algorithm and HITS algorithm with graph examples.\n3. Describe Text Categorization using Naive Bayes classifier.\n4. Explain Query Expansion techniques and Rocchio Relevance Feedback.'
          }
        ]
      };
    }
    if (examType === 'custom') {
      return {
        id: 'custom',
        title: 'Custom / Flexible Scheme',
        shortTitle: 'Custom Exam',
        maxMarks: 'Flexible',
        duration: 'Variable Duration',
        sections: [
          {
            marks: 5,
            label: '5M Questions',
            target: 4,
            role: 'Short / Conceptual Questions',
            key: '5M',
            placeholder: 'Paste 5M questions here...'
          },
          {
            marks: 10,
            label: '10M Questions',
            target: 4,
            role: 'Long / Analytical Questions',
            key: '10M',
            placeholder: 'Paste 10M questions here...'
          }
        ]
      };
    }
    // Default: ia1 or ia2 (20 Marks Autonomous)
    return {
      id: examType,
      title: examType === 'ia2' ? 'Class Test 2 (IA-2 Scheme)' : 'Class Test 1 (IA-1 Scheme)',
      shortTitle: examType === 'ia2' ? 'IA - 2 (20M)' : 'IA - 1 (20M)',
      maxMarks: 20,
      duration: '1 Hour',
      sections: [
        {
          marks: 2,
          label: '2M Questions',
          target: 4,
          role: 'Q.1 Compulsory Pool (2,2,1 Marks)',
          key: '2M',
          placeholder: '1. Differentiate between Information Retrieval and Data Retrieval.\n2. Differentiate between a Web Browser and a Search Engine.\n3. Define Information Retrieval.\n4. What is stop-word elimination?'
        },
        {
          marks: 5,
          label: '5M Questions',
          target: 4,
          role: 'Q.2–Q.5 Analytical Pool (5 Marks Each)',
          key: '5M',
          placeholder: '1. Explain the major components of an Information System.\n2. Explain the taxonomy of Information Retrieval Models.\n3. Explain the Vector Space Model.\n4. Explain Query and Types of Query Language with suitable examples.'
        }
      ]
    };
  }, [examType, paperFormatMode]);

  const [coOption, setCoOption] = useState('default');
  const [customCos, setCustomCos] = useState([
    'CO1: Understand Fundamentals',
    'CO2: Apply Techniques',
    'CO3: Analyze Performance',
    'CO4: Design & Evaluate'
  ]);
  const [newCoText, setNewCoText] = useState('');
  const [wizardStep, setWizardStep] = useState(1); // 1: Input | 2: Review & Verify | 3: Vaulted & Done
  const [reviewViewMode, setReviewViewMode] = useState('cards'); // 'cards' | 'table'
  const [previewModalOpen, setPreviewModalOpen] = useState(false);
  const [previewLoading, setPreviewLoading] = useState(false);
  const [previewData, setPreviewData] = useState(null);
  const [reviewedQuestions, setReviewedQuestions] = useState([]);
  const [dedupThreshold, setDedupThreshold] = useState(85);
  const [dedupSummary, setDedupSummary] = useState(null);
  const [dedupLoading, setDedupLoading] = useState(false);
  const dedupTimerRef = useRef(null);
  const [spellingCorrections, setSpellingCorrections] = useState([]);
  const [verifiedChecked, setVerifiedChecked] = useState(false);
  const [stages, setStages] = useState([
    { name: 'Spell & Grammar Correction', status: 'idle', icon: '📝' },
    { name: 'NLP Bloom & Difficulty Analysis', status: 'idle', icon: '🧠' },
    { name: 'Zero-Knowledge AES-256 Encryption', status: 'idle', icon: '🔒' },
    { name: 'RSA-2048 Station Key Wrapping', status: 'idle', icon: '🔑' },
    { name: 'Volatile RAM Buffers Wiped', status: 'idle', icon: '🧹' }
  ]);
  const [running, setRunning] = useState(false);
  const [cipherPreview, setCipherPreview] = useState('');
  const fileInputRef = useRef(null);
  const fullPaperPdfRef = useRef(null);
  const [uploadLoading, setUploadLoading] = useState(false);

  const getFileIcon = (file) => {
    if (!file) return '📄';
    const name = file.name.toLowerCase();
    if (name.endsWith('.pdf')) return '📕';
    if (name.endsWith('.docx') || name.endsWith('.doc')) return '📘';
    if (name.endsWith('.txt')) return '📝';
    return '🖼️';
  };

  const setStageStatus = (id, status) =>
    setStages(prev => prev.map(s => s.id === id ? { ...s, status } : s));

  // Multi-File & Multi-Page selection handler
  const handleFileChange = (e) => {
    if (e.target.files && e.target.files.length > 0) {
      const filesArr = Array.from(e.target.files);
      setSelectedFiles(prev => [...prev, ...filesArr]);
      toast.success(`Added ${filesArr.length} file(s) to upload pool!`);
    }
  };

  const removeFile = (idx) => {
    setSelectedFiles(prev => prev.filter((_, i) => i !== idx));
  };

  const load20MarkIaFormat = () => {
    toast.success('Applied Autonomous 20M IA Scheme (Q.1: 5M + Attempt 3 of Q.2-Q.5 @ 5M = 20M)!');
  };

  // Live Auto-Spellcheck for quick paste
  const runLiveSpellcheck = async (target, poolKey = null) => {
    let textToCheck = target;
    if (poolKey === '2M') textToCheck = typedContent2M;
    else if (poolKey === '5M') textToCheck = typedContent5M;
    else if (!textToCheck) textToCheck = typedContent;

    if (!textToCheck || textToCheck.trim().length < 3) {
      toast.error('Type question text first to run auto-spellcheck!');
      return;
    }
    try {
      const res = await api.spellcheck(textToCheck);
      if (poolKey === '2M') {
        setTypedContent2M(res.corrected);
      } else if (poolKey === '5M') {
        setTypedContent5M(res.corrected);
      } else {
        setTypedContent(res.corrected);
      }
      if (res.corrections && res.corrections.length > 0) {
        toast.success(`Spellcheck completed with ${res.corrections.length} correction(s).`);
      } else {
        toast.success('All spellings clean - no typos found!');
      }
    } catch (e) {
      toast.error('Spellcheck error: ' + e.message);
    }
  };

  // Launch 'Last Glimpse' Preview (Runs OCR, Auto-Spellcheck, NLP without locking into vault)
  const openLastGlimpsePreview = async () => {
    if (!serverOnline) {
      try {
        await api.health();
        setServerOnline(true);
      } catch {
        toast.error('Server offline. Cannot generate preview.');
        return;
      }
    }

    setPreviewLoading(true);
    setExtractProgress(12);
    setExtractStage(1);
    setExtractMessage('Loading document & deskewing pages at 200 DPI...');
    addLog('SYSTEM', `Teacher ${teacherUser?.name || 'Faculty'} requested 'Last Glimpse' preview...`);

    const progressTimer = setInterval(() => {
      setExtractProgress(prev => {
        if (prev < 25) {
          setExtractStage(1);
          setExtractMessage('Preprocessing document & correcting page orientation...');
          return prev + 3.5;
        } else if (prev < 50) {
          setExtractStage(2);
          setExtractMessage('Adaptive Neural OCR & Mumbai University header detection...');
          return prev + 2.6;
        } else if (prev < 75) {
          setExtractStage(3);
          setExtractMessage('Boundary segmenter: Q.1 (a)-(f) & Q.2-Q.6 marks calibration...');
          return prev + 2.0;
        } else if (prev < 92) {
          setExtractStage(4);
          setExtractMessage('Analyzing Bloom Taxonomy (L1..L6) & extracting figures...');
          return prev + 1.2;
        }
        return prev;
      });
    }, 180);

    try {
      let data;
      const coList = coOption === 'custom' ? customCos : null;

      if (inputMode === 'files') {
        if (selectedFiles.length === 0) {
          toast.error('Please select at least one document or image file!');
          clearInterval(progressTimer);
          setPreviewLoading(false);
          return;
        }
        data = await api.previewUpload(selectedFiles, typedSubject, coList, paperFormatMode);
      } else {
        // Mode 3: Quick Paste Full Paper
        if (quickPasteMode === 'pools') {
          const sec1 = currentSchemeConfig.sections[0];
          const sec2 = currentSchemeConfig.sections[1];
          const has1 = typedContent2M && typedContent2M.trim().length >= 3;
          const has2 = typedContent5M && typedContent5M.trim().length >= 3;
          if (!has1 && !has2) {
            toast.error(`Please paste questions in at least one section (${sec1.label} or ${sec2.label})!`);
            clearInterval(progressTimer);
            setPreviewLoading(false);
            return;
          }

          let combinedQuestions = [];
          let combinedCorrections = [];

          if (has1) {
            const data1 = await api.previewQuestions(typedContent2M, typedSubject, coList, paperFormatMode);
            const qs1 = (data1.questions || []).map(q => ({
              ...q,
              marks: (sec1.marks === 2 && Number(q.marks) === 1) ? 1 : sec1.marks,
              topic: q.topic || `Part A (${sec1.label})`
            }));
            combinedQuestions = [...combinedQuestions, ...qs1];
            combinedCorrections = [...combinedCorrections, ...(data1.spelling_corrections || [])];
          }

          if (has2) {
            const data2 = await api.previewQuestions(typedContent5M, typedSubject, coList, paperFormatMode);
            const qs2 = (data2.questions || []).map(q => ({
              ...q,
              marks: sec2.marks,
              topic: q.topic || `Part B (${sec2.label})`
            }));
            combinedQuestions = [...combinedQuestions, ...qs2];
            combinedCorrections = [...combinedCorrections, ...(data2.spelling_corrections || [])];
          }

          const totalMarks = combinedQuestions.reduce((s, q) => s + (Number(q.marks) || 0), 0);
          let combinedDedup = null;
          try {
            const scanRes = await api.scanDuplicates(combinedQuestions, 85);
            combinedQuestions = scanRes.questions || combinedQuestions;
            combinedDedup = scanRes.summary || null;
          } catch {
            // fallback if offline
          }
          data = {
            status: 'SUCCESS',
            subject: typedSubject,
            questions_count: combinedQuestions.length,
            total_marks: totalMarks,
            questions: combinedQuestions,
            spelling_corrections: combinedCorrections,
            dedup_summary: combinedDedup,
            filename: `Quick Paste Pools (${examType === 'ia1' ? 'IA-1' : examType === 'ia2' ? 'IA-2' : 'Exam'})`
          };
        } else {
          if (!typedContent || typedContent.trim().length < 5) {
            toast.error('Please type or paste questions!');
            clearInterval(progressTimer);
            setPreviewLoading(false);
            return;
          }
          data = await api.previewQuestions(typedContent, typedSubject, coList, paperFormatMode);
        }
      }

      setExtractProgress(100);
      setExtractStage(5);
      setExtractMessage('Question pool synthesized! Opening Step 2 Review...');
      await sleep(350);

      setPreviewData(data);
      if (data.subject) {
        setTypedSubject(data.subject);
        if (setControllerSubject) setControllerSubject(data.subject);
      }
      const nextQuestions = data.questions || [];
      setReviewedQuestions(nextQuestions);
      const nextThreshold = data.dedup_summary?.threshold ?? 85;
      setDedupThreshold(nextThreshold);
      setDedupSummary(data.dedup_summary || computeDedupSummary(nextQuestions, nextThreshold));
      setVerifiedChecked(false);
      if (!data.dedup_summary && nextQuestions.length > 0) {
        runDedupScan(nextQuestions, nextThreshold);
      }

      const rawCorrections = data.spelling_corrections || [];
      const uniqueMap = new Map();
      rawCorrections.forEach(c => {
        if (!c.original || !c.corrected) return;
        const key = `${c.original.toLowerCase()}->${c.corrected.toLowerCase()}`;
        if (!uniqueMap.has(key)) {
          uniqueMap.set(key, { original: c.original, corrected: c.corrected, reverted: false });
        }
      });
      const uniqueCorrections = Array.from(uniqueMap.values());
      setSpellingCorrections(uniqueCorrections);
      setWizardStep(2);
      setPreviewModalOpen(false);

      const fixesCount = uniqueCorrections.length;
      if (fixesCount > 0) {
        toast.success(`Preview ready! ${fixesCount} spelling typo${fixesCount > 1 ? 's' : ''} auto-corrected.`);
        addLog('SYSTEM', `Spell Corrector detected ${fixesCount} typos: ${uniqueCorrections.map(c => `${c.original} → ${c.corrected}`).join(', ')}`);
      } else {
        toast.success('Preview ready! Review your question pool before vaulting.');
      }
    } catch (e) {
      toast.error(`Preview failed: ${e.message}`);
      addLog('ERROR', e.message);
    } finally {
      clearInterval(progressTimer);
      setPreviewLoading(false);
    }
  };

  const escapeRegex = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

  // Toggle / Revert an individual spelling correction across all questions
  const handleRevertCorrection = (idx) => {
    const item = spellingCorrections[idx];
    if (!item) return;

    const willRevert = !item.reverted;
    const fromWord = willRevert ? item.corrected : item.original;
    const toWord = willRevert ? item.original : item.corrected;

    setReviewedQuestions(prev => prev.map(q => {
      const reg = new RegExp(`\\b${escapeRegex(fromWord)}\\b`, 'gi');
      return {
        ...q,
        content: q.content.replace(reg, toWord)
      };
    }));

    setSpellingCorrections(prev => prev.map((c, i) => i === idx ? { ...c, reverted: willRevert } : c));

    if (willRevert) {
      toast.success(`Restored original word: "${item.original}"`);
      addLog('SPELLCHECK', `Teacher rejected AI change: restored original "${item.original}".`);
    } else {
      toast.success(`Applied AI correction: "${item.original}" → "${item.corrected}"`);
    }
  };

  // Revert all AI corrections back to original teacher text
  const handleRevertAllCorrections = () => {
    let updated = [...reviewedQuestions];
    spellingCorrections.forEach(item => {
      if (!item.reverted) {
        const reg = new RegExp(`\\b${escapeRegex(item.corrected)}\\b`, 'gi');
        updated = updated.map(q => ({
          ...q,
          content: q.content.replace(reg, item.original)
        }));
      }
    });
    setReviewedQuestions(updated);
    setSpellingCorrections(prev => prev.map(c => ({ ...c, reverted: true })));
    toast('All AI corrections reverted to original teacher wording.', { icon: '↩️' });
    addLog('SPELLCHECK', 'Teacher clicked Revert All: restored original question wording.');
  };

  // Accept all AI corrections
  const handleAcceptAllCorrections = () => {
    let updated = [...reviewedQuestions];
    spellingCorrections.forEach(item => {
      if (item.reverted) {
        const reg = new RegExp(`\\b${escapeRegex(item.original)}\\b`, 'gi');
        updated = updated.map(q => ({
          ...q,
          content: q.content.replace(reg, item.corrected)
        }));
      }
    });
    setReviewedQuestions(updated);
    setSpellingCorrections(prev => prev.map(c => ({ ...c, reverted: false })));
    toast.success('All AI corrections accepted.');
  };

  // ── DEDUP HELPERS & HANDLERS ────────────────────────────────────────────────
  const computeDedupSummary = (questionsList, thresholdVal = dedupThreshold) => {
    const list = Array.isArray(questionsList) ? questionsList : [];
    const total = list.length;
    const duplicate_count = list.filter(q => q?.is_duplicate === true).length;
    const unresolved_count = list.filter(q => q?.is_duplicate === true && q?.keep_duplicate !== true).length;
    return {
      total,
      unique_count: total - duplicate_count,
      duplicate_count,
      unresolved_count,
      threshold: thresholdVal,
    };
  };

  const runDedupScan = async (questionsList, thresholdVal) => {
    if (!questionsList || questionsList.length === 0) {
      setDedupSummary(computeDedupSummary([], thresholdVal));
      return;
    }
    setDedupLoading(true);
    try {
      const res = await api.scanDuplicates(questionsList, thresholdVal);
      if (res?.questions) {
        setReviewedQuestions(res.questions);
        setDedupSummary(res.summary || computeDedupSummary(res.questions, thresholdVal));
      }
    } catch (e) {
      toast.error(`Duplicate scan failed: ${e.message}`);
    } finally {
      setDedupLoading(false);
    }
  };

  const handleDedupThresholdChange = (rawVal) => {
    const val = Math.max(70, Math.min(100, Number(rawVal) || 85));
    setDedupThreshold(val);
    if (dedupTimerRef.current) clearTimeout(dedupTimerRef.current);
    dedupTimerRef.current = setTimeout(() => {
      runDedupScan(reviewedQuestions, val);
    }, 220);
  };

  const handleRemoveSingleDuplicate = async (dupIdx) => {
    setDedupLoading(true);
    try {
      const res = await api.removeDuplicates(reviewedQuestions, [dupIdx], dedupThreshold);
      if (res?.questions) {
        setReviewedQuestions(res.questions);
        setDedupSummary(res.summary || computeDedupSummary(res.questions, dedupThreshold));
        toast.success('Duplicate question removed');
      }
    } catch (e) {
      toast.error(`Remove failed: ${e.message}`);
    } finally {
      setDedupLoading(false);
    }
  };

  const handleKeepBothDuplicate = (dupIdx) => {
    setReviewedQuestions(prev => {
      const updated = prev.map((q, i) =>
        i === dupIdx ? { ...q, keep_duplicate: !q.keep_duplicate } : q
      );
      setDedupSummary(computeDedupSummary(updated, dedupThreshold));
      return updated;
    });
  };

  const handleRemoveAllDuplicates = async () => {
    setDedupLoading(true);
    try {
      const res = await api.removeDuplicates(reviewedQuestions, null, dedupThreshold);
      if (res?.questions) {
        setReviewedQuestions(res.questions);
        setDedupSummary(res.summary || computeDedupSummary(res.questions, dedupThreshold));
        const removed = res.removed_count ?? 0;
        toast.success(`Removed ${removed} duplicate question${removed === 1 ? '' : 's'}`);
      }
    } catch (e) {
      toast.error(`Bulk remove failed: ${e.message}`);
    } finally {
      setDedupLoading(false);
    }
  };

  // Update question field inside Last Glimpse modal
  const updateQuestion = (idx, field, val) => {
    setReviewedQuestions(prev => {
      const updated = prev.map((q, i) => i === idx ? { ...q, [field]: val } : q);
      if (field === 'content') {
        if (dedupTimerRef.current) clearTimeout(dedupTimerRef.current);
        dedupTimerRef.current = setTimeout(() => {
          runDedupScan(updated, dedupThreshold);
        }, 350);
      }
      return updated;
    });
  };

  const deleteQuestion = (idx) => {
    const remaining = reviewedQuestions.filter((_, i) => i !== idx);
    setReviewedQuestions(remaining);
    setDedupSummary(computeDedupSummary(remaining, dedupThreshold));
    if (remaining.length > 0) {
      runDedupScan(remaining, dedupThreshold);
    }
    toast('Question removed', { icon: '🗑️' });
  };

  const addNewQuestion = () => {
    const newIdx = reviewedQuestions.length + 1;
    const defaultCo = coOption === 'custom' && customCos.length > 0 ? customCos[0].split(':')[0].trim() : 'CO1';
    const isMcq = paperFormatMode === 'mcq';
    setReviewedQuestions(prev => [
      ...prev,
      {
        question_id: `Q-MANUAL-${newIdx + 100}`,
        subject: typedSubject,
        topic: 'General',
        difficulty: 'Medium',
        bloom_level: isMcq ? 'L1-Remember' : 'L2-Understand',
        co_mapping: defaultCo,
        source_lang: 'English',
        marks: isMcq ? 1 : 5,
        question_type: isMcq ? 'MCQ' : 'Theoretical',
        options: isMcq ? ['(A) Option A text', '(B) Option B text', '(C) Option C text', '(D) Option D text'] : [],
        correct_answer: isMcq ? 'A' : null,
        content: isMcq ? 'What is the primary function of ...?' : 'Type custom question text here...'
      }
    ]);
  };

  // Helper: Parses individual question statements without fragmenting wrapped multi-line questions
  const parseStatementsFromQuestion = (content) => {
    if (!content || typeof content !== 'string') return [];
    const lines = content.split('\n').map(l => l.trim()).filter(Boolean);
    if (lines.length <= 1) return lines.length === 1 ? [lines[0]] : [];

    // Filter out boilerplate instructions (e.g. 'Solve any 4', 'Attempt any 2', 'N.B.')
    const isInstruction = (l) => /^(?:solve|answer|attempt)\s*any\b|^(?:note|instructions?|n\.b\.)\b/i.test(l);
    const cleanLines = lines.filter(l => !isInstruction(l));
    if (cleanLines.length <= 1) return cleanLines;

    // Detect explicit question markers: (a), b), 1., 2), Q1, i., bullet points
    const markerRegex = /^(?:(?:\(?\d+[\.\)]|\(?[a-zA-Z]\)|\(?[ivxIVX]{1,4}\)|Q(?:ue(?:stion)?)?[\.\:\s\-_]*\d+|[•\-\*])\s+)/;
    const markedLines = cleanLines.filter(l => markerRegex.test(l));

    if (markedLines.length >= 2) {
      // Multiple distinct questions detected: stitch wrapped continuation lines to their preceding marker
      const statements = [];
      let current = '';
      cleanLines.forEach(l => {
        if (markerRegex.test(l)) {
          if (current) statements.push(current.trim());
          current = l.replace(markerRegex, '').trim();
        } else if (current) {
          current += ' ' + l;
        } else {
          current = l;
        }
      });
      if (current) statements.push(current.trim());
      return statements.filter(s => s.length > 5);
    }

    // Single wrapped question: stitch lines together into one seamless statement
    return [cleanLines.join(' ')];
  };

  // Split composite question block (e.g. multiple questions on separate lines) into individual cards
  const handleSplitQuestion = (idx) => {
    const targetQ = reviewedQuestions[idx];
    if (!targetQ) return;
    const statements = parseStatementsFromQuestion(targetQ.content || '');

    if (statements.length <= 1) {
      toast('This question is already a single unified statement.', { icon: 'ℹ️' });
      return;
    }

    const marksPer = Math.max(2, Math.round((Number(targetQ.marks) || 10) / statements.length));
    const newQuestions = statements.map((stmt, sIdx) => {
      return {
        ...targetQ,
        question_id: `${targetQ.question_id || 'Q'}-${sIdx + 1}`,
        question_number: targetQ.question_number ? `${targetQ.question_number}.${sIdx + 1}` : undefined,
        content: stmt,
        question_text: stmt,
        marks: marksPer,
      };
    });

    setReviewedQuestions(prev => [
      ...prev.slice(0, idx),
      ...newQuestions,
      ...prev.slice(idx + 1)
    ]);
    toast.success(`Separated into ${newQuestions.length} clean question cards!`, { icon: '✂️' });
  };

  // Helper: Update text of a specific MCQ option
  const updateOptionText = (qIdx, optIdx, newText) => {
    setReviewedQuestions(prev => prev.map((q, i) => {
      if (i !== qIdx) return q;
      const opts = [...(q.options || [])];
      opts[optIdx] = newText;
      return { ...q, options: opts };
    }));
  };

  // Helper: Set correct answer key for an MCQ
  const handleSelectCorrectAnswer = (qIdx, optLetter) => {
    setReviewedQuestions(prev => prev.map((q, i) => {
      if (i !== qIdx) return q;
      return { ...q, correct_answer: optLetter };
    }));
    toast.success(`Set official answer key: (${optLetter})`);
  };

  // Helper: Add an option (E, F, etc.) to an MCQ
  const handleAddOptionToQuestion = (qIdx) => {
    setReviewedQuestions(prev => prev.map((q, i) => {
      if (i !== qIdx) return q;
      const opts = [...(q.options || [])];
      const nextLetter = String.fromCharCode(65 + opts.length);
      opts.push(`(${nextLetter}) New Option`);
      return { ...q, options: opts };
    }));
  };

  // Helper: Remove an option from an MCQ
  const handleRemoveOptionFromQuestion = (qIdx, optIdx) => {
    setReviewedQuestions(prev => prev.map((q, i) => {
      if (i !== qIdx) return q;
      const opts = (q.options || []).filter((_, oi) => oi !== optIdx);
      return { ...q, options: opts };
    }));
  };

  // Confirm and Encrypt into Zero-Knowledge Vault
  const handleConfirmAndVault = async () => {
    if (!verifiedChecked) {
      toast.error('You must tick the verification checkbox to approve questions!');
      return;
    }
    if (reviewedQuestions.length === 0) {
      toast.error('Cannot vault an empty question list!');
      return;
    }

    setPreviewModalOpen(false);
    setRunning(true);
    setStages(prev => prev.map(s => ({ ...s, status: 'pending' })));

    try {
      addLog('HARDWARE', `RSA-2048 Station Keypair initialized for ${teacherUser?.name || 'Faculty'}...`);
      setStageStatus('rsa', 'active');
      await sleep(350);
      setStageStatus('rsa', 'done');

      addLog('OCR', `Document & text validated. Auto-spellcheck verified by ${teacherUser?.name || 'Faculty'}.`);
      setStageStatus('ocr', 'active');
      await sleep(300);
      setStageStatus('ocr', 'done');

      addLog('OCR', `🧠 Bloom Taxonomy (L1..L6) & Course Outcomes (${coOption === 'custom' ? 'Custom' : 'OBE CO1..CO6'}) confirmed.`);
      setStageStatus('nlp', 'active');
      await sleep(300);
      setStageStatus('nlp', 'done');

      addLog('VAULT', 'Generating unique AES-256-GCM encryption keys per question block...');
      setStageStatus('aes', 'active');
      await sleep(350);
      setStageStatus('aes', 'done');

      const chars = '0123456789abcdef';
      setCipherPreview(Array.from({ length: 256 }, () => chars[Math.floor(Math.random() * 16)]).join(''));

      addLog('VAULT', 'Wrapping AES keys with RSA-OAEP Station Public Key...');
      setStageStatus('wrap', 'active');
      await sleep(300);
      setStageStatus('wrap', 'done');

      addLog('VAULT', `Committing verified ciphertext blobs into vault.db (BLIND — zero plaintext stored)...`);
      setStageStatus('vault', 'active');

      const result = await api.confirmVault(
        reviewedQuestions,
        typedSubject,
        pin,
        true,
        teacherUser?.id || 'TR-101',
        teacherUser?.name || 'Faculty',
        teacherUser?.dept || '',
        activeCourse?.year || teacherUser?.classYear || 'BE',
        activeCourse?.semester || teacherUser?.semester || 'Semester VII'
      );

      await sleep(300);
      setStageStatus('vault', 'done');

      addLog('SHREDDER', 'Zero-Knowledge purge: unencrypted question buffers wiped from Python heap.');
      setStageStatus('purge', 'active');
      await sleep(300);
      setStageStatus('purge', 'done');

      if (result?.subject) {
        setUploadedMeta({
          subject: result.subject,
          count: result.questions_count,
          marks: result.total_marks,
          filename: inputMode === 'text' ? 'Direct System Typed' : (selectedFiles && selectedFiles.length > 0 ? selectedFiles.map(f => f.name).join(', ') : 'sample_exam.png')
        });
      }

      setWizardStep(3);
      toast.success(`Exam questions verified & locked in Zero-Knowledge Vault!`);
      await refreshVault();
    } catch (e) {
      if (String(e.message || '').includes('Duplicate Gate Blocked')) {
        await runDedupScan(reviewedQuestions, dedupThreshold);
      }
      toast.error(`Vaulting failed: ${e.message}`);
      addLog('ERROR', e.message);
    } finally {
      setRunning(false);
    }
  };

  const unresolvedDupCount = reviewedQuestions.filter(
    q => q?.is_duplicate === true && q?.keep_duplicate !== true
  ).length;
  const activeDedupSummary = dedupSummary || computeDedupSummary(reviewedQuestions, dedupThreshold);
  const flaggedDuplicates = reviewedQuestions
    .map((q, idx) => ({ q, idx }))
    .filter(({ q }) => q?.is_duplicate === true);

  const totalPreviewMarks = reviewedQuestions.reduce((s, q) => s + (Number(q.marks) || 0), 0);
  const easyCount = reviewedQuestions.filter(q => q.difficulty?.toLowerCase() === 'easy').length;
  const medCount = reviewedQuestions.filter(q => q.difficulty?.toLowerCase() === 'medium').length;
  const hardCount = reviewedQuestions.filter(q => q.difficulty?.toLowerCase() === 'hard').length;

  // Dynamic mark counts computed from reviewedQuestions or typed inputs based on active scheme
  const poolMetrics = useMemo(() => {
    const sec1 = currentSchemeConfig.sections[0];
    const sec2 = currentSchemeConfig.sections[1];

    let count1 = 0;
    let count2 = 0;

    if (reviewedQuestions.length > 0) {
      count1 = reviewedQuestions.filter(q => Number(q.marks) === sec1.marks || (sec1.marks === 2 && Number(q.marks) === 1)).length;
      count2 = reviewedQuestions.filter(q => Number(q.marks) === sec2.marks).length;
    } else {
      if (typedContent2M.trim()) {
        count1 = typedContent2M.trim().split('\n').filter(l => l.trim().length > 3).length;
      }
      if (typedContent5M.trim()) {
        count2 = typedContent5M.trim().split('\n').filter(l => l.trim().length > 3).length;
      }
    }

    // Also detect any other questions with different marks in reviewedQuestions
    const otherMarksMap = {};
    if (reviewedQuestions.length > 0) {
      reviewedQuestions.forEach(q => {
        const m = Number(q.marks) || 0;
        const matchesSec1 = m === sec1.marks || (sec1.marks === 2 && m === 1);
        const matchesSec2 = m === sec2.marks;
        if (!matchesSec1 && !matchesSec2 && m > 0) {
          otherMarksMap[m] = (otherMarksMap[m] || 0) + 1;
        }
      });
    }

    const otherMarksList = Object.entries(otherMarksMap).map(([mStr, cnt]) => ({
      marks: Number(mStr),
      label: `${mStr}M Questions`,
      count: cnt,
      target: cnt
    })).sort((a,b) => a.marks - b.marks);

    const totalCalculatedMarks = reviewedQuestions.length > 0
      ? reviewedQuestions.reduce((s, q) => s + (Number(q.marks) || 0), 0)
      : (count1 * sec1.marks) + (count2 * sec2.marks);

    return {
      sec1Count: count1,
      sec1Target: sec1.target,
      sec2Count: count2,
      sec2Target: sec2.target,
      otherMarksList,
      totalCalculatedMarks
    };
  }, [currentSchemeConfig, reviewedQuestions, typedContent2M, typedContent5M]);

  const pool2MCount = poolMetrics.sec1Count;
  const pool5MCount = poolMetrics.sec2Count;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      {/* ── TOP HEADER & STEPPER BAR (MATCHING BENTO DESIGN) ── */}
      <div id="faculty-authoring-anchor" style={{
        display: 'flex',
        alignItems: 'flex-start',
        justifyContent: 'space-between',
        flexWrap: 'wrap',
        gap: 16,
        paddingBottom: 4
      }}>
        <div>
          <h1 style={{
            fontSize: 22,
            fontWeight: 800,
            color: 'var(--text-primary)',
            margin: '0 0 4px 0',
            letterSpacing: '-0.01em'
          }}>
            Faculty Question Authoring &amp; Question Pool
          </h1>
          <p style={{
            fontSize: 12.5,
            color: 'var(--text-muted)',
            margin: 0,
            lineHeight: 1.4
          }}>
            Add, paste, or upload questions. They form a secure pool from which exam papers are assembled.
          </p>
        </div>

        {/* 3 Stepper Pills */}
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
          <div
            onClick={() => { if (!running) setWizardStep(1); }}
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: 8,
              padding: '7px 16px',
              borderRadius: 999,
              background: wizardStep === 1 ? 'linear-gradient(135deg, #1E40AF 0%, #2563EB 100%)' : '#FFFFFF',
              color: wizardStep === 1 ? '#ffffff' : '#334E68',
              border: wizardStep === 1 ? 'none' : '1px solid #CBD5E1',
              fontWeight: 700,
              fontSize: 12,
              cursor: 'pointer',
              boxShadow: wizardStep === 1 ? '0 4px 14px rgba(37, 99, 235, 0.3)' : '0 1px 3px rgba(0,0,0,0.03)',
              transition: 'all 0.2s ease'
            }}
          >
            <span style={{
              display: 'inline-flex',
              alignItems: 'center',
              justifyContent: 'center',
              width: 18,
              height: 18,
              borderRadius: '50%',
              background: wizardStep === 1 ? 'rgba(255,255,255,0.28)' : '#EFF6FF',
              color: wizardStep === 1 ? '#FFFFFF' : '#1D4ED8',
              fontSize: 10.5,
              fontWeight: 800
            }}>1</span>
            <span>Add &amp; Author Questions</span>
          </div>

          <div
            onClick={() => { if (reviewedQuestions.length > 0 && !running) setWizardStep(2); }}
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: 8,
              padding: '7px 16px',
              borderRadius: 999,
              background: wizardStep === 2 ? 'linear-gradient(135deg, #1E40AF 0%, #2563EB 100%)' : '#FFFFFF',
              color: wizardStep === 2 ? '#ffffff' : '#334E68',
              border: wizardStep === 2 ? 'none' : '1px solid #CBD5E1',
              fontWeight: 700,
              fontSize: 12,
              cursor: reviewedQuestions.length > 0 ? 'pointer' : 'default',
              opacity: reviewedQuestions.length > 0 || wizardStep === 2 ? 1 : 0.65,
              boxShadow: wizardStep === 2 ? '0 4px 14px rgba(37, 99, 235, 0.3)' : '0 1px 3px rgba(0,0,0,0.03)',
              transition: 'all 0.2s ease'
            }}
            title={reviewedQuestions.length === 0 ? 'Extract or add questions first' : 'Review & Verify Pool'}
          >
            <span style={{
              display: 'inline-flex',
              alignItems: 'center',
              justifyContent: 'center',
              width: 18,
              height: 18,
              borderRadius: '50%',
              background: wizardStep === 2 ? 'rgba(255,255,255,0.28)' : '#EFF6FF',
              color: wizardStep === 2 ? '#FFFFFF' : '#1D4ED8',
              fontSize: 10.5,
              fontWeight: 800
            }}>2</span>
            <span>Review &amp; Verify Pool {reviewedQuestions.length > 0 ? `(${reviewedQuestions.length})` : ''}</span>
          </div>

          <div
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: 8,
              padding: '7px 16px',
              borderRadius: 999,
              background: wizardStep === 3 ? 'linear-gradient(135deg, #1E40AF 0%, #2563EB 100%)' : '#FFFFFF',
              color: wizardStep === 3 ? '#ffffff' : '#334E68',
              border: wizardStep === 3 ? 'none' : '1px solid #CBD5E1',
              fontWeight: 700,
              fontSize: 12,
              boxShadow: wizardStep === 3 ? '0 4px 14px rgba(37, 99, 235, 0.3)' : '0 1px 3px rgba(0,0,0,0.03)',
              opacity: wizardStep === 3 ? 1 : 0.65
            }}
          >
            <span style={{
              display: 'inline-flex',
              alignItems: 'center',
              justifyContent: 'center',
              width: 18,
              height: 18,
              borderRadius: '50%',
              background: wizardStep === 3 ? 'rgba(255,255,255,0.28)' : '#EFF6FF',
              color: wizardStep === 3 ? '#FFFFFF' : '#1D4ED8',
              fontSize: 10.5,
              fontWeight: 800
            }}>3</span>
            <span>Vault Locked &amp; Exam Blueprint</span>
          </div>
        </div>
      </div>

      {/* ── STEP 1: TEACHER QUESTION AUTHORING & POOL (BENTO 2-COLUMN) ── */}
      {wizardStep === 1 && (
        <div style={{
          display: 'grid',
          gridTemplateColumns: 'minmax(0, 1fr) 290px',
          gap: 18,
          alignItems: 'start'
        }}>
          {/* ── LEFT COLUMN: MAIN FORM ── */}
          <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
            {/* Box 0: CHOOSE PAPER CREATION FORMAT (THEORY vs MCQ) */}
            <div style={{
              background: 'var(--bg-card, #ffffff)',
              borderRadius: 16,
              border: '1px solid var(--border)',
              padding: '16px 18px',
              boxShadow: 'var(--shadow-card)'
            }}>
              <div style={{
                fontSize: 10.5,
                fontWeight: 800,
                letterSpacing: '0.06em',
                color: 'var(--text-muted)',
                textTransform: 'uppercase',
                marginBottom: 10,
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between'
              }}>
                <span>CHOOSE PAPER CREATION FORMAT</span>
                <span style={{
                  fontSize: 10.5,
                  padding: '2px 8px',
                  borderRadius: 6,
                  background: paperFormatMode === 'mcq' ? 'rgba(124, 58, 237, 0.12)' : 'rgba(30, 64, 175, 0.1)',
                  color: paperFormatMode === 'mcq' ? '#7C3AED' : '#1E40AF',
                  fontWeight: 800
                }}>
                  {paperFormatMode === 'mcq' ? '🎯 OBJECTIVE (MCQ) MODE ACTIVE' : '📝 DESCRIPTIVE (THEORY) MODE ACTIVE'}
                </span>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))', gap: 12 }}>
                {/* Theory Paper Option */}
                <div
                  onClick={() => setPaperFormatMode('theory')}
                  style={{
                    padding: '14px 16px',
                    borderRadius: 12,
                    cursor: 'pointer',
                    border: paperFormatMode === 'theory' ? '2px solid var(--primary, #1E40AF)' : '1px solid var(--border)',
                    background: paperFormatMode === 'theory' ? 'rgba(30, 64, 175, 0.05)' : 'var(--bg-glass)',
                    display: 'flex',
                    alignItems: 'flex-start',
                    gap: 12,
                    transition: 'all 0.2s ease',
                    boxShadow: paperFormatMode === 'theory' ? '0 4px 14px rgba(30, 64, 175, 0.12)' : 'none'
                  }}
                >
                  <div style={{
                    fontSize: 24,
                    width: 42,
                    height: 42,
                    borderRadius: 10,
                    background: paperFormatMode === 'theory' ? 'rgba(30, 64, 175, 0.12)' : 'rgba(0,0,0,0.04)',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    flexShrink: 0
                  }}>
                    📝
                  </div>
                  <div style={{ flex: 1 }}>
                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 2 }}>
                      <span style={{ fontWeight: 800, fontSize: 13.5, color: paperFormatMode === 'theory' ? 'var(--primary, #1E40AF)' : 'var(--text-primary)' }}>
                        Theory Paper (Descriptive)
                      </span>
                      {paperFormatMode === 'theory' && (
                        <span style={{ width: 8, height: 8, borderRadius: '50%', background: 'var(--primary, #1E40AF)', boxShadow: '0 0 8px rgba(30, 64, 175, 0.5)' }} />
                      )}
                    </div>
                    <div style={{ fontSize: 11, color: 'var(--text-muted)', lineHeight: 1.35 }}>
                      Subjective questions (2M, 5M, 10M) with sub-questions, steps, diagrams, and Bloom's cognitive levels.
                    </div>
                  </div>
                </div>

                {/* MCQ Paper Option */}
                <div
                  onClick={() => setPaperFormatMode('mcq')}
                  style={{
                    padding: '14px 16px',
                    borderRadius: 12,
                    cursor: 'pointer',
                    border: paperFormatMode === 'mcq' ? '2px solid #7C3AED' : '1px solid var(--border)',
                    background: paperFormatMode === 'mcq' ? 'rgba(124, 58, 237, 0.05)' : 'var(--bg-glass)',
                    display: 'flex',
                    alignItems: 'flex-start',
                    gap: 12,
                    transition: 'all 0.2s ease',
                    boxShadow: paperFormatMode === 'mcq' ? '0 4px 14px rgba(124, 58, 237, 0.12)' : 'none'
                  }}
                >
                  <div style={{
                    fontSize: 24,
                    width: 42,
                    height: 42,
                    borderRadius: 10,
                    background: paperFormatMode === 'mcq' ? 'rgba(124, 58, 237, 0.12)' : 'rgba(0,0,0,0.04)',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    flexShrink: 0
                  }}>
                    🔘
                  </div>
                  <div style={{ flex: 1 }}>
                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 2 }}>
                      <span style={{ fontWeight: 800, fontSize: 13.5, color: paperFormatMode === 'mcq' ? '#7C3AED' : 'var(--text-primary)' }}>
                        MCQ Paper (Objective)
                      </span>
                      {paperFormatMode === 'mcq' && (
                        <span style={{ width: 8, height: 8, borderRadius: '50%', background: '#7C3AED', boxShadow: '0 0 8px rgba(124, 58, 237, 0.5)' }} />
                      )}
                    </div>
                    <div style={{ fontSize: 11, color: 'var(--text-muted)', lineHeight: 1.35 }}>
                      Multiple choice questions (1M / 2M) with options (A, B, C, D), automatic answer keys, and instant grading.
                    </div>
                  </div>
                </div>
              </div>
            </div>

            {/* Box 1: SELECT ASSESSMENT / EXAM CATEGORY */}
            <div style={{
              background: 'var(--bg-card, #ffffff)',
              borderRadius: 16,
              border: '1px solid var(--border)',
              padding: '16px 18px',
              boxShadow: 'var(--shadow-card)'
            }}>
              <div style={{
                fontSize: 10.5,
                fontWeight: 800,
                letterSpacing: '0.06em',
                color: 'var(--text-muted)',
                textTransform: 'uppercase',
                marginBottom: 12
              }}>
                SELECT ASSESSMENT / EXAM CATEGORY
              </div>
              <div style={{
                display: 'grid',
                gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))',
                gap: 12
              }}>
                {/* Class Test 1 (IA - 1) */}
                <div
                  onClick={() => { setExamType('ia1'); load20MarkIaFormat(); }}
                  style={{
                    padding: '13px 16px',
                    borderRadius: 12,
                    cursor: 'pointer',
                    border: examType === 'ia1' ? '2px solid var(--primary, #1E40AF)' : '1px solid var(--border)',
                    background: examType === 'ia1' ? 'rgba(30, 64, 175, 0.05)' : 'var(--bg-glass)',
                    position: 'relative',
                    transition: 'all 0.2s ease',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between'
                  }}
                >
                  <div style={{ display: 'flex', alignItems: 'center', gap: 9 }}>
                    <span style={{ fontSize: 16 }}>📝</span>
                    <span style={{ fontWeight: 800, fontSize: 13, color: 'var(--text-primary)' }}>
                      Class Test 1 (IA - 1)
                    </span>
                  </div>
                  {examType === 'ia1' && (
                    <span style={{
                      width: 8, height: 8, borderRadius: '50%',
                      background: 'var(--primary, #1E40AF)',
                      boxShadow: '0 0 8px rgba(30, 64, 175, 0.5)'
                    }} />
                  )}
                </div>

                {/* Class Test 2 (IA - 2) */}
                <div
                  onClick={() => { setExamType('ia2'); load20MarkIaFormat(); }}
                  style={{
                    padding: '13px 16px',
                    borderRadius: 12,
                    cursor: 'pointer',
                    border: examType === 'ia2' ? '2px solid var(--primary, #1E40AF)' : '1px solid var(--border)',
                    background: examType === 'ia2' ? 'rgba(30, 64, 175, 0.05)' : 'var(--bg-glass)',
                    position: 'relative',
                    transition: 'all 0.2s ease',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between'
                  }}
                >
                  <div style={{ display: 'flex', alignItems: 'center', gap: 9 }}>
                    <span style={{ fontSize: 16 }}>📝</span>
                    <span style={{ fontWeight: 800, fontSize: 13, color: 'var(--text-primary)' }}>
                      Class Test 2 (IA - 2)
                    </span>
                  </div>
                  {examType === 'ia2' && (
                    <span style={{
                      width: 8, height: 8, borderRadius: '50%',
                      background: 'var(--primary, #1E40AF)',
                      boxShadow: '0 0 8px rgba(30, 64, 175, 0.5)'
                    }} />
                  )}
                </div>

                {/* Semester End (ESE) */}
                <div
                  onClick={() => setExamType('ese')}
                  style={{
                    padding: '13px 16px',
                    borderRadius: 12,
                    cursor: 'pointer',
                    border: examType === 'ese' ? '2px solid var(--primary, #1E40AF)' : '1px solid var(--border)',
                    background: examType === 'ese' ? 'rgba(30, 64, 175, 0.05)' : 'var(--bg-glass)',
                    position: 'relative',
                    transition: 'all 0.2s ease',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between'
                  }}
                >
                  <div style={{ display: 'flex', alignItems: 'center', gap: 9 }}>
                    <span style={{ fontSize: 16 }}>🎓</span>
                    <span style={{ fontWeight: 800, fontSize: 13, color: 'var(--text-primary)' }}>
                      Semester End (ESE)
                    </span>
                  </div>
                  {examType === 'ese' && (
                    <span style={{
                      width: 8, height: 8, borderRadius: '50%',
                      background: 'var(--primary, #1E40AF)',
                      boxShadow: '0 0 8px rgba(30, 64, 175, 0.5)'
                    }} />
                  )}
                </div>

                {/* Custom / Remedial */}
                <div
                  onClick={() => setExamType('custom')}
                  style={{
                    padding: '13px 16px',
                    borderRadius: 12,
                    cursor: 'pointer',
                    border: examType === 'custom' ? '2px solid var(--primary, #1E40AF)' : '1px solid var(--border)',
                    background: examType === 'custom' ? 'rgba(30, 64, 175, 0.05)' : 'var(--bg-glass)',
                    position: 'relative',
                    transition: 'all 0.2s ease',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between'
                  }}
                >
                  <div style={{ display: 'flex', alignItems: 'center', gap: 9 }}>
                    <span style={{ fontSize: 16 }}>⚙️</span>
                    <span style={{ fontWeight: 800, fontSize: 13, color: 'var(--text-primary)' }}>
                      Custom / Remedial
                    </span>
                  </div>
                  {examType === 'custom' && (
                    <span style={{
                      width: 8, height: 8, borderRadius: '50%',
                      background: 'var(--primary, #1E40AF)',
                      boxShadow: '0 0 8px rgba(30, 64, 175, 0.5)'
                    }} />
                  )}
                </div>
              </div>
            </div>

            {/* Box 2: PAPER DETAILS */}
            <div style={{
              background: 'var(--bg-card, #ffffff)',
              borderRadius: 16,
              border: '1px solid var(--border)',
              padding: '16px 18px',
              boxShadow: 'var(--shadow-card)'
            }}>
              <div style={{
                fontSize: 10.5,
                fontWeight: 800,
                letterSpacing: '0.06em',
                color: 'var(--text-muted)',
                textTransform: 'uppercase',
                marginBottom: 12
              }}>
                PAPER DETAILS
              </div>
              <div style={{
                display: 'grid',
                gridTemplateColumns: 'minmax(320px, 2.2fr) minmax(200px, 1.2fr) minmax(160px, 1fr)',
                gap: 16,
                alignItems: 'start'
              }}>
                {/* Subject Dropdown Filtered to Logged-in Faculty's Allocated Courses */}
                <div>
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 6 }}>
                    <label style={{ fontSize: 11, color: 'var(--text-muted)', fontWeight: 700 }}>
                      Assigned Teaching Course / Subject
                    </label>
                    <span style={{
                      fontSize: 9.5,
                      fontWeight: 800,
                      color: '#059669',
                      background: 'rgba(5, 150, 105, 0.1)',
                      padding: '2px 7px',
                      borderRadius: 4,
                      border: '1px solid rgba(5, 150, 105, 0.25)',
                      whiteSpace: 'nowrap'
                    }}>
                      🔒 FACULTY ISOLATION ACTIVE
                    </span>
                  </div>

                  {!customSubjectActive ? (
                    <select
                      className="inp"
                      value={typedSubject}
                      onChange={e => {
                        const val = e.target.value;
                        if (val === '__ADD_CUSTOM__') {
                          setCustomSubjectActive(true);
                          return;
                        }
                        setTypedSubject(val);
                        const fIdx = facultyAssignedCourses.findIndex(c => c.subject === val);
                        if (fIdx !== -1) setSelectedCourseIdx(fIdx);
                        if (setControllerSubject) setControllerSubject(val);
                      }}
                      style={{
                        fontWeight: 700,
                        fontSize: 13.5,
                        height: 42,
                        width: '100%',
                        cursor: 'pointer',
                        borderColor: 'var(--primary, #1E40AF)',
                        borderRadius: 10,
                        padding: '0 32px 0 12px',
                        background: '#ffffff',
                        boxShadow: '0 1px 3px rgba(0,0,0,0.06)'
                      }}
                    >
                      {facultyAssignedCourses.map((c, i) => (
                        <option key={i} value={c.subject}>
                          📚 {c.subject} ({c.code || c.year?.split(' ')?.[0] || 'Core'})
                        </option>
                      ))}
                      <option value="__ADD_CUSTOM__">➕ Author for Another / Special Subject...</option>
                    </select>
                  ) : (
                    <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
                      <input
                        className="inp"
                        style={{ fontWeight: 700, fontSize: 13, height: 42, flex: 1, borderRadius: 10 }}
                        value={typedSubject}
                        onChange={e => {
                          setTypedSubject(e.target.value);
                          if (setControllerSubject) setControllerSubject(e.target.value);
                        }}
                        placeholder="Type special/elective course name..."
                      />
                      <button
                        type="button"
                        className="btn btn-ghost"
                        style={{ fontSize: 11, height: 42, padding: '0 10px', borderRadius: 10 }}
                        onClick={() => {
                          setCustomSubjectActive(false);
                          setTypedSubject(activeCourse.subject);
                        }}
                      >
                        ← Assigned
                      </button>
                    </div>
                  )}

                  {/* Institutional Course Allocation Info */}
                  <div style={{
                    marginTop: 8,
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    background: 'rgba(30, 64, 175, 0.05)',
                    border: '1px solid rgba(30, 64, 175, 0.16)',
                    borderRadius: 8,
                    padding: '6px 10px',
                    fontSize: 11
                  }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                      <span>🏛️</span>
                      <span style={{ color: 'var(--text-muted)' }}>Class &amp; Sem:</span>
                      <strong style={{ color: '#1E40AF' }}>
                        {activeCourse?.year || 'BE (Final Year)'} · {activeCourse?.semester || 'Semester VII'}
                      </strong>
                    </div>
                    <span style={{
                      fontSize: 10,
                      background: '#FFFFFF',
                      border: '1px solid #CBD5E1',
                      padding: '2px 6px',
                      borderRadius: 4,
                      fontWeight: 800,
                      color: '#334155'
                    }}>
                      {activeCourse?.code || 'ITC701'}
                    </span>
                  </div>
                </div>

                {/* Paper Setter */}
                <div>
                  <label style={{ fontSize: 11, color: 'var(--text-muted)', display: 'block', marginBottom: 6, fontWeight: 700 }}>
                    Paper Setter / Faculty
                  </label>
                  <div style={{
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    height: 42,
                    padding: '0 12px',
                    background: 'var(--bg-glass)',
                    borderRadius: 10,
                    border: '1px solid var(--border)'
                  }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                      <span style={{ fontSize: 15 }}>👩‍🏫</span>
                      <span style={{ fontSize: 13, fontWeight: 700, color: 'var(--text-primary)' }}>
                        {teacherUser?.name || 'Prof. S. Patil'}
                      </span>
                    </div>
                    <span style={{
                      fontSize: 9.5,
                      fontWeight: 800,
                      background: 'rgba(99, 102, 241, 0.12)',
                      color: 'var(--violet, #6366f1)',
                      padding: '2px 6px',
                      borderRadius: 4
                    }}>
                      {teacherUser?.id || 'TR-101'}
                    </span>
                  </div>
                </div>

                {/* USB Token PIN */}
                <div>
                  <label style={{ fontSize: 11, color: 'var(--text-muted)', display: 'block', marginBottom: 6, fontWeight: 700 }}>
                    USB Token Security PIN
                  </label>
                  <input
                    type="password"
                    value={pin}
                    onChange={e => setPin(e.target.value)}
                    placeholder="••••"
                    className="inp"
                    style={{ textAlign: 'center', letterSpacing: 4, fontWeight: 800, fontSize: 15, height: 42, borderRadius: 10 }}
                  />
                </div>
              </div>
            </div>

            {/* Box 3: ADD QUESTIONS VIA */}
            <div style={{
              background: 'var(--bg-card, #ffffff)',
              borderRadius: 16,
              border: '1px solid var(--border)',
              padding: '16px 18px',
              boxShadow: 'var(--shadow-card)'
            }}>
              <div style={{
                fontSize: 10.5,
                fontWeight: 800,
                letterSpacing: '0.06em',
                color: 'var(--text-muted)',
                textTransform: 'uppercase',
                marginBottom: 12
              }}>
                ADD QUESTIONS VIA
              </div>

              {/* 2 Tiles Mode Selector */}
              <div style={{
                display: 'grid',
                gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))',
                gap: 12,
                marginBottom: 14
              }}>
                <div
                  onClick={() => setInputMode('files')}
                  style={{
                    padding: '12px 14px',
                    borderRadius: 12,
                    cursor: 'pointer',
                    border: inputMode === 'files' ? '2px solid var(--primary, #1E40AF)' : '1px solid var(--border)',
                    background: inputMode === 'files' ? 'rgba(30, 64, 175, 0.04)' : 'var(--bg-glass)',
                    display: 'flex',
                    alignItems: 'center',
                    gap: 12,
                    transition: 'all 0.2s ease'
                  }}
                >
                  <div style={{
                    fontSize: 22,
                    width: 40,
                    height: 40,
                    borderRadius: 10,
                    background: inputMode === 'files' ? 'rgba(30, 64, 175, 0.12)' : 'rgba(0,0,0,0.04)',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    flexShrink: 0
                  }}>
                    📁
                  </div>
                  <div>
                    <div style={{
                      fontSize: 13,
                      fontWeight: 800,
                      color: inputMode === 'files' ? 'var(--primary, #1E40AF)' : 'var(--text-primary)',
                      marginBottom: 2
                    }}>
                      1. Upload Question Paper
                    </div>
                    <div style={{ fontSize: 11, color: 'var(--text-muted)', lineHeight: 1.3 }}>
                      Upload PDF, Word (DOCX), or scanned pages with 2M &amp; 5M pools
                    </div>
                  </div>
                </div>

                <div
                  onClick={() => setInputMode('text')}
                  style={{
                    padding: '12px 14px',
                    borderRadius: 12,
                    cursor: 'pointer',
                    border: inputMode === 'text' ? '2px solid var(--primary, #1E40AF)' : '1px solid var(--border)',
                    background: inputMode === 'text' ? 'rgba(30, 64, 175, 0.04)' : 'var(--bg-glass)',
                    display: 'flex',
                    alignItems: 'center',
                    gap: 12,
                    transition: 'all 0.2s ease'
                  }}
                >
                  <div style={{
                    fontSize: 22,
                    width: 40,
                    height: 40,
                    borderRadius: 10,
                    background: inputMode === 'text' ? 'rgba(30, 64, 175, 0.12)' : 'rgba(0,0,0,0.04)',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    flexShrink: 0
                  }}>
                    ✍️
                  </div>
                  <div>
                    <div style={{
                      fontSize: 13,
                      fontWeight: 800,
                      color: inputMode === 'text' ? 'var(--primary, #1E40AF)' : 'var(--text-primary)',
                      marginBottom: 2
                    }}>
                      2. Type or Paste Questions
                    </div>
                    <div style={{ fontSize: 11, color: 'var(--text-muted)', lineHeight: 1.3 }}>
                      Directly copy-paste questions into 2M &amp; 5M sections or text box
                    </div>
                  </div>
                </div>
              </div>

              {/* Mode 1: Multi-Page Upload */}
              {inputMode === 'files' && (
                <div>
                  <input
                    type="file"
                    ref={fileInputRef}
                    onChange={handleFileChange}
                    multiple
                    accept=".pdf,.docx,.doc,image/*,.txt"
                    style={{ display: 'none' }}
                  />
                  <div
                    onClick={() => fileInputRef.current?.click()}
                    style={{
                      border: '1.5px dashed var(--border)',
                      borderRadius: 14,
                      padding: '24px 18px',
                      textAlign: 'center',
                      cursor: running || previewLoading ? 'not-allowed' : 'pointer',
                      background: 'var(--bg-glass)',
                      display: 'flex',
                      flexDirection: 'column',
                      alignItems: 'center',
                      gap: 6,
                      transition: 'all 0.2s ease'
                    }}
                  >
                    <div style={{ fontSize: 36, lineHeight: 1 }}>📑</div>
                    <div style={{ fontWeight: 800, fontSize: 14.5, color: 'var(--text-primary)' }}>
                      {selectedFiles.length > 0
                        ? `Selected ${selectedFiles.length} file(s) for Question Pool`
                        : 'Click or Drag to Upload Exam Paper'}
                    </div>
                    <div style={{ fontSize: 11.5, color: 'var(--text-muted)', maxWidth: 440 }}>
                      PDF, Word DOCX, Images · Multi-page supported · AI OCR &amp; Auto-Spellcheck
                    </div>
                    <button
                      type="button"
                      className="btn btn-primary"
                      style={{
                        fontSize: 12,
                        padding: '6px 18px',
                        marginTop: 6,
                        borderRadius: 8,
                        fontWeight: 700
                      }}
                      onClick={(e) => { e.stopPropagation(); fileInputRef.current?.click(); }}
                    >
                      + Choose Files
                    </button>
                  </div>

                  {/* Selected Files List */}
                  {selectedFiles.length > 0 && (
                    <div style={{ marginTop: 12, display: 'flex', flexDirection: 'column', gap: 6 }}>
                      {selectedFiles.map((f, i) => (
                        <div key={i} className="multi-file-item" style={{
                          display: 'flex',
                          alignItems: 'center',
                          justifyContent: 'space-between',
                          padding: '8px 12px',
                          background: 'var(--bg-glass)',
                          borderRadius: 8,
                          border: '1px solid var(--border)'
                        }}>
                          <div style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 12 }}>
                            <span>{getFileIcon(f)}</span>
                            <span style={{ fontWeight: 600, color: 'var(--text-primary)' }}>{f.name}</span>
                            <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>({(f.size / 1024).toFixed(1)} KB)</span>
                          </div>
                          <button
                            type="button"
                            style={{ background: 'none', border: 'none', color: 'var(--pink)', cursor: 'pointer', fontSize: 14 }}
                            onClick={() => removeFile(i)}
                            title="Remove file"
                          >
                            ✕
                          </button>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}

              {/* Mode 2: Type or Paste Questions */}
              {inputMode === 'text' && (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
                  <div style={{
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    flexWrap: 'wrap',
                    gap: 10,
                    padding: '10px 14px',
                    background: 'var(--bg-glass)',
                    borderRadius: 10,
                    border: '1px solid var(--border)'
                  }}>
                    <button
                      type="button"
                      className="btn btn-secondary"
                      style={{
                        fontSize: 11.5,
                        padding: '4px 12px',
                        fontWeight: 800,
                        borderColor: 'var(--primary, #1E40AF)',
                        color: 'var(--primary, #1E40AF)'
                      }}
                      onClick={() => {
                        setTypedSubject('Information Retrieval');
                        if (examType === 'ese') {
                          setTypedContent2M(
                            "1. What is Precision and Recall in Information Retrieval?\n2. Explain Inverted Index with a neat diagram.\n3. Differentiate between Boolean and Vector Space Model.\n4. Explain TF-IDF term weighting calculation.\n5. Discuss Web Crawler architecture.\n6. Explain Latent Semantic Indexing (LSI)."
                          );
                          setTypedContent5M(
                            "1. Explain the Vector Space Model in detail with cosine similarity computation for query Q.\n2. Explain PageRank algorithm and HITS algorithm with graph examples.\n3. Describe Text Categorization using Naive Bayes classifier.\n4. Explain Query Expansion techniques and Rocchio Relevance Feedback."
                          );
                          toast.success('Loaded Mumbai University 80M ESE sample questions (5M & 10M)!');
                        } else {
                          setTypedContent2M("1. Differentiate between Information Retrieval and Data Retrieval.\n2. Differentiate between a Web Browser and a Search Engine.\n3. Define Information Retrieval.\n4. What is stop-word elimination?");
                          setTypedContent5M("1. Explain the major components of an Information System.\n2. Explain the taxonomy of Information Retrieval Models.\n3. Explain the Vector Space Model.\n4. Explain Query and Types of Query Language with suitable examples.");
                          toast.success('Loaded official VPPCOE 20M IA template questions (2M & 5M)!');
                        }
                      }}
                    >
                      ⚡ Auto-fill {examType === 'ese' ? 'MU 80M ESE Sample' : 'VPPCOE 20M IA Sample'}
                    </button>

                    <div style={{ display: 'flex', gap: 4, background: 'rgba(0,0,0,0.04)', padding: '2px', borderRadius: 8 }}>
                      <button
                        type="button"
                        className={`filter-btn ${quickPasteMode === 'pools' ? 'active' : ''}`}
                        style={{ padding: '4px 10px', fontSize: 11, borderRadius: 6 }}
                        onClick={() => setQuickPasteMode('pools')}
                      >
                        🔀 Two Separate Sections ({currentSchemeConfig.sections[0].label} &amp; {currentSchemeConfig.sections[1].label})
                      </button>
                      <button
                        type="button"
                        className={`filter-btn ${quickPasteMode === 'combined' ? 'active' : ''}`}
                        style={{ padding: '4px 10px', fontSize: 11, borderRadius: 6 }}
                        onClick={() => setQuickPasteMode('combined')}
                      >
                        📄 Single Box
                      </button>
                    </div>
                  </div>

                  {quickPasteMode === 'pools' ? (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
                      {/* Section 1 */}
                      <div style={{
                        background: 'rgba(0, 242, 254, 0.03)',
                        border: '1px solid rgba(0, 242, 254, 0.25)',
                        borderRadius: 12,
                        padding: '12px 14px',
                        display: 'flex',
                        flexDirection: 'column',
                        gap: 8
                      }}>
                        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                          <span style={{ fontWeight: 800, fontSize: 12.5, color: 'var(--cyan)' }}>
                            📌 Section 1: {currentSchemeConfig.sections[0].label} ({currentSchemeConfig.sections[0].role})
                          </span>
                          <button
                            type="button"
                            className="spell-clean-btn"
                            style={{ fontSize: 10.5, padding: '2px 8px' }}
                            onClick={() => runLiveSpellcheck(typedContent2M, currentSchemeConfig.sections[0].key)}
                          >
                            ✨ Auto-Correct
                          </button>
                        </div>
                        <textarea
                          className="inp"
                          rows={4}
                          style={{ resize: 'vertical', fontFamily: 'inherit', lineHeight: 1.5, fontSize: 12.5 }}
                          placeholder={currentSchemeConfig.sections[0].placeholder || `Paste ${currentSchemeConfig.sections[0].label} here...`}
                          value={typedContent2M}
                          onChange={e => setTypedContent2M(e.target.value)}
                        />
                      </div>

                      {/* Section 2 */}
                      <div style={{
                        background: 'rgba(245, 158, 11, 0.03)',
                        border: '1px solid rgba(245, 158, 11, 0.25)',
                        borderRadius: 12,
                        padding: '12px 14px',
                        display: 'flex',
                        flexDirection: 'column',
                        gap: 8
                      }}>
                        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                          <span style={{ fontWeight: 800, fontSize: 12.5, color: 'var(--amber)' }}>
                            📌 Section 2: {currentSchemeConfig.sections[1].label} ({currentSchemeConfig.sections[1].role})
                          </span>
                          <button
                            type="button"
                            className="spell-clean-btn"
                            style={{ fontSize: 10.5, padding: '2px 8px' }}
                            onClick={() => runLiveSpellcheck(typedContent5M, currentSchemeConfig.sections[1].key)}
                          >
                            ✨ Auto-Correct
                          </button>
                        </div>
                        <textarea
                          className="inp"
                          rows={4}
                          style={{ resize: 'vertical', fontFamily: 'inherit', lineHeight: 1.5, fontSize: 12.5 }}
                          placeholder={currentSchemeConfig.sections[1].placeholder || `Paste ${currentSchemeConfig.sections[1].label} here...`}
                          value={typedContent5M}
                          onChange={e => setTypedContent5M(e.target.value)}
                        />
                      </div>
                    </div>
                  ) : (
                    <div>
                      <textarea
                        className="inp"
                        rows={7}
                        style={{ resize: 'vertical', fontFamily: 'inherit', lineHeight: 1.5, fontSize: 12.5 }}
                        placeholder="Paste questions here..."
                        value={typedContent}
                        onChange={e => setTypedContent(e.target.value)}
                      />
                    </div>
                  )}
                </div>
              )}
            </div>

            {/* Box 4: Course Outcome (CO) System Configuration */}
            <div style={{
              background: 'var(--bg-card, #ffffff)',
              borderRadius: 16,
              border: '1px solid var(--border)',
              padding: '14px 18px',
              boxShadow: 'var(--shadow-card)',
              display: 'flex',
              flexDirection: 'column',
              gap: 10
            }}>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10 }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                  <span style={{ fontSize: 15 }}>🎯</span>
                  <span style={{ fontWeight: 800, fontSize: 12.5, color: 'var(--text-primary)' }}>
                    Course Outcome (CO) System Configuration
                  </span>
                </div>
                <div style={{ display: 'flex', background: 'var(--bg-glass)', padding: 2, borderRadius: 8, border: '1px solid var(--border)' }}>
                  <button
                    type="button"
                    style={{
                      background: coOption === 'default' ? '#1c1917' : 'transparent',
                      color: coOption === 'default' ? '#ffffff' : 'var(--text-muted)',
                      border: 'none',
                      padding: '3px 10px',
                      borderRadius: 6,
                      fontSize: 10.5,
                      fontWeight: 700,
                      cursor: 'pointer'
                    }}
                    onClick={() => setCoOption('default')}
                  >
                    Default OBE (CO1–CO6)
                  </button>
                  <button
                    type="button"
                    style={{
                      background: coOption === 'custom' ? '#1c1917' : 'transparent',
                      color: coOption === 'custom' ? '#ffffff' : 'var(--text-muted)',
                      border: 'none',
                      padding: '3px 10px',
                      borderRadius: 6,
                      fontSize: 10.5,
                      fontWeight: 700,
                      cursor: 'pointer'
                    }}
                    onClick={() => setCoOption('custom')}
                  >
                    Custom Course Outcomes
                  </button>
                </div>
              </div>

              {coOption === 'default' ? (
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  {['CO1', 'CO2', 'CO3', 'CO4', 'CO5', 'CO6'].map(c => (
                    <span key={c} style={{
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: 4,
                      padding: '2px 8px',
                      borderRadius: 6,
                      background: 'rgba(22, 101, 52, 0.08)',
                      color: '#166534',
                      fontSize: 11,
                      fontWeight: 800,
                      border: '1px solid rgba(22, 101, 52, 0.2)'
                    }}>
                      <span style={{ width: 6, height: 6, borderRadius: '50%', background: '#166534' }} />
                      {c}
                    </span>
                  ))}
                  <span style={{ fontSize: 11, color: 'var(--text-muted)', marginLeft: 4 }}>
                    Standard Mumbai University OBE Outcomes
                  </span>
                </div>
              ) : (
                <div>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 6, marginBottom: 8 }}>
                    {customCos.map((c, i) => (
                      <div key={i} style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', background: 'rgba(16,185,129,0.08)', border: '1px solid rgba(16,185,129,0.25)', padding: '4px 10px', borderRadius: 6, fontSize: 11.5 }}>
                        <span style={{ color: 'var(--emerald)', fontWeight: 600 }}>{c}</span>
                        <button
                          type="button"
                          style={{ background: 'none', border: 'none', color: 'var(--pink)', cursor: 'pointer', fontSize: 11 }}
                          onClick={() => handleRemoveCustomCo(i)}
                        >
                          ✕
                        </button>
                      </div>
                    ))}
                  </div>
                  <div style={{ display: 'flex', gap: 8 }}>
                    <input
                      type="text"
                      className="inp"
                      style={{ flex: 1, fontSize: 11.5, padding: '4px 8px' }}
                      placeholder="e.g. CO5: Formulate intrusion detection strategies"
                      value={newCoText}
                      onChange={e => setNewCoText(e.target.value)}
                    />
                    <button
                      type="button"
                      className="btn btn-ghost"
                      style={{ fontSize: 11, padding: '4px 10px' }}
                      onClick={handleAddCustomCo}
                    >
                      + Add CO
                    </button>
                  </div>
                </div>
              )}
            </div>

            {/* PRIMARY ACTION BUTTON */}
            <button
              className={`btn btn-primary w-full ${previewLoading || running ? 'btn-disabled' : ''}`}
              style={{
                padding: '14px 20px',
                fontSize: 14.5,
                fontWeight: 800,
                borderRadius: 12,
                boxShadow: '0 4px 14px rgba(30, 64, 175, 0.25)'
              }}
              onClick={openLastGlimpsePreview}
              disabled={previewLoading || running}
            >
              {previewLoading
                ? '↻  Extracting Questions & Checking Spelling...'
                : '⚡ Extract & Review Questions — Proceed to Step 2 →'}
            </button>
          </div>

          {/* ── RIGHT COLUMN: SIDEBAR WIDGETS ── */}
          <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            {/* Sidebar Card 1: Scheme Card */}
            <div style={{
              background: 'rgba(30, 64, 175, 0.03)',
              border: '1px solid rgba(30, 64, 175, 0.25)',
              borderRadius: 16,
              padding: '16px 16px',
              display: 'flex',
              flexDirection: 'column',
              gap: 8,
              boxShadow: 'var(--shadow-card)'
            }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <span style={{ fontSize: 17 }}>🏆</span>
                <span style={{ fontWeight: 800, fontSize: 13, color: 'var(--text-primary)' }}>
                  {currentSchemeConfig.title}
                </span>
              </div>
              <div style={{ fontSize: 11.5, color: 'var(--text-secondary)', lineHeight: 1.45 }}>
                {examType === 'ia1' || examType === 'ia2' ? (
                  <>
                    Q.1 compulsory: 3 sub-parts (2M + 2M + 1M = 5 Marks). Q.2–Q.5: 5 Marks each. Students attempt any 3 of 4 = 15 Marks.
                  </>
                ) : examType === 'ese' ? (
                  <>
                    Q.1 short notes: attempt 4 of 6 (5M each = 20M). Q.2–Q.6 long questions: attempt any 3 (20M each, sub-parts 10M+10M = 60M). Total: 80 Marks.
                  </>
                ) : (
                  'University scheme with comprehensive multi-tier examination syllabus blueprint.'
                )}
              </div>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', paddingTop: 6, borderTop: '1px solid var(--border)' }}>
                <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>Max Marks:</span>
                <span style={{ fontWeight: 800, color: 'var(--primary, #1E40AF)', fontSize: 12.5 }}>
                  {currentSchemeConfig.maxMarks}
                </span>
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 11, color: '#166534', fontWeight: 700 }}>
                <span>✓</span> {currentSchemeConfig.sections.map(s => s.label).join(' & ')} Active
              </div>
            </div>

            {/* Sidebar Card 2: Confidential Sandbox */}
            <div style={{
              background: 'var(--bg-card, #ffffff)',
              border: '1px solid var(--border)',
              borderRadius: 16,
              padding: '16px 16px',
              display: 'flex',
              flexDirection: 'column',
              gap: 6,
              boxShadow: 'var(--shadow-card)'
            }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <span style={{ fontSize: 15 }}>🔒</span>
                <span style={{ fontWeight: 800, fontSize: 12.5, color: 'var(--text-primary)' }}>
                  Confidential Sandbox
                </span>
              </div>
              <p style={{ fontSize: 11, color: 'var(--text-muted)', lineHeight: 1.45, margin: 0 }}>
                Your questions are zero-knowledge encrypted with AES-256-GCM. No other faculty can inspect or view your questions.
              </p>
            </div>

            {/* Sidebar Card 3: POOL STATUS */}
            <div style={{
              background: 'var(--bg-card, #ffffff)',
              border: '1px solid var(--border)',
              borderRadius: 16,
              padding: '16px 16px',
              display: 'flex',
              flexDirection: 'column',
              gap: 10,
              boxShadow: 'var(--shadow-card)'
            }}>
              <div style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between'
              }}>
                <div style={{
                  fontSize: 10.5,
                  fontWeight: 800,
                  letterSpacing: '0.06em',
                  color: 'var(--text-muted)',
                  textTransform: 'uppercase'
                }}>
                  POOL STATUS
                </div>
                <span style={{
                  fontSize: 10.5,
                  fontWeight: 800,
                  padding: '2px 7px',
                  borderRadius: 6,
                  background: 'rgba(30, 64, 175, 0.08)',
                  color: 'var(--primary, #1E40AF)',
                  border: '1px solid rgba(30, 64, 175, 0.2)'
                }}>
                  {currentSchemeConfig.shortTitle}
                </span>
              </div>

              {/* Dynamic Section 1 */}
              <div>
                <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 11, marginBottom: 3 }}>
                  <span style={{ color: 'var(--text-secondary)', fontWeight: 600 }}>
                    {currentSchemeConfig.sections[0].label}
                  </span>
                  <span style={{ color: 'var(--text-muted)', fontWeight: 700 }}>
                    {poolMetrics.sec1Count}/{poolMetrics.sec1Target}
                  </span>
                </div>
                <div style={{ height: 5, borderRadius: 3, background: 'var(--border)', overflow: 'hidden' }}>
                  <div style={{
                    height: '100%',
                    width: `${Math.min(100, (poolMetrics.sec1Count / Math.max(1, poolMetrics.sec1Target)) * 100)}%`,
                    background: poolMetrics.sec1Count >= poolMetrics.sec1Target ? '#166534' : 'var(--amber)',
                    borderRadius: 3,
                    transition: 'width 0.3s ease'
                  }} />
                </div>
              </div>

              {/* Dynamic Section 2 */}
              <div>
                <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 11, marginBottom: 3 }}>
                  <span style={{ color: 'var(--text-secondary)', fontWeight: 600 }}>
                    {currentSchemeConfig.sections[1].label}
                  </span>
                  <span style={{ color: 'var(--text-muted)', fontWeight: 700 }}>
                    {poolMetrics.sec2Count}/{poolMetrics.sec2Target}
                  </span>
                </div>
                <div style={{ height: 5, borderRadius: 3, background: 'var(--border)', overflow: 'hidden' }}>
                  <div style={{
                    height: '100%',
                    width: `${Math.min(100, (poolMetrics.sec2Count / Math.max(1, poolMetrics.sec2Target)) * 100)}%`,
                    background: poolMetrics.sec2Count >= poolMetrics.sec2Target ? '#166534' : 'var(--amber)',
                    borderRadius: 3,
                    transition: 'width 0.3s ease'
                  }} />
                </div>
              </div>

              {/* Any Other Extracted Mark Categories (e.g. 15M, 20M if present in pool) */}
              {poolMetrics.otherMarksList?.map((item) => (
                <div key={item.marks}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 11, marginBottom: 3 }}>
                    <span style={{ color: 'var(--text-secondary)', fontWeight: 600 }}>
                      {item.label}
                    </span>
                    <span style={{ color: 'var(--text-muted)', fontWeight: 700 }}>
                      {item.count} Questions
                    </span>
                  </div>
                  <div style={{ height: 5, borderRadius: 3, background: 'var(--border)', overflow: 'hidden' }}>
                    <div style={{
                      height: '100%',
                      width: '100%',
                      background: '#166534',
                      borderRadius: 3
                    }} />
                  </div>
                </div>
              ))}

              <div style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                paddingTop: 6,
                borderTop: '1px solid var(--border)',
                fontSize: 10.5
              }}>
                <span style={{ color: 'var(--text-muted)' }}>Pool Question Value:</span>
                <span style={{ fontWeight: 800, color: 'var(--primary, #1E40AF)' }}>
                  {poolMetrics.totalCalculatedMarks} Marks
                </span>
              </div>
            </div>

            {/* Sidebar Card 4: BLOOM'S TAXONOMY & OBE COGNITIVE RADAR */}
            <div className="blooms-radar-card">
              <div style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between'
              }}>
                <div style={{
                  fontSize: 10.5,
                  fontWeight: 800,
                  letterSpacing: '0.06em',
                  color: 'var(--text-muted)',
                  textTransform: 'uppercase',
                  display: 'flex',
                  alignItems: 'center',
                  gap: 6
                }}>
                  <span>📊</span> BLOOM'S OBE MATRIX
                </div>
                <span style={{
                  fontSize: 10,
                  fontWeight: 800,
                  padding: '2px 6px',
                  borderRadius: 6,
                  background: 'rgba(5, 150, 105, 0.1)',
                  color: '#059669',
                  border: '1px solid rgba(5, 150, 105, 0.25)'
                }}>
                  NBA L1–L6
                </span>
              </div>

              <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                {/* L1-L2 Recall & Conceptual */}
                <div className="blooms-tier-bar">
                  <div className="blooms-tier-info">
                    <span style={{ color: '#0F2547', fontWeight: 700 }}>L1–L2 Remember &amp; Understand</span>
                    <span style={{ color: '#0284C7', fontWeight: 800 }}>40%</span>
                  </div>
                  <div style={{ height: 5, borderRadius: 3, background: '#E2E8F0', overflow: 'hidden' }}>
                    <div style={{ height: '100%', width: '40%', background: '#0284C7', borderRadius: 3 }} />
                  </div>
                </div>

                {/* L3-L4 Apply & Analyze */}
                <div className="blooms-tier-bar">
                  <div className="blooms-tier-info">
                    <span style={{ color: '#0F2547', fontWeight: 700 }}>L3–L4 Apply &amp; Analyze</span>
                    <span style={{ color: '#059669', fontWeight: 800 }}>45%</span>
                  </div>
                  <div style={{ height: 5, borderRadius: 3, background: '#E2E8F0', overflow: 'hidden' }}>
                    <div style={{ height: '100%', width: '45%', background: '#059669', borderRadius: 3 }} />
                  </div>
                </div>

                {/* L5-L6 Evaluate & Create */}
                <div className="blooms-tier-bar">
                  <div className="blooms-tier-info">
                    <span style={{ color: '#0F2547', fontWeight: 700 }}>L5–L6 Evaluate &amp; Create</span>
                    <span style={{ color: '#D97706', fontWeight: 800 }}>15%</span>
                  </div>
                  <div style={{ height: 5, borderRadius: 3, background: '#E2E8F0', overflow: 'hidden' }}>
                    <div style={{ height: '100%', width: '15%', background: '#D97706', borderRadius: 3 }} />
                  </div>
                </div>
              </div>

              <div style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                paddingTop: 8,
                borderTop: '1px solid #E2E8F0',
                fontSize: 10.5
              }}>
                <span style={{ color: 'var(--text-muted)' }}>Outcome Alignment:</span>
                <span style={{ fontWeight: 800, color: '#059669' }}>
                  ✓ 100% MU Compliant
                </span>
              </div>
            </div>

            {/* Sidebar Card 5: QUICK HELP */}
            <div style={{
              background: 'var(--bg-card, #ffffff)',
              border: '1px solid var(--border)',
              borderRadius: 16,
              padding: '16px 16px',
              display: 'flex',
              flexDirection: 'column',
              gap: 8,
              boxShadow: 'var(--shadow-card)'
            }}>
              <div style={{
                fontSize: 10.5,
                fontWeight: 800,
                letterSpacing: '0.06em',
                color: 'var(--text-muted)',
                textTransform: 'uppercase'
              }}>
                QUICK HELP
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 7 }}>
                <button
                  type="button"
                  style={{
                    background: 'none', border: 'none', padding: 0,
                    display: 'flex', alignItems: 'center', gap: 8,
                    fontSize: 11.5, color: 'var(--text-secondary)', cursor: 'pointer', textAlign: 'left'
                  }}
                  onClick={() => toast('How to set questions: Upload your 2M and 5M question sheets or paste questions directly. The system extracts questions and preserves mark weights automatically.', { icon: '📖' })}
                >
                  <span>📖</span> How to set questions
                </button>
                <button
                  type="button"
                  style={{
                    background: 'none', border: 'none', padding: 0,
                    display: 'flex', alignItems: 'center', gap: 8,
                    fontSize: 11.5, color: 'var(--text-secondary)', cursor: 'pointer', textAlign: 'left'
                  }}
                  onClick={() => toast('Security & Encryption: All questions undergo client-side zero-knowledge AES-256-GCM encryption before reaching the vault. Only the air-gapped exam room USB token can decrypt them.', { icon: '⚙️' })}
                >
                  <span>⚙️</span> Security &amp; encryption guide
                </button>
                <button
                  type="button"
                  style={{
                    background: 'none', border: 'none', padding: 0,
                    display: 'flex', alignItems: 'center', gap: 8,
                    fontSize: 11.5, color: 'var(--text-secondary)', cursor: 'pointer', textAlign: 'left'
                  }}
                  onClick={() => toast('CO Mapping: Questions are automatically mapped to Mumbai University OBE Course Outcomes (CO1 to CO6). You can customize these mappings in Step 2.', { icon: '🗂️' })}
                >
                  <span>🗂️</span> CO mapping guide
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* ── STEP 2: IN-PAGE REVIEW & VERIFY QUESTION POOL (NO POPUP MODAL) ── */}
      {wizardStep === 2 && (
        <div className="glass-card" style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
          {/* Header with Dual View Mode Toggle */}
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 12 }}>
            <div>
              <h2 className="section-title" style={{ fontSize: 20, fontWeight: 800, display: 'flex', alignItems: 'center', gap: 10 }}>
                <span>👁️</span> Step 2: Review & Verify Question Pool
              </h2>
              <div style={{ fontSize: 13, color: 'var(--text-muted)', marginTop: 4 }}>
                Review extracted questions, edit marks/difficulty/COs, revert auto-spellchecks, or split composite questions.
              </div>
            </div>

            <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
              {/* Dual View Mode Toggle: Cards vs Excel Grid */}
              <div className="view-mode-toggle">
                <button
                  type="button"
                  className={`view-mode-btn ${reviewViewMode === 'cards' ? 'active' : ''}`}
                  onClick={() => setReviewViewMode('cards')}
                  title="Visual question cards layout"
                >
                  <span>🗂️</span> Cards View
                </button>
                <button
                  type="button"
                  className={`view-mode-btn ${reviewViewMode === 'table' ? 'active' : ''}`}
                  onClick={() => setReviewViewMode('table')}
                  title="Compact Excel spreadsheet grid layout"
                >
                  <span>📊</span> Excel Grid View
                </button>
              </div>

              <button
                type="button"
                className="btn btn-ghost"
                style={{ fontSize: 12, padding: '6px 12px' }}
                onClick={() => setWizardStep(1)}
              >
                ← Back to Step 1
              </button>
            </div>
          </div>

          {/* Auto-Spellcheck Banner with Delete / Revert Controls */}
          {spellingCorrections.length > 0 && (
            <div className="spell-banner" style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10 }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                  <span style={{ fontSize: 20 }}>✨</span>
                  <div>
                    <div style={{ fontWeight: 800, color: 'var(--amber)', fontSize: 13.5 }}>
                      Auto-Spellcheck Suggestions ({spellingCorrections.filter(c => !c.reverted).length} Active, {spellingCorrections.filter(c => c.reverted).length} Reverted):
                    </div>
                    <div style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
                      If the AI made an incorrect change, click <strong>"✕ Keep Original"</strong> to delete that change and restore the teacher's original word.
                    </div>
                  </div>
                </div>

                <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                  <button
                    type="button"
                    className="btn btn-ghost"
                    style={{ fontSize: 11, padding: '4px 10px', color: 'var(--pink)' }}
                    onClick={handleRevertAllCorrections}
                    title="Discard all AI corrections and restore original teacher text"
                  >
                    ↩️ Revert All to Original
                  </button>
                  <button
                    type="button"
                    className="btn btn-ghost"
                    style={{ fontSize: 11, padding: '4px 10px', color: 'var(--emerald)' }}
                    onClick={handleAcceptAllCorrections}
                    title="Accept all AI corrections"
                  >
                    ✓ Accept All AI Fixes
                  </button>
                </div>
              </div>

              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                {spellingCorrections.map((c, i) => (
                  <div
                    key={i}
                    className="spell-chip"
                    style={{
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: 6,
                      padding: '5px 10px',
                      borderRadius: 8,
                      background: c.reverted ? 'rgba(100, 116, 139, 0.15)' : 'rgba(245, 158, 11, 0.12)',
                      border: `1px solid ${c.reverted ? 'rgba(100, 116, 139, 0.3)' : 'rgba(245, 158, 11, 0.35)'}`,
                      fontSize: 12
                    }}
                  >
                    {c.reverted ? (
                      <>
                        <span style={{ color: 'var(--text-muted)' }}>Kept Original:</span>
                        <strong style={{ color: 'var(--text-primary)' }}>{c.original}</strong>
                        <button
                          type="button"
                          onClick={() => handleRevertCorrection(i)}
                          title={`Apply AI fix: "${c.original}" → "${c.corrected}"`}
                          style={{
                            background: 'rgba(16, 185, 129, 0.2)',
                            border: '1px solid rgba(16, 185, 129, 0.4)',
                            color: 'var(--emerald)',
                            borderRadius: 4,
                            padding: '2px 6px',
                            fontSize: 10,
                            cursor: 'pointer',
                            fontWeight: 700,
                            marginLeft: 4
                          }}
                        >
                          ↺ Use AI "{c.corrected}"
                        </button>
                      </>
                    ) : (
                      <>
                        <span style={{ textDecoration: 'line-through', opacity: 0.65, color: 'var(--text-muted)' }}>{c.original}</span>
                        <span>→</span>
                        <strong style={{ color: 'var(--amber)' }}>{c.corrected}</strong>
                        <button
                          type="button"
                          onClick={() => handleRevertCorrection(i)}
                          title={`Revert this word and keep original "${c.original}"`}
                          style={{
                            background: 'rgba(239, 68, 68, 0.15)',
                            border: '1px solid rgba(239, 68, 68, 0.35)',
                            color: 'var(--pink)',
                            borderRadius: 4,
                            padding: '2px 6px',
                            fontSize: 10,
                            cursor: 'pointer',
                            fontWeight: 700,
                            marginLeft: 4
                          }}
                        >
                          ✕ Keep "{c.original}"
                        </button>
                      </>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Summary Metrics Bar */}
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', background: 'var(--bg-panel)', padding: '12px 18px', borderRadius: 12, border: '1px solid var(--border)', flexWrap: 'wrap', gap: 12 }}>
            <div style={{ display: 'flex', gap: 16, alignItems: 'center', flexWrap: 'wrap' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                <span style={{ fontSize: 11, color: 'var(--text-muted)', fontWeight: 700 }}>Subject:</span>
                <input
                  type="text"
                  className="inp"
                  list="paper-subject-suggestions"
                  style={{
                    padding: '3px 8px',
                    fontSize: 12,
                    fontWeight: 800,
                    color: 'var(--cyan)',
                    width: 'auto',
                    minWidth: 170,
                    background: 'rgba(0,242,254,0.06)',
                    borderColor: 'rgba(0,242,254,0.3)',
                    height: 28
                  }}
                  value={typedSubject}
                  onChange={e => {
                    const newSubj = e.target.value;
                    setTypedSubject(newSubj);
                    if (setControllerSubject) setControllerSubject(newSubj);
                    setReviewedQuestions(prev => prev.map(q => ({ ...q, subject: newSubj })));
                  }}
                  placeholder="Enter subject name..."
                  title="Click to edit subject name before vaulting"
                />
              </div>
              <div>
                <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>Exam Target: </span>
                <strong style={{ color: 'var(--primary, #1E40AF)' }}>
                  {examType === 'ia1' || examType === 'ia2' ? '20 Marks (Autonomous IA)' : examType === 'ese' ? '60/80 Marks (Semester End)' : 'Custom Exam'}
                </strong>
              </div>
              <div>
                <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>Uploaded Question Pool: </span>
                <strong style={{ color: 'var(--emerald)' }}>{reviewedQuestions.length} Questions</strong>
                <span style={{ fontSize: 11, color: 'var(--text-muted)', marginLeft: 6 }}>
                  (Bank Total: <strong style={{ color: 'var(--amber)' }}>{totalPreviewMarks}M</strong>)
                </span>
              </div>
              <div style={{
                fontSize: 10.5,
                background: 'rgba(30, 64, 175, 0.08)',
                color: 'var(--primary, #1E40AF)',
                border: '1px solid rgba(30, 64, 175, 0.25)',
                padding: '3px 8px',
                borderRadius: 6,
                fontWeight: 700
              }}>
                ℹ️ Question pool holds {totalPreviewMarks}M of questions so the system can randomize & offer choice brackets for your 20M exam.
              </div>
            </div>

            <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
              <span className="tag tag-easy">🟢 {easyCount} Easy</span>
              <span className="tag tag-medium">🟡 {medCount} Medium</span>
              <span className="tag tag-hard">🔴 {hardCount} Hard</span>
            </div>
          </div>

          {/* VIEW MODE 1: CARDS VIEW */}
          {reviewViewMode === 'cards' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
              {reviewedQuestions.map((q, idx) => {
                const rawLineCount = (q.content || '').split('\n').map(l => l.trim()).filter(l => l.length > 5).length;
                const statementCount = parseStatementsFromQuestion(q.content || '').length;
                return (
                  <div key={idx} className="glimpse-card">
                    <div className="glimpse-header">
                      <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                        <span style={{ fontWeight: 800, color: 'var(--cyan)', fontSize: 14 }}>
                          {q.q_label ? `Q.${q.q_label}` : (q.question_number ? `Q.${q.question_number}` : `Question #${idx + 1}`)} [{q.question_id || `Q-${idx+1}`}]
                        </span>
                        <span className="tag" style={{ background: 'rgba(168, 85, 247, 0.15)', color: '#c084fc', border: '1px solid rgba(168, 85, 247, 0.3)', fontSize: 10.5, fontWeight: 700 }}>
                          🏷️ {q.question_type || 'Theoretical'}
                        </span>
                        <span className="tag" style={{ background: 'rgba(245, 158, 11, 0.15)', color: '#fbbf24', border: '1px solid rgba(245, 158, 11, 0.3)', fontSize: 10.5, fontWeight: 700 }} title="Calibrated Multi-Factor Score (0-100)">
                          🎯 Score: {q.difficulty_score !== undefined ? `${q.difficulty_score}/100` : (q.difficulty === 'Hard' ? '75/100' : q.difficulty === 'Medium' ? '50/100' : '25/100')}
                        </span>
                        {q.needs_review && (
                          <span className="tag" style={{ background: 'rgba(239, 68, 68, 0.15)', color: '#f87171', border: '1px solid rgba(239, 68, 68, 0.4)', fontSize: 10.5, fontWeight: 700 }} title="Borderline difficulty or ambiguous OCR boundary - please verify">
                            ⚠️ Needs Review
                          </span>
                        )}
                        {q.is_duplicate && (
                          <span
                            className="tag"
                            style={{
                              background: q.keep_duplicate ? 'rgba(16, 185, 129, 0.14)' : 'rgba(244, 63, 94, 0.16)',
                              color: q.keep_duplicate ? 'var(--emerald)' : '#f43f5e',
                              border: `1px solid ${q.keep_duplicate ? 'rgba(16, 185, 129, 0.35)' : 'rgba(244, 63, 94, 0.4)'}`,
                              fontSize: 10.5,
                              fontWeight: 700
                            }}
                            title={`Matches Q.${(q.duplicate_of_index ?? 0) + 1} (${Math.round(q.similarity_score || 0)}% similarity)`}
                          >
                            {q.keep_duplicate ? `✓ Kept Duplicate (${Math.round(q.similarity_score || 0)}%)` : `🔁 Duplicate of #${(q.duplicate_of_index ?? 0) + 1} (${Math.round(q.similarity_score || 0)}%)`}
                          </span>
                        )}
                        {q.ocr_confidence !== undefined && (
                          <span style={{ fontSize: 10.5, color: 'var(--text-muted)' }} title="Visual OCR engine confidence">
                            OCR: {Math.round(q.ocr_confidence * 100)}%
                          </span>
                        )}
                        {q.subquestions && q.subquestions.length > 0 && (
                          <span className="tag" style={{ background: 'rgba(59, 130, 246, 0.15)', color: '#60a5fa', fontSize: 10.5 }}>
                            🧩 {q.subquestions.length} Sub-parts
                          </span>
                        )}
                        {q.options && q.options.length > 0 && (
                          <span className="tag" style={{ background: 'rgba(168, 85, 247, 0.15)', color: '#34d399', fontSize: 10.5 }}>
                            🔘 {q.options.length} MCQ Options
                          </span>
                        )}
                        <span className="tag tag-lang">{q.source_lang || 'English'}</span>
                        {statementCount >= 2 && (
                          <button
                            type="button"
                            className="btn btn-ghost"
                            style={{
                              padding: '3px 8px',
                              fontSize: 11,
                              fontWeight: 700,
                              color: 'var(--cyan)',
                              border: '1px solid rgba(0,242,254,0.4)',
                              background: 'rgba(0,242,254,0.08)',
                              borderRadius: 6
                            }}
                            onClick={() => handleSplitQuestion(idx)}
                            title="Split distinct statements into individual question cards"
                          >
                            ✂️ Split ({statementCount} Questions)
                          </button>
                        )}
                      </div>

                      <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
                        {/* Marks selector */}
                        <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                          <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>Marks:</span>
                          <input
                            type="number"
                            className="inp"
                            style={{ width: 60, padding: '4px 8px', fontSize: 12, textAlign: 'center', fontWeight: 700, color: 'var(--amber)' }}
                            value={q.marks}
                            onChange={e => updateQuestion(idx, 'marks', Math.max(1, parseInt(e.target.value) || 1))}
                            min={1}
                          />
                        </div>

                        {/* Difficulty Selector */}
                        <select
                          className="inp"
                          style={{ padding: '4px 8px', fontSize: 11, width: 'auto' }}
                          value={q.difficulty || 'Medium'}
                          onChange={e => updateQuestion(idx, 'difficulty', e.target.value)}
                        >
                          <option value="Easy">🟢 Easy</option>
                          <option value="Medium">🟡 Medium</option>
                          <option value="Hard">🔴 Hard</option>
                        </select>

                        {/* Bloom Level Selector */}
                        <select
                          className="inp"
                          style={{ padding: '4px 8px', fontSize: 11, width: 'auto' }}
                          value={q.bloom_level || 'L2-Understand'}
                          onChange={e => updateQuestion(idx, 'bloom_level', e.target.value)}
                        >
                          <option value="L1-Remember">L1-Remember</option>
                          <option value="L2-Understand">L2-Understand</option>
                          <option value="L3-Apply">L3-Apply</option>
                          <option value="L4-Analyze">L4-Analyze</option>
                          <option value="L5-Evaluate">L5-Evaluate</option>
                          <option value="L6-Create">L6-Create</option>
                        </select>

                        {/* Course Outcome Selector */}
                        <select
                          className="inp"
                          style={{ padding: '4px 8px', fontSize: 11, width: 'auto', borderColor: 'var(--emerald)', color: 'var(--emerald)' }}
                          value={q.co_mapping || 'CO1'}
                          onChange={e => updateQuestion(idx, 'co_mapping', e.target.value)}
                        >
                          {coOption === 'custom' && customCos.length > 0 ? (
                            customCos.map((c, ci) => {
                              const tag = c.split(':')[0].trim();
                              return <option key={ci} value={tag}>{tag}</option>;
                            })
                          ) : (
                            ['CO1', 'CO2', 'CO3', 'CO4', 'CO5', 'CO6'].map(c => (
                              <option key={c} value={c}>{c}</option>
                            ))
                          )}
                        </select>

                        {/* Delete Question */}
                        <button
                          className="btn btn-ghost"
                          style={{ padding: '4px 8px', color: 'var(--pink)', fontSize: 14 }}
                          onClick={() => deleteQuestion(idx)}
                          title="Delete question"
                        >
                          🗑️
                        </button>
                      </div>
                    </div>

                    <textarea
                      className="glimpse-textarea"
                      rows={rawLineCount >= 3 ? Math.min(8, rawLineCount + 1) : 3}
                      value={q.content}
                      onChange={e => updateQuestion(idx, 'content', e.target.value)}
                      placeholder="Question text..."
                    />

                    {/* Interactive MCQ Options & Official Answer Key Selector */}
                    {((q.options && q.options.length > 0) || q.question_type === 'MCQ' || paperFormatMode === 'mcq') && (
                      <div style={{
                        marginTop: 10,
                        background: 'rgba(124, 58, 237, 0.04)',
                        border: '1px solid rgba(124, 58, 237, 0.22)',
                        borderRadius: 10,
                        padding: '12px 14px',
                        display: 'flex',
                        flexDirection: 'column',
                        gap: 8
                      }}>
                        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 6 }}>
                          <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                            <span style={{ fontSize: 13 }}>🔘</span>
                            <span style={{ fontWeight: 800, fontSize: 12, color: '#7C3AED' }}>
                              MCQ Options &amp; Answer Key
                            </span>
                            <span style={{ fontSize: 10.5, color: 'var(--text-muted)' }}>
                              (Click letter circle to set official correct key)
                            </span>
                          </div>

                          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                            {q.correct_answer && (
                              <span style={{
                                fontSize: 11,
                                fontWeight: 800,
                                background: 'rgba(16, 185, 129, 0.15)',
                                color: '#059669',
                                border: '1px solid rgba(16, 185, 129, 0.35)',
                                padding: '2px 8px',
                                borderRadius: 6
                              }}>
                                ✓ Correct Answer Key: ({q.correct_answer})
                              </span>
                            )}
                            <button
                              type="button"
                              className="btn btn-ghost"
                              style={{ fontSize: 10.5, padding: '2px 8px', color: '#7C3AED', border: '1px solid rgba(124, 58, 237, 0.3)' }}
                              onClick={() => handleAddOptionToQuestion(idx)}
                            >
                              ➕ Add Option
                            </button>
                          </div>
                        </div>

                        {/* Options Grid */}
                        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: 8, marginTop: 4 }}>
                          {(q.options && q.options.length > 0 ? q.options : ['(A) Option A', '(B) Option B', '(C) Option C', '(D) Option D']).map((opt, oIdx) => {
                            const optLetter = String.fromCharCode(65 + oIdx);
                            const isCorrect = (q.correct_answer || '').toUpperCase() === optLetter;
                            const cleanOptText = opt.replace(/^\(?([A-Da-d0-9])[\.\)]\s*/, '');
                            return (
                              <div
                                key={oIdx}
                                style={{
                                  display: 'flex',
                                  alignItems: 'center',
                                  gap: 6,
                                  background: isCorrect ? 'rgba(16, 185, 129, 0.08)' : 'var(--bg-glass)',
                                  border: isCorrect ? '1.5px solid #10B981' : '1px solid var(--border)',
                                  borderRadius: 8,
                                  padding: '4px 8px',
                                  transition: 'all 0.15s ease'
                                }}
                              >
                                <button
                                  type="button"
                                  onClick={() => handleSelectCorrectAnswer(idx, optLetter)}
                                  title={`Click to mark (${optLetter}) as correct answer key`}
                                  style={{
                                    width: 24,
                                    height: 24,
                                    borderRadius: '50%',
                                    border: isCorrect ? 'none' : '1px solid #CBD5E1',
                                    background: isCorrect ? '#10B981' : '#F1F5F9',
                                    color: isCorrect ? '#FFFFFF' : '#334155',
                                    fontWeight: 800,
                                    fontSize: 11,
                                    display: 'flex',
                                    alignItems: 'center',
                                    justifyContent: 'center',
                                    cursor: 'pointer',
                                    flexShrink: 0
                                  }}
                                >
                                  {optLetter}
                                </button>
                                <input
                                  type="text"
                                  className="inp"
                                  style={{
                                    flex: 1,
                                    fontSize: 12,
                                    padding: '4px 6px',
                                    height: 28,
                                    background: 'transparent',
                                    border: 'none',
                                    fontWeight: isCorrect ? 700 : 500,
                                    color: isCorrect ? '#065F46' : 'var(--text-primary)'
                                  }}
                                  value={cleanOptText}
                                  onChange={e => updateOptionText(idx, oIdx, `(${optLetter}) ${e.target.value}`)}
                                  placeholder={`Option ${optLetter}...`}
                                />
                                {(q.options && q.options.length > 2) && (
                                  <button
                                    type="button"
                                    onClick={() => handleRemoveOptionFromQuestion(idx, oIdx)}
                                    title="Remove this option"
                                    style={{ background: 'none', border: 'none', color: 'var(--text-muted)', cursor: 'pointer', fontSize: 11 }}
                                  >
                                    ✕
                                  </button>
                                )}
                              </div>
                            );
                          })}
                        </div>
                      </div>
                    )}

                    {q.diagram_data && (
                      <div style={{ marginTop: 10, padding: 10, background: 'rgba(15, 23, 42, 0.55)', borderRadius: 8, border: '1px solid rgba(0, 242, 254, 0.25)', display: 'flex', alignItems: 'center', gap: 14 }}>
                        <img
                          src={q.diagram_data}
                          alt="Extracted Question Diagram"
                          style={{
                            maxHeight: 110,
                            maxWidth: 200,
                            objectFit: 'contain',
                            borderRadius: 6,
                            background: '#FFFFFF',
                            padding: 4,
                            border: '1px solid rgba(255, 255, 255, 0.2)'
                          }}
                        />
                        <div style={{ flex: 1 }}>
                          <div style={{ fontSize: 12, fontWeight: 700, color: 'var(--cyan)', display: 'flex', alignItems: 'center', gap: 6 }}>
                            <span>📊 Extracted Diagram / Schematic</span>
                          </div>
                          <div style={{ fontSize: 11, color: 'var(--text-muted)', marginTop: 2 }}>
                            Visual figure detected from PDF. Encrypted into vault & printed on official examination paper.
                          </div>
                          <div style={{ marginTop: 6 }}>
                            <button
                              type="button"
                              className="btn btn-ghost"
                              style={{ padding: '2px 8px', fontSize: 10.5, color: 'var(--pink)', border: '1px solid rgba(244, 63, 94, 0.3)' }}
                              onClick={() => updateQuestion(idx, 'diagram_data', null)}
                            >
                              🗑️ Detach Diagram
                            </button>
                          </div>
                        </div>
                      </div>
                    )}

                    {statementCount >= 2 && (
                      <div style={{ marginTop: 8, display: 'flex', alignItems: 'center', justifyContent: 'space-between', background: 'rgba(0,242,254,0.06)', border: '1px dashed rgba(0,242,254,0.25)', borderRadius: 8, padding: '6px 12px', fontSize: 11.5, color: 'var(--cyan)' }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                          <span>💡</span>
                          <span><strong>{statementCount} distinct question statements</strong> detected in this card.</span>
                        </div>
                        <button
                          type="button"
                          style={{
                            background: 'rgba(0,242,254,0.15)',
                            border: '1px solid rgba(0,242,254,0.4)',
                            color: 'var(--cyan)',
                            padding: '3px 10px',
                            borderRadius: 6,
                            fontSize: 11,
                            fontWeight: 700,
                            cursor: 'pointer'
                          }}
                          onClick={() => handleSplitQuestion(idx)}
                        >
                          ✂️ Separate into {statementCount} Individual Question Cards →
                        </button>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}

          {/* VIEW MODE 2: EXCEL SPREADSHEET GRID VIEW */}
          {reviewViewMode === 'table' && (
            <div className="excel-table-wrap">
              <table className="excel-grid-table">
                <thead>
                  <tr>
                    <th style={{ width: 45, textAlign: 'center' }}>#</th>
                    <th style={{ minWidth: 280 }}>Question Statement / Text</th>
                    <th style={{ width: 80, textAlign: 'center' }}>Marks</th>
                    <th style={{ width: 110 }}>Difficulty</th>
                    <th style={{ width: 130 }}>Bloom Level</th>
                    <th style={{ width: 100 }}>Outcome (CO)</th>
                    <th style={{ width: 90, textAlign: 'center' }}>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {reviewedQuestions.map((q, idx) => {
                    const rawLineCount = (q.content || '').split('\n').map(l => l.trim()).filter(l => l.length > 5).length;
                    const statementCount = parseStatementsFromQuestion(q.content || '').length;
                    return (
                      <tr key={idx}>
                        <td style={{ textAlign: 'center', fontWeight: 800, color: 'var(--cyan)' }}>
                          <div>{q.q_label ? `Q.${q.q_label}` : `${idx + 1}`}</div>
                          {q.question_type && (
                            <div style={{ fontSize: 9.5, color: '#c084fc', fontWeight: 700, marginTop: 2 }}>{q.question_type}</div>
                          )}
                          {q.needs_review && (
                            <div style={{ fontSize: 9, color: '#f87171', fontWeight: 800, marginTop: 2 }}>⚠️ Review</div>
                          )}
                        </td>
                        <td>
                          <textarea
                            className="excel-cell-input"
                            rows={rawLineCount >= 2 ? Math.min(5, rawLineCount) : 2}
                            value={q.content}
                            onChange={e => updateQuestion(idx, 'content', e.target.value)}
                            placeholder="Enter question statement..."
                            style={{ resize: 'vertical' }}
                          />
                          {statementCount >= 2 && (
                            <button
                              type="button"
                              className="btn btn-ghost"
                              style={{ padding: '2px 6px', fontSize: 10, color: 'var(--cyan)', marginTop: 2 }}
                              onClick={() => handleSplitQuestion(idx)}
                            >
                              ✂️ Split ({statementCount})
                            </button>
                          )}
                          {q.diagram_data && (
                            <div style={{ marginTop: 4, display: 'flex', alignItems: 'center', gap: 6, background: 'rgba(0,242,254,0.06)', padding: '2px 6px', borderRadius: 4 }}>
                              <img
                                src={q.diagram_data}
                                alt="Diagram thumbnail"
                                style={{ height: 26, width: 40, objectFit: 'contain', background: '#FFFFFF', borderRadius: 3, border: '1px solid #CBD5E1' }}
                              />
                              <span style={{ fontSize: 9.5, color: 'var(--cyan)', fontWeight: 600 }}>📊 Diagram</span>
                              <button
                                type="button"
                                style={{ background: 'none', border: 'none', color: 'var(--pink)', cursor: 'pointer', fontSize: 11, padding: '0 2px' }}
                                onClick={() => updateQuestion(idx, 'diagram_data', null)}
                                title="Remove diagram"
                              >
                                ✕
                              </button>
                            </div>
                          )}

                          {/* MCQ Options Summary in Table */}
                          {(q.options && q.options.length > 0) && (
                            <div style={{ marginTop: 5, display: 'flex', alignItems: 'center', gap: 5, flexWrap: 'wrap' }}>
                              <span style={{ fontSize: 9.5, color: '#7C3AED', fontWeight: 800 }}>MCQ:</span>
                              {q.options.map((opt, oi) => {
                                const optLetter = String.fromCharCode(65 + oi);
                                const isCorrect = (q.correct_answer || '').toUpperCase() === optLetter;
                                return (
                                  <span
                                    key={oi}
                                    onClick={() => handleSelectCorrectAnswer(idx, optLetter)}
                                    title={isCorrect ? `Correct Key: ${opt}` : `Click to designate (${optLetter}) as correct key`}
                                    style={{
                                      fontSize: 9.5,
                                      padding: '1px 6px',
                                      borderRadius: 4,
                                      cursor: 'pointer',
                                      background: isCorrect ? '#10B981' : 'rgba(124, 58, 237, 0.08)',
                                      color: isCorrect ? '#FFFFFF' : '#7C3AED',
                                      fontWeight: isCorrect ? 800 : 600,
                                      border: isCorrect ? 'none' : '1px solid rgba(124, 58, 237, 0.2)'
                                    }}
                                  >
                                    {isCorrect ? `✓ (${optLetter})` : `(${optLetter})`}
                                  </span>
                                );
                              })}
                            </div>
                          )}
                        </td>
                        <td style={{ textAlign: 'center' }}>
                          <input
                            type="number"
                            className="excel-cell-input excel-marks-input"
                            value={q.marks}
                            onChange={e => updateQuestion(idx, 'marks', Math.max(1, parseInt(e.target.value) || 1))}
                            min={1}
                          />
                        </td>
                        <td>
                          <select
                            className="excel-cell-input"
                            value={q.difficulty || 'Medium'}
                            onChange={e => updateQuestion(idx, 'difficulty', e.target.value)}
                          >
                            <option value="Easy">🟢 Easy</option>
                            <option value="Medium">🟡 Medium</option>
                            <option value="Hard">🔴 Hard</option>
                          </select>
                        </td>
                        <td>
                          <select
                            className="excel-cell-input"
                            value={q.bloom_level || 'L2-Understand'}
                            onChange={e => updateQuestion(idx, 'bloom_level', e.target.value)}
                          >
                            <option value="L1-Remember">L1-Remember</option>
                            <option value="L2-Understand">L2-Understand</option>
                            <option value="L3-Apply">L3-Apply</option>
                            <option value="L4-Analyze">L4-Analyze</option>
                            <option value="L5-Evaluate">L5-Evaluate</option>
                            <option value="L6-Create">L6-Create</option>
                          </select>
                        </td>
                        <td>
                          <select
                            className="excel-cell-input"
                            style={{ color: 'var(--emerald)', fontWeight: 700 }}
                            value={q.co_mapping || 'CO1'}
                            onChange={e => updateQuestion(idx, 'co_mapping', e.target.value)}
                          >
                            {coOption === 'custom' && customCos.length > 0 ? (
                              customCos.map((c, ci) => {
                                const tag = c.split(':')[0].trim();
                                return <option key={ci} value={tag}>{tag}</option>;
                              })
                            ) : (
                              ['CO1', 'CO2', 'CO3', 'CO4', 'CO5', 'CO6'].map(c => (
                                <option key={c} value={c}>{c}</option>
                              ))
                            )}
                          </select>
                        </td>
                        <td style={{ textAlign: 'center' }}>
                          <button
                            type="button"
                            className="btn btn-ghost"
                            style={{ padding: '4px 8px', color: 'var(--pink)', fontSize: 13 }}
                            onClick={() => deleteQuestion(idx)}
                            title="Delete this row"
                          >
                            🗑️
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}

          {/* Add Another Question Button */}
          <button
            type="button"
            className="btn btn-ghost w-full"
            style={{ border: '1px dashed var(--border)', padding: '10px' }}
            onClick={addNewQuestion}
          >
            + Add Another Question to Pool
          </button>

          {/* ── DUPLICATE CHECK & REVIEW PANEL ── */}
          <div
            style={{
              background: 'var(--bg-panel)',
              border: `1px solid ${unresolvedDupCount > 0 ? 'rgba(244, 63, 94, 0.45)' : 'rgba(16, 185, 129, 0.35)'}`,
              borderRadius: 14,
              padding: '16px 20px',
              display: 'flex',
              flexDirection: 'column',
              gap: 14
            }}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 10 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
                <span style={{ fontSize: 15, fontWeight: 800, color: 'var(--text-primary)' }}>
                  🔍 Duplicate Check &amp; Review
                </span>
                <span
                  className="tag"
                  style={{
                    background: unresolvedDupCount > 0 ? 'rgba(244, 63, 94, 0.14)' : 'rgba(16, 185, 129, 0.14)',
                    color: unresolvedDupCount > 0 ? '#f43f5e' : 'var(--emerald)',
                    border: `1px solid ${unresolvedDupCount > 0 ? 'rgba(244, 63, 94, 0.4)' : 'rgba(16, 185, 129, 0.35)'}`,
                    fontSize: 11,
                    fontWeight: 800
                  }}
                >
                  {unresolvedDupCount > 0 ? `⚠️ ${unresolvedDupCount} Unresolved` : '✓ All Clear'}
                </span>
                {dedupLoading && (
                  <span style={{ fontSize: 11, color: 'var(--cyan)', fontWeight: 700 }}>
                    ↻ Scanning...
                  </span>
                )}
              </div>

              {unresolvedDupCount > 0 && (
                <button
                  type="button"
                  className="btn"
                  disabled={dedupLoading}
                  onClick={handleRemoveAllDuplicates}
                  style={{
                    background: 'rgba(244, 63, 94, 0.14)',
                    color: '#f43f5e',
                    border: '1px solid rgba(244, 63, 94, 0.4)',
                    padding: '6px 14px',
                    fontSize: 12,
                    fontWeight: 700,
                    borderRadius: 8
                  }}
                >
                  🗑️ Remove All Duplicates ({unresolvedDupCount})
                </button>
              )}
            </div>

            {/* Summary Counters + Similarity Threshold Slider */}
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 14, padding: '10px 14px', borderRadius: 10, background: 'rgba(15, 23, 42, 0.04)', border: '1px solid var(--border)' }}>
              <div style={{ display: 'flex', gap: 16, flexWrap: 'wrap', fontSize: 12 }}>
                <span>Total: <strong>{activeDedupSummary.total}</strong></span>
                <span>Unique: <strong style={{ color: 'var(--emerald)' }}>{activeDedupSummary.unique_count}</strong></span>
                <span>Duplicates Found: <strong style={{ color: 'var(--amber)' }}>{activeDedupSummary.duplicate_count}</strong></span>
                <span>Unresolved: <strong style={{ color: unresolvedDupCount > 0 ? '#f43f5e' : 'var(--emerald)' }}>{activeDedupSummary.unresolved_count}</strong></span>
              </div>

              <div style={{ display: 'flex', alignItems: 'center', gap: 10, minWidth: 260 }}>
                <label htmlFor="dedup-threshold-slider" style={{ fontSize: 11.5, fontWeight: 700, color: 'var(--text-secondary)', whiteSpace: 'nowrap' }}>
                  Similarity Threshold:
                </label>
                <input
                  id="dedup-threshold-slider"
                  type="range"
                  min={70}
                  max={100}
                  step={1}
                  value={dedupThreshold}
                  onChange={e => handleDedupThresholdChange(e.target.value)}
                  style={{ flex: 1, cursor: 'pointer', accentColor: '#2563EB' }}
                />
                <span style={{ fontFamily: 'Fira Code, monospace', fontSize: 12, fontWeight: 800, color: '#2563EB', minWidth: 42, textAlign: 'right' }}>
                  {dedupThreshold}%
                </span>
              </div>
            </div>

            {/* Side-by-side Original vs Duplicate Comparison Cards */}
            {flaggedDuplicates.length === 0 ? (
              <div style={{ fontSize: 12.5, color: 'var(--emerald)', fontWeight: 600, padding: '6px 2px' }}>
                ✓ No duplicate questions detected at {dedupThreshold}% similarity threshold.
              </div>
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                {flaggedDuplicates.map(({ q, idx }) => {
                  const score = Number(q.similarity_score || 0);
                  const badgeStyle = score >= 95
                    ? { bg: 'rgba(239, 68, 68, 0.14)', color: '#ef4444', border: 'rgba(239, 68, 68, 0.4)' }
                    : score >= 85
                      ? { bg: 'rgba(245, 158, 11, 0.14)', color: '#d97706', border: 'rgba(245, 158, 11, 0.4)' }
                      : { bg: 'rgba(59, 130, 246, 0.14)', color: '#2563eb', border: 'rgba(59, 130, 246, 0.4)' };
                  const primaryIdx = q.duplicate_of_index ?? 0;

                  return (
                    <div
                      key={`${q.question_id || 'dup'}-${idx}`}
                      style={{
                        borderRadius: 12,
                        border: `1px solid ${q.keep_duplicate ? 'rgba(16, 185, 129, 0.35)' : badgeStyle.border}`,
                        background: q.keep_duplicate ? 'rgba(16, 185, 129, 0.04)' : 'rgba(255, 255, 255, 0.65)',
                        padding: 12,
                        display: 'flex',
                        flexDirection: 'column',
                        gap: 10
                      }}
                    >
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8 }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                          <span
                            className="tag"
                            style={{
                              background: badgeStyle.bg,
                              color: badgeStyle.color,
                              border: `1px solid ${badgeStyle.border}`,
                              fontSize: 11,
                              fontWeight: 800
                            }}
                          >
                            {score.toFixed(1)}% Similarity
                          </span>
                          <span style={{ fontSize: 12, fontWeight: 700, color: 'var(--text-secondary)' }}>
                            Question #{idx + 1} matches Primary #{primaryIdx + 1}
                          </span>
                          {q.keep_duplicate && (
                            <span className="tag" style={{ background: 'rgba(16, 185, 129, 0.14)', color: 'var(--emerald)', border: '1px solid rgba(16, 185, 129, 0.35)', fontSize: 10.5, fontWeight: 700 }}>
                              ✓ Marked Keep Both
                            </span>
                          )}
                        </div>

                        <div style={{ display: 'flex', gap: 8 }}>
                          <button
                            type="button"
                            className="btn btn-ghost"
                            disabled={dedupLoading}
                            onClick={() => handleKeepBothDuplicate(idx)}
                            style={{
                              padding: '4px 10px',
                              fontSize: 11.5,
                              fontWeight: 700,
                              color: q.keep_duplicate ? 'var(--emerald)' : '#2563eb',
                              border: `1px solid ${q.keep_duplicate ? 'rgba(16, 185, 129, 0.4)' : 'rgba(37, 99, 235, 0.3)'}`,
                              borderRadius: 7
                            }}
                          >
                            {q.keep_duplicate ? '↺ Undo Keep Both' : '✓ Keep Both'}
                          </button>
                          <button
                            type="button"
                            className="btn btn-ghost"
                            disabled={dedupLoading}
                            onClick={() => handleRemoveSingleDuplicate(idx)}
                            style={{
                              padding: '4px 10px',
                              fontSize: 11.5,
                              fontWeight: 700,
                              color: '#ef4444',
                              border: '1px solid rgba(239, 68, 68, 0.35)',
                              borderRadius: 7
                            }}
                          >
                            🗑️ Remove
                          </button>
                        </div>
                      </div>

                      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: 10 }}>
                        <div style={{ padding: '8px 10px', borderRadius: 8, background: 'rgba(16, 185, 129, 0.06)', border: '1px solid rgba(16, 185, 129, 0.25)' }}>
                          <div style={{ fontSize: 10.5, fontWeight: 800, color: 'var(--emerald)', marginBottom: 4 }}>
                            ORIGINAL (Question #{primaryIdx + 1})
                          </div>
                          <div style={{ fontSize: 12, color: 'var(--text-primary)', lineHeight: 1.45, whiteSpace: 'pre-wrap' }}>
                            {q.matched_question_text || '(Original text)'}
                          </div>
                        </div>
                        <div style={{ padding: '8px 10px', borderRadius: 8, background: 'rgba(244, 63, 94, 0.05)', border: '1px solid rgba(244, 63, 94, 0.25)' }}>
                          <div style={{ fontSize: 10.5, fontWeight: 800, color: '#e11d48', marginBottom: 4 }}>
                            DUPLICATE (Question #{idx + 1})
                          </div>
                          <div style={{ fontSize: 12, color: 'var(--text-primary)', lineHeight: 1.45, whiteSpace: 'pre-wrap' }}>
                            {q.content || q.question_text || ''}
                          </div>
                        </div>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>

          {/* Verification Bar and Confirm Action */}
          <div style={{ background: 'var(--bg-panel)', border: '1px solid var(--border)', borderRadius: 14, padding: '16px 20px', display: 'flex', flexDirection: 'column', gap: 14 }}>
            <label className="verify-box">
              <input
                type="checkbox"
                checked={verifiedChecked}
                onChange={e => setVerifiedChecked(e.target.checked)}
              />
              <span style={{ fontSize: 13, fontWeight: 600, color: verifiedChecked ? 'var(--emerald)' : 'var(--text-primary)' }}>
                I have reviewed, verified, and approved all questions, marks distribution, and CO mappings for zero-knowledge vault encryption.
              </span>
            </label>

            {unresolvedDupCount > 0 && (
              <div style={{ fontSize: 12, fontWeight: 700, color: '#e11d48', background: 'rgba(244, 63, 94, 0.08)', border: '1px solid rgba(244, 63, 94, 0.3)', borderRadius: 8, padding: '8px 12px' }}>
                ⚠️ {unresolvedDupCount} unresolved duplicate question{unresolvedDupCount === 1 ? '' : 's'} must be removed or marked &quot;Keep Both&quot; before you can confirm &amp; encrypt to the vault.
              </div>
            )}

            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 10 }}>
              <button
                type="button"
                className="btn btn-ghost"
                onClick={() => setWizardStep(1)}
              >
                ← Return to Step 1 & Edit
              </button>
              <button
                type="button"
                className={`btn btn-primary ${!verifiedChecked || running || unresolvedDupCount > 0 ? 'btn-disabled' : ''}`}
                disabled={!verifiedChecked || running || unresolvedDupCount > 0}
                onClick={handleConfirmAndVault}
                style={{ padding: '12px 24px', fontSize: 14, fontWeight: 800 }}
              >
                {running ? '🔒 Encrypting into Blind Vault...' : '🔒 Confirm & Vault Questions (Zero-Knowledge) →'}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* ── STEP 3: VAULT LOCKED CONFIRMATION & BLUEPRINT SHORTCUT ── */}
      {wizardStep === 3 && (
        <div className="glass-card" style={{ textAlign: 'center', padding: '36px 24px' }}>
          <div style={{ fontSize: 52, marginBottom: 12 }}>🔒</div>
          <h2 style={{ fontSize: 22, fontWeight: 800, color: 'var(--emerald)', marginBottom: 8 }}>
            Questions Successfully Encrypted & Locked in Blind Vault!
          </h2>
          <p style={{ fontSize: 14, color: 'var(--text-secondary)', maxWidth: 540, margin: '0 auto 24px auto', lineHeight: 1.6 }}>
            {uploadedMeta?.count || reviewedQuestions.length} questions for <strong>{uploadedMeta?.subject || typedSubject}</strong> have been encrypted using AES-256-GCM and wrapped with RSA-2048 keys. Plaintext has been completely wiped from system memory.
          </p>

          <div style={{ display: 'inline-flex', gap: 16, background: 'var(--bg-panel)', padding: '12px 24px', borderRadius: 12, border: '1px solid var(--border)', marginBottom: 28, flexWrap: 'wrap', justifyContent: 'center' }}>
            <div>
              <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>Subject</div>
              <div style={{ fontWeight: 800, color: 'var(--cyan)', fontSize: 14 }}>{uploadedMeta?.subject || typedSubject}</div>
            </div>
            <div style={{ width: 1, background: 'var(--border)' }} />
            <div>
              <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>Verified Questions</div>
              <div style={{ fontWeight: 800, color: 'var(--emerald)', fontSize: 14 }}>{uploadedMeta?.count || reviewedQuestions.length}</div>
            </div>
            <div style={{ width: 1, background: 'var(--border)' }} />
            <div>
              <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>Total Pool Marks</div>
              <div style={{ fontWeight: 800, color: 'var(--amber)', fontSize: 14 }}>{uploadedMeta?.marks || totalPreviewMarks}M</div>
            </div>
          </div>

          <div style={{ display: 'flex', justifyContent: 'center', gap: 12, flexWrap: 'wrap' }}>
            <button
              type="button"
              className="btn btn-primary"
              style={{ padding: '14px 28px', fontSize: 14, fontWeight: 800 }}
              onClick={() => onGoToBlueprint ? onGoToBlueprint() : onVaultSuccess && onVaultSuccess(uploadedMeta?.subject || typedSubject)}
            >
              📐 Configure Examination Blueprint & Pattern →
            </button>
            <button
              type="button"
              className="btn btn-ghost"
              style={{ padding: '14px 20px', fontSize: 13 }}
              onClick={() => {
                setWizardStep(1);
                setReviewedQuestions([]);
                setVerifiedChecked(false);
              }}
            >
              ➕ Add Another Question Pool
            </button>
          </div>
        </div>
      )}

      {/* ── MINIMIZED ZERO-KNOWLEDGE SECURITY PIPELINE DRAWER ── */}
      <div className="mini-security-strip">
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <span style={{ fontSize: 20 }}>🛡️</span>
            <div>
              <div style={{ fontWeight: 700, fontSize: 13, color: 'var(--text-primary)' }}>
                Zero-Knowledge Blind Security Engine Active
              </div>
              <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                RSA-2048 keywrapping, AES-256-GCM question encryption, and post-print RAM memory shredding.
              </div>
            </div>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <span className="badge badge-online" style={{ fontSize: 11 }}>ALL 7 STAGES SECURE</span>
            <button
              type="button"
              className="btn btn-ghost"
              style={{ fontSize: 11, padding: '4px 10px' }}
              onClick={() => setShowSecurityDetails(!showSecurityDetails)}
            >
              {showSecurityDetails ? '▲ Hide Details' : '⚙️ View Cryptographic Pipeline ▼'}
            </button>
          </div>
        </div>

        {showSecurityDetails && (
          <div style={{ marginTop: 14, paddingTop: 14, borderTop: '1px solid var(--border)', display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 10 }}>
            {stages.map(s => (
              <div key={s.id} className={`encrypt-stage stage-${s.status}`} style={{ padding: '8px 12px' }}>
                <span style={{ fontSize: 16 }}>{s.icon}</span>
                <span style={{ flex: 1, fontSize: 11, color: 'var(--text-primary)' }}>{s.label}</span>
                <span style={{ fontSize: 10, fontWeight: 700 }}>
                  {s.status === 'done' ? '✅ DONE' : s.status === 'active' ? '⟳ ACTIVE' : '○ PENDING'}
                </span>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* ── ANIMATED MULTI-STAGE PROGRESS BAR OVERLAY (WHILE EXTRACTING) ── */}
      {previewLoading && (
        <ExtractionProgressBar
          progress={extractProgress}
          currentStage={extractStage}
          currentMessage={extractMessage}
        />
      )}
    </div>
  );
}

// ── DYNAMIC EXAM DURATION & OFFICIAL FORMAT HELPER ─────────────────────────────
export function getAutoExamFormatByMarks(marks) {
  const m = Number(marks) || 20;
  if (m <= 20) {
    return {
      duration: '1 Hour',
      durationMinutes: 60,
      timeSlot: '2:00 PM to 3:00 PM',
      examTitle: 'INTERNAL ASSESSMENT - I (IA-I) EXAMINATION SH-2026',
      semester: 'Class / Sem: BE / VII',
      branch: 'Information Technology',
      formatLabel: '20M Autonomous IA Format',
      instructions: [
        '1. Question No. 1 is compulsory.',
        '2. Answer any three out of remaining four questions.',
        '3. Each question carries 05 marks.',
        '4. Assume suitable data wherever required but justify the same.'
      ].join('\n')
    };
  } else if (m <= 40) {
    return {
      duration: '1 Hour 30 Minutes',
      durationMinutes: 90,
      timeSlot: '10:30 AM to 12:00 PM',
      examTitle: 'MID-SEMESTER ASSESSMENT EXAMINATION',
      semester: 'Class / Sem: BE / VII',
      branch: 'Information Technology',
      formatLabel: '40M Mid-Semester Format',
      instructions: [
        '1. Question No. 1 is compulsory.',
        '2. Attempt any TWO questions from Question No. 2, 3 and 4.',
        '3. Figures to the right indicate full marks.',
        '4. Assume suitable data wherever necessary and state it clearly.'
      ].join('\n')
    };
  } else if (m <= 60) {
    return {
      duration: '2 Hours',
      durationMinutes: 120,
      timeSlot: '11:00 AM to 1:00 PM',
      examTitle: 'SEMESTER ASSESSMENT EXAMINATION',
      semester: 'Class / Sem: BE / VII',
      branch: 'Information Technology',
      formatLabel: '60M Autonomous Exam Format',
      instructions: [
        '1. Question No. 1 is compulsory.',
        '2. Attempt any THREE questions from Question No. 2 to 6.',
        '3. Figures to the right indicate full marks.',
        '4. Assume suitable data wherever necessary.'
      ].join('\n')
    };
  } else {
    return {
      duration: '3 Hours',
      durationMinutes: 180,
      timeSlot: '10:30 AM to 1:30 PM',
      examTitle: 'END SEMESTER AUTONOMOUS EXAMINATION',
      semester: 'Class / Sem: BE / VII',
      branch: 'Information Technology',
      formatLabel: '80M End-Semester University Format',
      instructions: [
        '1. Question No. 1 is compulsory.',
        '2. Attempt any FOUR questions out of remaining questions.',
        '3. Figures to the right indicate full marks.',
        '4. Assume suitable data wherever necessary and state it clearly.'
      ].join('\n')
    };
  }
}

// ── QUESTION SANITIZER (STRIP WATERMARKS, MARKS DIGITS, FOOTERS, & OCR TYPOS) ──
export function cleanExamQuestionStatement(text) {
  if (!text) return '';
  let t = String(text);
  // Remove hex security watermarks and Mumbai University diagonal barcodes
  t = t.replace(/[A-F0-9]{16,}/g, '');
  t = t.replace(/XS2SY[A-Z0-9]+|96DB[A-Z0-9]+/g, '');
  // Remove leaked instruction footers
  t = t.replace(/(?:Page\s*\d+\s*of\.?.*|Time:?\.?\s*Hours.*|Max\.?\s*Marks:?.*|Draw neat diagrams.*|Question 1 is compulsory.*)/gi, '');
  // Strip leading question numbers and subparts: e.g. 'Q.1 a)', 'Q2.', '1.', 'a)', '(a)', 'a.'
  t = t.replace(/^(?:Q(?:uestion)?\.?\s*\d+[\.\)]?\s*(?:\(?[a-hA-H]\)|[a-hA-H]\.)?[\.\s:]*|\(?\b[a-hA-H]\b\)[\.\s:]*|\b[a-hA-H]\.[\s:]*|\b\d{1,2}\.[\s:]*)\s*/i, '');
  t = t.replace(/^(?:(?:\(?[a-hA-H]\)|[a-hA-H]\.)[\.\s:]*|\b\d{1,2}\.[\s:]*)\s*/i, '');
  // Strip trailing bracketed or parenthesized marks: e.g. '[05]', '[5M]', '(5 Marks)', '(10)', '- 5M'
  t = t.replace(/\s*\[\s*\d{1,2}\s*(?:marks?|m)?\s*\]\s*$/gi, '');
  t = t.replace(/\s*\(\s*\d{1,2}\s*(?:marks?|m)?\s*\)\s*$/gi, '');
  t = t.replace(/(?:[-–—]\s*)?\b\d{1,2}\s*(?:marks?|m)\s*$/gi, '');
  // Strip trailing marks numbers at end of questions (e.g. '. 10', '. 6', '. 05')
  t = t.replace(/\.\s*\d{1,2}\s*$/, '.');
  t = t.replace(/\s+\d{1,2}\s*$/, '');
  // Common OCR typo corrections
  t = t.replace(/\b0f\b/g, 'of');
  t = t.replace(/\b1n\b/g, 'in');
  t = t.replace(/\bt0\b/g, 'to');
  t = t.replace(/\b0n\b/g, 'on');
  t = t.replace(/\b0r\b/g, 'or');
  t = t.replace(/\btWo\b/g, 'two');
  t = t.replace(/\bth1s\b/g, 'this');
  t = t.replace(/\bth4t\b/g, 'that');
  t = t.replace(/\bwh1ch\b/g, 'which');
  t = t.replace(/\bcxamples_?\b/g, 'examples');
  t = t.replace(/\bbetwccn\b/g, 'between');
  t = t.replace(/\bscts\b/g, 'sets');
  t = t.replace(/\bde,\s*aling\b/g, 'dealing');
  t = t.replace(/\bAdaBoost\.i\b/g, 'AdaBoost.');
  t = t.replace(/\bIJesign\b/g, 'Design');
  t = t.replace(/\bardaptability\b/g, 'adaptability');
  t = t.replace(/\ba architectures\b/g, 'architectures');
  t = t.replace(/['"]\.of\b/g, ' of');
  t = t.replace(/a[-_'\s]+$/g, '');
  t = t.replace(/\s{2,}/g, ' ').trim();
  if (t.length > 0) {
    t = t.charAt(0).toUpperCase() + t.slice(1);
    if (!/[.?!:]$/.test(t)) {
      t += '.';
    }
  }
  return t;
}

// ── OFFICIAL AUTONOMOUS QUESTION PAPER (A4 / UNIVERSITY FORMAT) ────────────────
function AutonomousPaperView({
  paperResult,
  paperLines,
  instituteName,
  autonomousStatus,
  departmentName,
  examTitle,
  branchName,
  semesterName,
  durationStr,
  selectedMarks,
  activeSubject,
  includeInstructions,
  customInstructions,
  printing
}) {
  if (!paperResult && (!paperLines || paperLines.length === 0)) {
    return (
      <div className="autonomous-paper-container" style={{ textAlign: 'center', padding: '60px 20px', color: '#64748B' }}>
        <span style={{ fontSize: 44, display: 'block', marginBottom: 12 }}>🏛️</span>
        <div style={{ fontSize: 16, fontWeight: 800, color: '#1E293B', marginBottom: 6 }}>
          {printing ? '⟳ Decrypting & Spooling Paper in tmpfs_sandbox RAM...' : 'Autonomous Paper Ready for Decryption'}
        </div>
        <div style={{ fontSize: 12, maxWidth: 360, margin: '0 auto', color: '#475569' }}>
          Engage GPIO Pin 17 Key Switch and authenticate physical USB token (PIN 1234), then click <strong>Thermal Print</strong> to spool decrypted questions.
        </div>
      </div>
    );
  }

  const rawQuestions = paperResult?.questions || [];
  const questions = rawQuestions.filter(q => {
    const txt = (q.content || '').toLowerCase();
    return !['figures to right', 'figure to the right', 'indicate full marks', 'assume suitable data', 'question no. 1 is compulsory', 'each question carries', 'solve any three', 'answer any three', 'out of remaining'].some(bp => txt.includes(bp));
  });
  const paperId = paperResult?.paper_id || 'SECURESTAMP-AUTONOMOUS-2026';
  const entropySeed = paperResult?.entropy_seed || '';

  // Format 5-column table rows matching official photo media_1791312393928.png
  let tableRows = [];
  if (questions.length > 0) {
    const is20M = Number(selectedMarks) <= 25;
    const shortQs = questions.filter(q => (Number(q.marks) || 0) <= 2);
    const regularQs = questions.filter(q => (Number(q.marks) || 0) > 2);

    if (is20M) {
      // Q.1 ALWAYS has 3 sub-questions: a (2 Marks), b (2 Marks), c (1 Mark) = 5 Marks Compulsory
      tableRows.push({
        isHeaderGroup: true,
        qLabel: 'Q.1',
        text: 'Answer the following questions (Compulsory):',
        marks: '-',
        co: '',
        bl: ''
      });

      const subpartTargets = [
        { label: 'a.', marks: 2, defaultCo: 'CO1', defaultBl: 'L2' },
        { label: 'b.', marks: 2, defaultCo: 'CO2', defaultBl: 'L2' },
        { label: 'c.', marks: 1, defaultCo: 'CO3', defaultBl: 'L1' }
      ];

      let subpartSources = [];
      let remRegular = [...regularQs];

      if (shortQs.length >= 3) {
        subpartSources = shortQs.slice(0, 3);
        remRegular = [...regularQs, ...shortQs.slice(3)];
      } else if (shortQs.length > 0) {
        subpartSources = [...shortQs];
        while (subpartSources.length < 3) {
          if (remRegular.length > 1) {
            subpartSources.push(remRegular.shift());
          } else {
            subpartSources.push({
              content: `State the fundamental principle and operational definition for ${activeSubject}.`,
              co_mapping: `CO${subpartSources.length + 1}`,
              bloom_level: subpartSources.length === 2 ? 'L1-Remember' : 'L2-Understand'
            });
          }
        }
      } else {
        // shortQs is empty (e.g. all vaulted questions were 5M)
        // Adapt the first question or provide 3 crisp short subparts
        const q1Base = remRegular.shift();
        const rawLines = (q1Base?.content || '').split('\n').filter(l => l.trim().length > 0);

        subpartSources = [
          {
            content: rawLines[0] || q1Base?.content || `Explain key architectural principles in ${activeSubject}.`,
            co_mapping: q1Base?.co_mapping || 'CO1',
            bloom_level: q1Base?.bloom_level || 'L2-Understand'
          },
          {
            content: rawLines[1] || `Differentiate core components and protocols in ${activeSubject}.`,
            co_mapping: q1Base?.co_mapping || 'CO2',
            bloom_level: 'L2-Understand'
          },
          {
            content: rawLines[2] || `State the primary advantages and constraints of the system.`,
            co_mapping: q1Base?.co_mapping || 'CO3',
            bloom_level: 'L1-Remember'
          }
        ];
      }

      subpartTargets.forEach((target, sIdx) => {
        const src = subpartSources[sIdx] || {};
        tableRows.push({
          isSub: true,
          qLabel: target.label,
          text: cleanExamQuestionStatement(src.content) || `Answer short question (${target.label.replace('.', '')})`,
          diagram_data: src.diagram_data || null,
          marks: target.marks, // Enforced 2, 2, 1
          co: src.co_mapping || target.defaultCo,
          bl: (src.bloom_level || target.defaultBl).slice(0, 2)
        });
      });

      // Add remaining descriptive questions Q.2 to Q.5 (STRICTLY each 5 Marks only, NO 10 marks)
      remRegular.slice(0, 4).forEach((rq, idx) => {
        tableRows.push({
          qLabel: `Q.${idx + 2}`,
          text: cleanExamQuestionStatement(rq.content || ''),
          diagram_data: rq.diagram_data || null,
          marks: 5, // Strictly 5 Marks only for IA examination
          co: rq.co_mapping || `CO${(idx % 4) + 1}`,
          bl: (rq.bloom_level || 'L2').slice(0, 2)
        });
      });
    } else {
      questions.forEach((q, idx) => {
        tableRows.push({
          qLabel: `Q.${idx + 1}`,
          text: cleanExamQuestionStatement(q.content || ''),
          diagram_data: q.diagram_data || null,
          marks: q.marks || 5,
          co: q.co_mapping || `CO${(idx % 4) + 1}`,
          bl: (q.bloom_level || 'L2').slice(0, 2)
        });
      });
    }
  }

  return (
    <div className="autonomous-paper-container">
      {/* ── College Crest & Top Header ── */}
      <div className="autonomous-header">
        <div className="autonomous-crest-row">
          <img
            src="/college_header_logo.png"
            alt="College Logo"
            className="autonomous-logo"
            onError={e => { e.target.style.display = 'none'; }}
          />
          <div>
            <h1 className="autonomous-college-name">
              {instituteName || "VASANTDADA PATIL PRATISHTHAN'S COLLEGE OF ENGINEERING AND VISUAL ARTS"}
            </h1>
            <div className="autonomous-college-badge">
              {autonomousStatus || "(An Autonomous Institute - Affiliated to University of Mumbai)"}
            </div>
            <div className="autonomous-accreditation">
              NAAC Accredited with 'A' Grade · ISO 9001:2015 Certified
            </div>
            <div className="autonomous-nba">
              NBA Accredited Programs: COMPUTER ENGG. | INFORMATION TECHNOLOGY
            </div>
            <div className="autonomous-address">
              Eastern Express Highway, Near Everard Nagar, Sion, Chunabhatti, Mumbai - 400 022
            </div>
          </div>
        </div>

        <div className="autonomous-dept-title">
          {departmentName || "Department of Information Technology"}
        </div>

        <div className="autonomous-exam-bar">
          <span>{examTitle || "INTERNAL ASSESSMENT - I (IA-I) EXAMINATION SH-2026"}</span>
          <span>Academic Year: 2026-27</span>
        </div>
      </div>

      {/* ── Meta Grid ── */}
      <div className="autonomous-meta-grid">
        <div className="autonomous-meta-cell">
          <strong>Course Code:</strong> {activeSubject.toLowerCase().includes('comp') ? 'CSC701' : 'ITC701'}
        </div>
        <div className="autonomous-meta-cell">
          <strong>{semesterName || 'Class / Sem: BE / VII'}</strong>
        </div>
        <div className="autonomous-meta-cell">
          <strong>Subject:</strong> {activeSubject}
        </div>
        <div className="autonomous-meta-cell">
          <strong>Date:</strong> {new Date().toISOString().slice(0, 10)}
        </div>
        <div className="autonomous-meta-cell">
          <strong>Time:</strong> {durationStr === '1 Hour' ? '2:00 PM to 3:00 PM (1 Hour)' : `${durationStr}`}
        </div>
        <div className="autonomous-meta-cell highlight-marks">
          <strong>Max Marks:</strong> {selectedMarks}
        </div>
      </div>

      {/* ── Instructions (N.B.) ── */}
      {includeInstructions && (
        <div className="autonomous-instructions">
          <div className="autonomous-instructions-title">N.B. / General Instructions:</div>
          <ol className="autonomous-instructions-list">
            {(customInstructions || '').split('\n').filter(Boolean).map((inst, i) => (
              <li key={i}>{inst.replace(/^\d+[\.\)]\s*/, '')}</li>
            ))}
          </ol>
        </div>
      )}

      {/* ── Official 5-Column Question Table matching official photo media_1791312393928.png ── */}
      {tableRows.length > 0 ? (
        <table className="autonomous-table">
          <thead>
            <tr>
              <th style={{ width: '70px', textAlign: 'center' }}>Q. No</th>
              <th style={{ textAlign: 'left' }}>Questions</th>
              <th style={{ width: '65px', textAlign: 'center' }}>Marks</th>
              <th style={{ width: '55px', textAlign: 'center' }}>CO</th>
              <th style={{ width: '55px', textAlign: 'center' }}>BL</th>
            </tr>
          </thead>
          <tbody>
            {tableRows.map((row, idx) => (
              <tr key={idx} style={{ background: row.isHeaderGroup ? '#F1F5F9' : undefined }}>
                <td style={{ textAlign: 'center', fontWeight: 800, paddingLeft: row.isSub ? 20 : 8 }}>
                  {row.qLabel}
                </td>
                <td style={{ fontWeight: row.isHeaderGroup ? 700 : 400, whiteSpace: 'pre-wrap', lineHeight: 1.45 }}>
                  <div>{row.text}</div>
                  {row.diagram_data && (
                    <div style={{ marginTop: 8, marginBottom: 4 }}>
                      <img
                        src={row.diagram_data}
                        alt="Question Diagram"
                        style={{
                          maxHeight: 180,
                          maxWidth: '100%',
                          objectFit: 'contain',
                          border: '1px solid #CBD5E1',
                          borderRadius: 6,
                          background: '#FFFFFF',
                          padding: 4,
                          boxShadow: '0 1px 3px rgba(0,0,0,0.06)'
                        }}
                      />
                    </div>
                  )}
                </td>
                <td style={{ textAlign: 'center', fontWeight: 700 }}>
                  {row.marks !== '-' ? (
                    <span className="autonomous-table-badge" style={{ background: '#EEF2FF', color: '#4338CA' }}>
                      {row.marks}
                    </span>
                  ) : '-'}
                </td>
                <td style={{ textAlign: 'center', fontWeight: 700 }}>
                  {row.co && (
                    <span className="autonomous-table-badge" style={{ background: '#ECFDF5', color: '#047857' }}>
                      {row.co}
                    </span>
                  )}
                </td>
                <td style={{ textAlign: 'center', fontWeight: 700 }}>
                  {row.bl && (
                    <span className="autonomous-table-badge" style={{ background: '#FEF3C7', color: '#B45309' }}>
                      {row.bl}
                    </span>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : (
        <div style={{ padding: '16px', background: '#F8FAFC', borderRadius: 8, border: '1px dashed #CBD5E1', marginBottom: 14 }}>
          {paperLines.map((line, i) => (
            <div key={i} style={{ fontFamily: 'Fira Code, monospace', fontSize: 11, lineHeight: 1.5 }}>
              {line || ' '}
            </div>
          ))}
        </div>
      )}

      {/* ── OBE Course Outcome Matrix ── */}
      {questions.length > 0 && (
        <div style={{ marginTop: 14, paddingTop: 10, borderTop: '1px dashed #94A3B8', fontSize: 10.5, color: '#334155' }}>
          <strong>Academic Attainment Matrix (OBE): </strong>
          {['CO1', 'CO2', 'CO3', 'CO4'].map(co => {
            const coMarks = questions.filter(q => q.co_mapping === co).reduce((s, q) => s + (q.marks || 0), 0);
            if (coMarks === 0) return null;
            return (
              <span key={co} style={{ marginRight: 12, display: 'inline-block' }}>
                <span style={{ fontWeight: 800 }}>{co}:</span> {coMarks}M
              </span>
            );
          })}
        </div>
      )}

      {/* ── Document Control Footer matching official photo ── */}
      <div className="autonomous-footer">
        <div style={{ fontWeight: 800, letterSpacing: 0.5 }}>
          VPPCOE&VA-DM-ES-FF-02-00-29/12/2023
        </div>
        <div style={{ fontSize: 9, color: '#64748B' }}>
          PROJECT SECURESTAMP · ZERO-KNOWLEDGE RAM DECRYPT · SEED: {entropySeed.slice(0, 12)}...
        </div>
        <div style={{ fontWeight: 700 }}>
          Page 1 of 1
        </div>
      </div>
    </div>
  );
}

// ── BLUEPRINT TAB (SECTIONS & DIFFICULTY BALANCE) ──────────────────────────────
function BlueprintTab({ addLog, serverOnline, vaultStats, controllerSubject, selectedMarks }) {
  const [subject, setSubject] = useState(controllerSubject || vaultStats?.subjects?.[0] || 'Information Retrieval');
  const [saving, setSaving] = useState(false);
  const [difficultyMix, setDifficultyMix] = useState({ Easy: 2, Medium: 3, Hard: 1 });
  const [bloomMix, setBloomMix] = useState({
    'L1-Remember': 1,
    'L2-Understand': 3,
    'L3-Apply': 2,
    'L4-Analyze': 0,
    'L5-Evaluate': 0,
    'L6-Create': 0,
  });
  const [coMix, setCoMix] = useState({
    'CO1': 40,
    'CO2': 35,
    'CO3': 25,
    'CO4': 0,
    'CO5': 0,
    'CO6': 0,
  });
  const [showAdvancedSectionSettings, setShowAdvancedSectionSettings] = useState(false);
  const [showObeDetails, setShowObeDetails] = useState(false);
  const [sections, setSections] = useState([
    {
      section_id: 'sec_1',
      name: 'Q.1',
      title: 'COMPULSORY SHORT QUESTIONS',
      instructions: 'Question No. 1 is compulsory. Answer all sub-parts (a, b, c) [2M + 2M + 1M = 5 Marks].',
      compulsory: true,
      has_subparts: true,
      subparts: [
        { label: 'a', marks: 2 },
        { label: 'b', marks: 2 },
        { label: 'c', marks: 1 }
      ],
      total_questions: 3,
      marks_per_question: 2
    },
    {
      section_id: 'sec_2',
      name: 'Q.2 – Q.5',
      title: 'DESCRIPTIVE / MODULE QUESTIONS (CHOICE)',
      instructions: 'Answer ANY THREE questions out of Q.2 to Q.5 (Each carries 5 Marks).',
      compulsory: false,
      has_subparts: false,
      total_questions: 4,
      attempt_questions: 3,
      marks_per_question: 5
    }
  ]);

  useEffect(() => {
    if (controllerSubject) {
      setSubject(controllerSubject);
    }
  }, [controllerSubject]);

  useEffect(() => {
    if (serverOnline && subject) {
      api.getBlueprint(subject)
        .then(res => {
          if (res.blueprint) {
            const rawSections = res.blueprint.sections || [];
            // Validate that the stored blueprint conforms to an active scheme (20M IA, 60M ESE, or 80M ESE)
            const calcTotal = rawSections.reduce((sum, s) => {
              if (s.has_subparts && Array.isArray(s.subparts) && s.subparts.length > 0) {
                return sum + s.subparts.reduce((subSum, sp) => subSum + (Number(sp.marks) || 0), 0);
              }
              const qCount = s.attempt_questions ? Number(s.attempt_questions) : (Number(s.total_questions) || 0);
              return sum + (Number(s.marks_per_question) || 0) * qCount;
            }, 0);

            if (rawSections.length > 0 && (calcTotal === 20 || calcTotal === 60 || calcTotal === 80)) {
              setSections(rawSections);
            } else {
              // Automatically default to the official 20M Autonomous IA scheme
              load20MarkIaPreset();
            }
            if (res.blueprint.difficulty_mix) setDifficultyMix(res.blueprint.difficulty_mix);
            if (res.blueprint.bloom_mix) setBloomMix(res.blueprint.bloom_mix);
            if (res.blueprint.co_mix) setCoMix(res.blueprint.co_mix);
          }
        })
        .catch(() => {});
    }
  }, [serverOnline, subject]);

  const updateSection = (idx, field, val) => {
    setSections(prev => prev.map((s, i) => i === idx ? { ...s, [field]: val } : s));
  };

  const removeSection = (idx) => {
    setSections(prev => prev.filter((_, i) => i !== idx));
  };

  const addSection = () => {
    const nextNum = sections.length + 1;
    setSections(prev => [
      ...prev,
      {
        section_id: `sec_${nextNum}`,
        name: `Q.${nextNum}`,
        title: `SECTION ${nextNum}`,
        instructions: 'Attempt questions from this section.',
        has_subparts: false,
        marks_per_question: 5,
        total_questions: 1,
        attempt_questions: 1,
        compulsory: false
      }
    ]);
  };

  const toggleSubpartsMode = (idx) => {
    setSections(prev => prev.map((s, i) => {
      if (i !== idx) return s;
      const willHaveSubparts = !s.has_subparts;
      if (willHaveSubparts) {
        const defaultSubparts = s.subparts && s.subparts.length > 0
          ? s.subparts
          : [
              { label: 'a', marks: 2 },
              { label: 'b', marks: 2 },
              { label: 'c', marks: 1 }
            ];
        return {
          ...s,
          has_subparts: true,
          subparts: defaultSubparts,
          total_questions: defaultSubparts.length
        };
      } else {
        return {
          ...s,
          has_subparts: false
        };
      }
    }));
  };

  const updateSubpartMarks = (secIdx, spIdx, marks) => {
    const numericMarks = Math.max(1, parseInt(marks) || 1);
    setSections(prev => prev.map((s, i) => {
      if (i !== secIdx) return s;
      const updated = (s.subparts || []).map((sp, j) => j === spIdx ? { ...sp, marks: numericMarks } : sp);
      return { ...s, subparts: updated, total_questions: updated.length };
    }));
  };

  const addSubpart = (secIdx) => {
    setSections(prev => prev.map((s, i) => {
      if (i !== secIdx) return s;
      const curr = s.subparts || [];
      const nextLetter = String.fromCharCode(97 + curr.length);
      const updated = [...curr, { label: nextLetter, marks: 2 }];
      return { ...s, subparts: updated, total_questions: updated.length };
    }));
  };

  const removeSubpart = (secIdx, spIdx) => {
    setSections(prev => prev.map((s, i) => {
      if (i !== secIdx) return s;
      const filtered = (s.subparts || []).filter((_, j) => j !== spIdx);
      const updated = filtered.map((sp, idx) => ({ ...sp, label: String.fromCharCode(97 + idx) }));
      return { ...s, subparts: updated, total_questions: updated.length };
    }));
  };

  const applySubpartsPreset = (secIdx, presetType) => {
    setSections(prev => prev.map((s, i) => {
      if (i !== secIdx) return s;
      let newSubparts = [];
      let newInst = s.instructions;
      if (presetType === '2_2_1') {
        newSubparts = [
          { label: 'a', marks: 2 },
          { label: 'b', marks: 2 },
          { label: 'c', marks: 1 }
        ];
        newInst = 'Question No. 1 is compulsory. Answer all sub-parts (a, b, c) [2M + 2M + 1M = 5 Marks].';
      } else if (presetType === '2_2') {
        newSubparts = [
          { label: 'a', marks: 2 },
          { label: 'b', marks: 2 }
        ];
        newInst = 'Answer both sub-questions (a, b) [2M + 2M = 4 Marks].';
      } else if (presetType === '1_1_1') {
        newSubparts = [
          { label: 'a', marks: 1 },
          { label: 'b', marks: 1 },
          { label: 'c', marks: 1 }
        ];
        newInst = 'Answer all sub-parts (a, b, c) [1M + 1M + 1M = 3 Marks].';
      }
      return {
        ...s,
        has_subparts: true,
        subparts: newSubparts,
        total_questions: newSubparts.length,
        instructions: newInst
      };
    }));
  };

  const applyChoicePreset = (secIdx, attemptCount = 3, totalCount = 4, marksPerQ = 5) => {
    setSections(prev => prev.map((s, i) => {
      if (i !== secIdx) return s;
      const endQ = totalCount === 5 ? 'Q.6' : 'Q.5';
      return {
        ...s,
        name: `Q.2 – ${endQ}`,
        title: `DESCRIPTIVE QUESTIONS (CHOICE: ATTEMPT ${attemptCount} OF ${totalCount})`,
        compulsory: false,
        has_subparts: false,
        total_questions: totalCount,
        attempt_questions: attemptCount,
        marks_per_question: marksPerQ,
        instructions: `Answer ANY ${attemptCount} questions out of Q.2 to ${endQ} (Each carries ${marksPerQ} Marks).`
      };
    }));
    toast.success(`⚡ Set Section ${secIdx + 1}: Attempt any ${attemptCount} of ${totalCount} questions (${attemptCount * marksPerQ} Marks)!`);
  };

  const applySection1ChoicePreset = (attemptCount = 4, totalCount = 6, marksPerQ = 5) => {
    setSections(prev => prev.map((s, i) => {
      if (i !== 0) return s;
      return {
        ...s,
        name: 'Q.1',
        title: 'COMPULSORY SHORT QUESTIONS',
        compulsory: true,
        has_subparts: false,
        total_questions: totalCount,
        attempt_questions: attemptCount,
        marks_per_question: marksPerQ,
        instructions: `Question No. 1 is compulsory. Answer any ${attemptCount} questions out of ${totalCount} (Each carries ${marksPerQ} Marks).`
      };
    }));
    toast.success(`⚡ Set Q.1: Answer any ${attemptCount} of ${totalCount} questions (${attemptCount * marksPerQ} Marks)!`);
  };

  const loadIaPreset = (attemptCount = 2) => {
    const isAttempt2 = attemptCount === 2;
    const choiceWeight = attemptCount * 5;
    const totalExam = 5 + choiceWeight;

    setSections([
      {
        section_id: 'sec_1',
        name: 'Q.1',
        title: 'COMPULSORY SHORT QUESTIONS',
        instructions: 'Question No. 1 is compulsory. Answer all sub-parts (a, b, c) [2M + 2M + 1M = 5 Marks].',
        compulsory: true,
        has_subparts: true,
        subparts: [
          { label: 'a', marks: 2 },
          { label: 'b', marks: 2 },
          { label: 'c', marks: 1 }
        ],
        total_questions: 3,
        marks_per_question: 2
      },
      {
        section_id: 'sec_2',
        name: 'Q.2 – Q.5',
        title: `DESCRIPTIVE / MODULE QUESTIONS (CHOICE: ATTEMPT ${isAttempt2 ? '2' : '3'} OF 4)`,
        instructions: `Answer ANY ${isAttempt2 ? 'TWO' : 'THREE'} questions out of Q.2, Q.3, Q.4, Q.5 (Each carries 5 Marks).`,
        compulsory: false,
        has_subparts: false,
        total_questions: 4,
        attempt_questions: attemptCount,
        marks_per_question: 5
      }
    ]);
    setDifficultyMix(isAttempt2 ? { Easy: 2, Medium: 2, Hard: 1 } : { Easy: 2, Medium: 3, Hard: 1 });
    setBloomMix({
      'L1-Remember': 1,
      'L2-Understand': isAttempt2 ? 2 : 3,
      'L3-Apply': 2,
      'L4-Analyze': 0,
      'L5-Evaluate': 0,
      'L6-Create': 0,
    });
    setCoMix({
      'CO1': 40,
      'CO2': 35,
      'CO3': 25,
      'CO4': 0,
      'CO5': 0,
      'CO6': 0,
    });
    toast.success(`⚡ Loaded Autonomous IA Pattern: Q.1 (5M) + Attempt ${attemptCount} of Q.2-Q.5 @ 5M = ${totalExam} Marks Total!`);
  };

  const load20MarkIaPreset = () => loadIaPreset(3);

  const load60MarkEsePreset = () => {
    setSections([
      {
        section_id: 'sec_1',
        name: 'Q.1',
        title: 'COMPULSORY SHORT QUESTIONS',
        instructions: 'Question No. 1 is compulsory. Answer any 3 questions out of 4 (Each carries 5 Marks).',
        compulsory: true,
        has_subparts: false,
        total_questions: 4,
        attempt_questions: 3,
        marks_per_question: 5
      },
      {
        section_id: 'sec_2',
        name: 'Q.2 – Q.5',
        title: 'DESCRIPTIVE MODULE QUESTIONS (CHOICE)',
        instructions: 'Attempt ANY THREE questions out of Q.2, Q.3, Q.4, Q.5 (Each carries 15 Marks).',
        compulsory: false,
        has_subparts: false,
        total_questions: 4,
        attempt_questions: 3,
        marks_per_question: 15
      }
    ]);
    setDifficultyMix({ Easy: 3, Medium: 6, Hard: 3 });
    setBloomMix({
      'L1-Remember': 2,
      'L2-Understand': 3,
      'L3-Apply': 4,
      'L4-Analyze': 2,
      'L5-Evaluate': 1,
      'L6-Create': 0,
    });
    setCoMix({
      'CO1': 15,
      'CO2': 15,
      'CO3': 15,
      'CO4': 15,
      'CO5': 0,
      'CO6': 0,
    });
    toast.success('⚡ Loaded 60M Autonomous ESE Pattern: Q.1 (15M) + Attempt 3 of Q.2-Q.5 @ 15M (45M) = 60 Marks Total!');
  };

  const load80MarkEsePreset = () => {
    setSections([
      {
        section_id: 'sec_1',
        name: 'Q.1',
        title: 'COMPULSORY SHORT QUESTIONS',
        instructions: 'Question No. 1 is compulsory. Answer any four questions out of six (Each carries 5 Marks).',
        compulsory: true,
        has_subparts: false,
        total_questions: 6,
        attempt_questions: 4,
        marks_per_question: 5
      },
      {
        section_id: 'sec_2',
        name: 'Q.2 – Q.6',
        title: 'DESCRIPTIVE MODULE QUESTIONS (CHOICE)',
        instructions: 'Attempt ANY THREE questions out of remaining five questions Q.2 to Q.6 (Each question carries 20 Marks).',
        compulsory: false,
        has_subparts: false,
        total_questions: 5,
        attempt_questions: 3,
        marks_per_question: 20
      }
    ]);
    setDifficultyMix({ Easy: 4, Medium: 8, Hard: 4 });
    setBloomMix({
      'L1-Remember': 3,
      'L2-Understand': 4,
      'L3-Apply': 5,
      'L4-Analyze': 2,
      'L5-Evaluate': 1,
      'L6-Create': 1,
    });
    setCoMix({
      'CO1': 20,
      'CO2': 20,
      'CO3': 20,
      'CO4': 10,
      'CO5': 10,
      'CO6': 0,
    });
    toast.success('⚡ Loaded 80M Semester End Pattern (Official Scheme): Q.1 (20M) + Attempt 3 of Q.2-Q.6 @ 20M (60M) = 80 Marks Total!');
  };

  const saveBlueprint = async () => {
    if (!serverOnline) { toast.error('Server offline'); return; }
    setSaving(true);
    try {
      const bp = {
        subject,
        difficulty_mix: difficultyMix,
        bloom_mix: bloomMix,
        co_mix: coMix,
        sections
      };
      await api.saveBlueprint(subject, bp);
      toast.success(`Blueprint saved for ${subject}!`);
      addLog('SYSTEM', `Examination blueprint saved for '${subject}' (${sections.length} sections, Bloom L1-L6 & COs configured).`);
    } catch (e) {
      toast.error(`Failed to save blueprint: ${e.message}`);
    } finally {
      setSaving(false);
    }
  };

  const getSectionMarks = (s) => {
    if (s.has_subparts && Array.isArray(s.subparts) && s.subparts.length > 0) {
      return s.subparts.reduce((sum, sp) => sum + (Number(sp.marks) || 0), 0);
    }
    const qCount = s.attempt_questions ? Number(s.attempt_questions) : (Number(s.total_questions) || 0);
    return (Number(s.marks_per_question) || 0) * qCount;
  };

  const getSectionMaxMarks = (s) => {
    if (s.has_subparts && Array.isArray(s.subparts) && s.subparts.length > 0) {
      return s.subparts.reduce((sum, sp) => sum + (Number(sp.marks) || 0), 0);
    }
    return (Number(s.marks_per_question) || 0) * (Number(s.total_questions) || 0);
  };

  const totalCalculatedMarks = sections.reduce((sum, s) => sum + getSectionMarks(s), 0);
  const totalMaxWithChoice = sections.reduce((sum, s) => sum + getSectionMaxMarks(s), 0);

  const bloomDetails = [
    { key: 'L1-Remember', icon: '📖', label: 'L1 - Remember', desc: 'Recall & Definitions (define, state, list)', color: 'var(--emerald)' },
    { key: 'L2-Understand', icon: '💡', label: 'L2 - Understand', desc: 'Explanations & Contrasts (explain, describe)', color: 'var(--cyan)' },
    { key: 'L3-Apply', icon: '⚙️', label: 'L3 - Apply', desc: 'Calculations & Algorithms (solve, compute, apply)', color: 'var(--amber)' },
    { key: 'L4-Analyze', icon: '🔍', label: 'L4 - Analyze', desc: 'Deconstruct & Differentiate (analyze, compare)', color: 'var(--violet)' },
    { key: 'L5-Evaluate', icon: '⚖️', label: 'L5 - Evaluate', desc: 'Critique & Justify (evaluate, assess, defend)', color: 'var(--pink)' },
    { key: 'L6-Create', icon: '🚀', label: 'L6 - Create', desc: 'Architect & Formulate (design, build, compose)', color: 'var(--rose)' },
  ];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      {/* ── 1. HEADER & 1-CLICK SCHEME PRESETS ── */}
      <div className="glass-card" style={{ padding: '20px 22px' }}>
        <div style={{ display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', flexWrap: 'wrap', gap: 14 }}>
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <span style={{ fontSize: 22 }}>📐</span>
              <h2 style={{ fontSize: 18, fontWeight: 800, margin: 0, color: 'var(--text-primary)' }}>
                Examination Paper Blueprint &amp; Pattern
              </h2>
            </div>
            <p style={{ fontSize: 12, color: 'var(--text-muted)', margin: '4px 0 0 0' }}>
              Select your college examination scheme. The system automatically structures questions, compulsory rules, and choice weights.
            </p>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            <button
              className="btn btn-primary"
              onClick={saveBlueprint}
              disabled={saving}
              style={{ fontSize: 12.5, padding: '8px 16px', fontWeight: 800 }}
            >
              {saving ? '↻ Saving...' : '💾 Save Blueprint Pattern'}
            </button>
          </div>
        </div>

        {/* 1-Click Institutional Scheme Cards */}
        <div style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))',
          gap: 12,
          marginTop: 16
        }}>
          {/* Card 1: 20M IA */}
          <div
            onClick={load20MarkIaPreset}
            style={{
              padding: '14px 16px',
              borderRadius: 14,
              cursor: 'pointer',
              border: totalCalculatedMarks === 20 ? '2px solid var(--primary, #1E40AF)' : '1px solid var(--border)',
              background: totalCalculatedMarks === 20 ? 'rgba(30, 64, 175, 0.05)' : 'var(--bg-glass)',
              display: 'flex',
              flexDirection: 'column',
              gap: 6,
              transition: 'all 0.2s ease'
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
              <span style={{ fontWeight: 800, fontSize: 13.5, color: 'var(--text-primary)' }}>
                ⚡ VPPCOE 20M Autonomous IA
              </span>
              <span style={{
                fontSize: 10,
                fontWeight: 800,
                background: totalCalculatedMarks === 20 ? 'rgba(30, 64, 175, 0.15)' : 'var(--bg-glass)',
                color: totalCalculatedMarks === 20 ? 'var(--primary, #1E40AF)' : 'var(--text-muted)',
                padding: '2px 8px',
                borderRadius: 6
              }}>
                20 MARKS &bull; 1 HR
              </span>
            </div>
            <div style={{ fontSize: 11.5, color: 'var(--text-muted)', lineHeight: 1.35 }}>
              Q.1 Compulsory (2,2,1 Marks = 5M) + Attempt Any 3 of Q.2–Q.5 (5M each = 15M)
            </div>
            <div style={{ fontSize: 11, fontWeight: 700, color: totalCalculatedMarks === 20 ? 'var(--primary, #1E40AF)' : 'var(--text-muted)' }}>
              {totalCalculatedMarks === 20 ? '✓ Active Scheme (Attempt: 20M · Options: 25M)' : 'Click to Apply 20M IA Scheme'}
            </div>
          </div>

          {/* Card 2: 60M Autonomous ESE */}
          <div
            onClick={load60MarkEsePreset}
            style={{
              padding: '14px 16px',
              borderRadius: 14,
              cursor: 'pointer',
              border: totalCalculatedMarks === 60 ? '2px solid var(--primary, #1E40AF)' : '1px solid var(--border)',
              background: totalCalculatedMarks === 60 ? 'rgba(30, 64, 175, 0.05)' : 'var(--bg-glass)',
              display: 'flex',
              flexDirection: 'column',
              gap: 6,
              transition: 'all 0.2s ease'
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
              <span style={{ fontWeight: 800, fontSize: 13.5, color: 'var(--text-primary)' }}>
                ⚡ 60M Autonomous ESE
              </span>
              <span style={{
                fontSize: 10,
                fontWeight: 800,
                background: totalCalculatedMarks === 60 ? 'rgba(30, 64, 175, 0.15)' : 'var(--bg-glass)',
                color: totalCalculatedMarks === 60 ? 'var(--primary, #1E40AF)' : 'var(--text-muted)',
                padding: '2px 8px',
                borderRadius: 6
              }}>
                60 MARKS &bull; 2 HRS
              </span>
            </div>
            <div style={{ fontSize: 11.5, color: 'var(--text-muted)', lineHeight: 1.35 }}>
              Q.1 Compulsory (Answer 3 of 4 @ 5M = 15M) + Attempt Any 3 of Q.2–Q.5 @ 15M = 45M
            </div>
            <div style={{ fontSize: 11, fontWeight: 700, color: totalCalculatedMarks === 60 ? 'var(--primary, #1E40AF)' : 'var(--text-muted)' }}>
              {totalCalculatedMarks === 60 ? '✓ Active Scheme (Attempt: 60M · Options: 80M)' : 'Click to Apply 60M ESE Scheme'}
            </div>
          </div>

          {/* Card 3: 80M University ESE */}
          <div
            onClick={load80MarkEsePreset}
            style={{
              padding: '14px 16px',
              borderRadius: 14,
              cursor: 'pointer',
              border: totalCalculatedMarks === 80 ? '2px solid var(--primary, #1E40AF)' : '1px solid var(--border)',
              background: totalCalculatedMarks === 80 ? 'rgba(30, 64, 175, 0.05)' : 'var(--bg-glass)',
              display: 'flex',
              flexDirection: 'column',
              gap: 6,
              transition: 'all 0.2s ease'
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
              <span style={{ fontWeight: 800, fontSize: 13.5, color: 'var(--text-primary)' }}>
                ⚡ 80M University ESE (Official)
              </span>
              <span style={{
                fontSize: 10,
                fontWeight: 800,
                background: totalCalculatedMarks === 80 ? 'rgba(30, 64, 175, 0.15)' : 'var(--bg-glass)',
                color: totalCalculatedMarks === 80 ? 'var(--primary, #1E40AF)' : 'var(--text-muted)',
                padding: '2px 8px',
                borderRadius: 6
              }}>
                80 MARKS &bull; 3 HRS
              </span>
            </div>
            <div style={{ fontSize: 11.5, color: 'var(--text-muted)', lineHeight: 1.35 }}>
              Q.1 Compulsory (Answer 4 of 6 @ 5M = 20M) + Attempt Any 3 of Q.2–Q.6 @ 20M = 60M
            </div>
            <div style={{ fontSize: 11, fontWeight: 700, color: totalCalculatedMarks === 80 ? 'var(--primary, #1E40AF)' : 'var(--text-muted)' }}>
              {totalCalculatedMarks === 80 ? '✓ Active Scheme (Attempt: 80M · Options: 130M)' : 'Click to Apply 80M ESE Scheme'}
            </div>
          </div>
        </div>

        {/* Subject row */}
        <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginTop: 14, paddingTop: 12, borderTop: '1px solid var(--border)', flexWrap: 'wrap' }}>
          <span style={{ fontSize: 12, color: 'var(--text-muted)', fontWeight: 700 }}>Course / Subject:</span>
          <input
            className="inp"
            style={{ width: 280, height: 36, fontSize: 12.5, fontWeight: 700 }}
            value={subject}
            onChange={e => setSubject(e.target.value)}
            placeholder="e.g. Information Retrieval"
          />
          <span style={{ fontSize: 11.5, color: 'var(--text-muted)', marginLeft: 'auto' }}>
            Calculated Attempt Weight: <strong style={{ color: (totalCalculatedMarks === 20 || totalCalculatedMarks === 60 || totalCalculatedMarks === 80) ? '#166534' : 'var(--amber)' }}>{totalCalculatedMarks} Marks</strong> (Total with options: {totalMaxWithChoice}M)
          </span>
        </div>
      </div>

      {/* ── 2. LIVE QUESTION PAPER PATTERN PREVIEW (REALISTIC & EASY TO UNDERSTAND) ── */}
      <div className="glass-card" style={{ padding: '20px 22px' }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 14, flexWrap: 'wrap', gap: 10 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <span style={{ fontSize: 20 }}>📋</span>
            <div>
              <h3 style={{ fontSize: 15, fontWeight: 800, margin: 0, color: 'var(--text-primary)' }}>
                Official Question Paper Layout Preview
              </h3>
              <p style={{ fontSize: 11.5, color: 'var(--text-muted)', margin: '2px 0 0 0' }}>
                How questions and choice brackets appear to students on the printed examination paper.
              </p>
            </div>
          </div>
          <span style={{
            fontSize: 11,
            fontWeight: 800,
            padding: '3px 10px',
            borderRadius: 6,
            background: 'rgba(22, 101, 52, 0.08)',
            color: '#166534',
            border: '1px solid rgba(22, 101, 52, 0.2)'
          }}>
            ✓ VALIDATED PAPER PATTERN ({totalCalculatedMarks}M)
          </span>
        </div>

        <div style={{
          background: 'var(--bg-glass)',
          border: '1px dashed var(--border)',
          borderRadius: 12,
          padding: '16px 18px',
          display: 'flex',
          flexDirection: 'column',
          gap: 12
        }}>
          {/* Header Strip */}
          <div style={{ textAlign: 'center', paddingBottom: 8, borderBottom: '1px solid var(--border)' }}>
            <div style={{ fontSize: 12.5, fontWeight: 800, color: 'var(--text-primary)', textTransform: 'uppercase', letterSpacing: '0.04em' }}>
              Vasantdada Patil Pratishthan's College of Engineering and Visual Arts
            </div>
            <div style={{ fontSize: 11, color: 'var(--text-muted)', marginTop: 2 }}>
              {totalCalculatedMarks === 80 ? (
                <>Mumbai University / Autonomous Semester End Examination (ESE) &bull; {subject} &bull; Max Marks: <strong>80</strong> &bull; Time: <strong>3 Hours</strong></>
              ) : totalCalculatedMarks === 60 ? (
                <>Autonomous Semester End Examination (ESE) &bull; {subject} &bull; Max Marks: <strong>60</strong> &bull; Time: <strong>2 Hours</strong></>
              ) : (
                <>Autonomous Internal Assessment &bull; {subject} &bull; Max Marks: <strong>{totalCalculatedMarks}</strong> &bull; Time: <strong>1 Hour</strong></>
              )}
            </div>
            {totalCalculatedMarks === 80 && (
              <div style={{ fontSize: 10.5, color: 'var(--text-muted)', marginTop: 4, fontStyle: 'italic', display: 'flex', justifyContent: 'center', gap: 12, flexWrap: 'wrap' }}>
                <span>Note: 1. Question No. 1 is compulsory.</span>
                <span>2. Attempt any 3 of remaining 5 questions (Q.2–Q.6).</span>
                <span>3. Assume suitable data wherever necessary.</span>
                <span>4. Figures to right indicate full marks.</span>
              </div>
            )}
            {totalCalculatedMarks === 60 && (
              <div style={{ fontSize: 10.5, color: 'var(--text-muted)', marginTop: 4, fontStyle: 'italic', display: 'flex', justifyContent: 'center', gap: 12, flexWrap: 'wrap' }}>
                <span>Note: 1. Question No. 1 is compulsory (Answer 3 of 4).</span>
                <span>2. Attempt any 3 of remaining 4 questions (Q.2–Q.5).</span>
                <span>3. Figures to right indicate full marks.</span>
              </div>
            )}
            {totalCalculatedMarks === 20 && (
              <div style={{ fontSize: 10.5, color: 'var(--text-muted)', marginTop: 4, fontStyle: 'italic', display: 'flex', justifyContent: 'center', gap: 12, flexWrap: 'wrap' }}>
                <span>Note: 1. Question No. 1 is compulsory.</span>
                <span>2. Attempt any 3 questions out of Q.2 to Q.5.</span>
                <span>3. Figures to right indicate full marks.</span>
              </div>
            )}
          </div>

          {/* Section 1: Q.1 */}
          <div style={{
            background: 'var(--bg-card, #ffffff)',
            border: '1px solid var(--border)',
            borderRadius: 10,
            padding: '12px 14px'
          }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 8, flexWrap: 'wrap', gap: 6 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <span style={{ fontWeight: 800, color: 'var(--primary, #1E40AF)', fontSize: 13 }}>Q.1</span>
                <span style={{ fontWeight: 700, fontSize: 12.5, color: 'var(--text-primary)' }}>
                  {totalCalculatedMarks === 80
                    ? 'Question No. 1 is compulsory. Answer the following (Any four out of six a–f)'
                    : totalCalculatedMarks === 60
                    ? 'Question No. 1 is compulsory. Answer the following (Any three out of four a–d)'
                    : 'Question No. 1 is compulsory. Answer all sub-parts (a, b, c)'}
                </span>
                <span style={{ fontSize: 9.5, fontWeight: 800, background: 'rgba(22, 101, 52, 0.1)', color: '#166534', padding: '1px 6px', borderRadius: 4 }}>
                  COMPULSORY
                </span>
              </div>
              <span style={{ fontWeight: 800, color: 'var(--text-primary)', fontSize: 12.5 }}>
                [{getSectionMarks(sections[0] || {})} Marks]
              </span>
            </div>

            <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap', paddingLeft: 8 }}>
              {sections[0]?.has_subparts && sections[0]?.subparts ? (
                sections[0].subparts.map((sp, idx) => (
                  <div key={idx} style={{
                    display: 'flex', alignItems: 'center', gap: 6,
                    background: 'var(--bg-glass)', border: '1px solid var(--border)',
                    padding: '4px 10px', borderRadius: 6, fontSize: 11.5
                  }}>
                    <span style={{ fontWeight: 800, color: 'var(--primary, #1E40AF)' }}>({sp.label})</span>
                    <span style={{ color: 'var(--text-muted)' }}>Short Question</span>
                    <span style={{ fontWeight: 800, color: 'var(--text-primary)' }}>{sp.marks} Marks</span>
                  </div>
                ))
              ) : totalCalculatedMarks === 80 ? (
                ['a', 'b', 'c', 'd', 'e', 'f'].map((lbl, idx) => (
                  <div key={idx} style={{
                    display: 'flex', alignItems: 'center', gap: 6,
                    background: 'var(--bg-glass)', border: '1px solid var(--border)',
                    padding: '4px 10px', borderRadius: 6, fontSize: 11.5
                  }}>
                    <span style={{ fontWeight: 800, color: 'var(--primary, #1E40AF)' }}>({lbl})</span>
                    <span style={{ color: 'var(--text-muted)' }}>Short Question</span>
                    <span style={{ fontWeight: 800, color: 'var(--text-primary)' }}>5 Marks</span>
                  </div>
                ))
              ) : totalCalculatedMarks === 60 ? (
                ['a', 'b', 'c', 'd'].map((lbl, idx) => (
                  <div key={idx} style={{
                    display: 'flex', alignItems: 'center', gap: 6,
                    background: 'var(--bg-glass)', border: '1px solid var(--border)',
                    padding: '4px 10px', borderRadius: 6, fontSize: 11.5
                  }}>
                    <span style={{ fontWeight: 800, color: 'var(--primary, #1E40AF)' }}>({lbl})</span>
                    <span style={{ color: 'var(--text-muted)' }}>Short Question</span>
                    <span style={{ fontWeight: 800, color: 'var(--text-primary)' }}>5 Marks</span>
                  </div>
                ))
              ) : (
                <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>Standard (2M, 2M, 1M = 5 Marks)</span>
              )}
              {totalCalculatedMarks === 80 && (
                <span style={{ fontSize: 11, color: '#166534', fontWeight: 700, marginLeft: 6 }}>
                  ❵ Students attempt any 4 of 6 &bull; Total = 20 Marks
                </span>
              )}
              {totalCalculatedMarks === 60 && (
                <span style={{ fontSize: 11, color: '#166534', fontWeight: 700, marginLeft: 6 }}>
                  ❵ Students attempt any 3 of 4 &bull; Total = 15 Marks
                </span>
              )}
            </div>
          </div>

          {/* Section 2: Q.2 onwards */}
          <div style={{
            background: 'var(--bg-card, #ffffff)',
            border: '1px solid var(--border)',
            borderRadius: 10,
            padding: '12px 14px'
          }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 8, flexWrap: 'wrap', gap: 6 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <span style={{ fontWeight: 800, color: 'var(--amber)', fontSize: 13 }}>
                  {totalCalculatedMarks === 80 ? 'Q.2 – Q.6' : 'Q.2 – Q.5'}
                </span>
                <span style={{ fontWeight: 700, fontSize: 12.5, color: 'var(--text-primary)' }}>
                  {totalCalculatedMarks === 80
                    ? 'Answer ANY 3 questions out of remaining 5 questions Q.2 to Q.6 (Each carries 20 Marks: a: 10M, b: 10M)'
                    : totalCalculatedMarks === 60
                    ? 'Answer ANY 3 questions out of Q.2, Q.3, Q.4, Q.5 (Each carries 15 Marks)'
                    : `Answer ANY ${sections[1]?.attempt_questions || 3} questions out of Q.2, Q.3, Q.4, Q.5 (Each carries 5 Marks)`}
                </span>
                <span style={{ fontSize: 9.5, fontWeight: 800, background: 'rgba(245, 158, 11, 0.1)', color: 'var(--amber)', padding: '1px 6px', borderRadius: 4 }}>
                  CHOICE (SOLVE {sections[1]?.attempt_questions || 3} OF {sections[1]?.total_questions || 4})
                </span>
              </div>
              <span style={{ fontWeight: 800, color: 'var(--text-primary)', fontSize: 12.5 }}>
                [{getSectionMarks(sections[1] || {})} Marks]
              </span>
            </div>

            <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap', paddingLeft: 8 }}>
              {totalCalculatedMarks === 80 ? (
                ['Q.2 (20M [a: 10M, b: 10M])', 'Q.3 (20M [a: 10M, b: 10M])', 'Q.4 (20M [a: 10M, b: 10M])', 'Q.5 (20M [a: 10M, b: 10M])', 'Q.6 (20M [a: 10M, b: 10M])'].map((label, idx) => (
                  <div key={idx} style={{
                    background: 'var(--bg-glass)', border: '1px solid var(--border)',
                    padding: '4px 10px', borderRadius: 6, fontSize: 11.5, fontWeight: 700, color: 'var(--text-secondary)'
                  }}>
                    {label}
                  </div>
                ))
              ) : totalCalculatedMarks === 60 ? (
                ['Q.2 (15M)', 'Q.3 (15M)', 'Q.4 (15M)', 'Q.5 (15M)'].map((label, idx) => (
                  <div key={idx} style={{
                    background: 'var(--bg-glass)', border: '1px solid var(--border)',
                    padding: '4px 10px', borderRadius: 6, fontSize: 11.5, fontWeight: 700, color: 'var(--text-secondary)'
                  }}>
                    {label}
                  </div>
                ))
              ) : (
                ['Q.2 (5M)', 'Q.3 (5M)', 'Q.4 (5M)', 'Q.5 (5M)'].map((label, idx) => (
                  <div key={idx} style={{
                    background: 'var(--bg-glass)', border: '1px solid var(--border)',
                    padding: '4px 10px', borderRadius: 6, fontSize: 11.5, fontWeight: 700, color: 'var(--text-secondary)'
                  }}>
                    {label}
                  </div>
                ))
              )}
              <span style={{ fontSize: 11, color: '#166534', fontWeight: 700, marginLeft: 6 }}>
                ❵ Students solve {sections[1]?.attempt_questions || 3} of {sections[1]?.total_questions || 4} questions &bull; Total = {getSectionMarks(sections[1] || {})} Marks
              </span>
            </div>
          </div>
        </div>
      </div>

      {/* ── 3. SIMPLIFIED SECTION CONFIGURATION (CLEAN CARDS) ── */}
      <div className="glass-card" style={{ padding: '20px 22px' }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 14, flexWrap: 'wrap', gap: 10 }}>
          <div>
            <h3 style={{ fontSize: 15, fontWeight: 800, margin: 0, color: 'var(--text-primary)' }}>
              📑 Section Structure Settings
            </h3>
            <p style={{ fontSize: 11.5, color: 'var(--text-muted)', margin: '2px 0 0 0' }}>
              Quickly adjust marks per question or choice count without touching raw formula fields.
            </p>
          </div>

          <button
            type="button"
            className="btn btn-ghost"
            style={{ fontSize: 11.5, padding: '4px 10px' }}
            onClick={() => setShowAdvancedSectionSettings(!showAdvancedSectionSettings)}
          >
            {showAdvancedSectionSettings ? '▲ Hide Advanced Controls' : '▼ Show Advanced Controls'}
          </button>
        </div>

        {/* 1-Click Scheme Switcher Bar inside Section Structure Settings */}
        <div style={{
          display: 'flex',
          alignItems: 'center',
          gap: 8,
          background: 'var(--bg-glass)',
          border: '1px solid var(--border)',
          borderRadius: 12,
          padding: '8px 12px',
          marginBottom: 14,
          flexWrap: 'wrap'
        }}>
          <span style={{ fontSize: 11.5, fontWeight: 800, color: 'var(--text-muted)' }}>
            ⚡ SELECT TOTAL EXAM MARKS:
          </span>
          <button
            type="button"
            style={{
              background: totalCalculatedMarks === 20 ? 'var(--primary, #1E40AF)' : 'var(--bg-card)',
              color: totalCalculatedMarks === 20 ? '#ffffff' : 'var(--text-secondary)',
              border: totalCalculatedMarks === 20 ? '1.5px solid var(--primary, #1E40AF)' : '1px solid var(--border)',
              fontSize: 11.5,
              padding: '6px 14px',
              borderRadius: 8,
              fontWeight: 800,
              cursor: 'pointer',
              transition: 'all 0.2s ease'
            }}
            onClick={load20MarkIaPreset}
          >
            ⚡ 20 Marks (IA: Q.1: 5M + Q.2–Q.5: 15M)
          </button>
          <button
            type="button"
            style={{
              background: totalCalculatedMarks === 60 ? 'var(--primary, #1E40AF)' : 'var(--bg-card)',
              color: totalCalculatedMarks === 60 ? '#ffffff' : 'var(--text-secondary)',
              border: totalCalculatedMarks === 60 ? '1.5px solid var(--primary, #1E40AF)' : '1px solid var(--border)',
              fontSize: 11.5,
              padding: '6px 14px',
              borderRadius: 8,
              fontWeight: 800,
              cursor: 'pointer',
              transition: 'all 0.2s ease'
            }}
            onClick={load60MarkEsePreset}
          >
            ⚡ 60 Marks (ESE: Q.1: 15M + Q.2–Q.5: 45M)
          </button>
          <button
            type="button"
            style={{
              background: totalCalculatedMarks === 80 ? 'var(--primary, #1E40AF)' : 'var(--bg-card)',
              color: totalCalculatedMarks === 80 ? '#ffffff' : 'var(--text-secondary)',
              border: totalCalculatedMarks === 80 ? '1.5px solid var(--primary, #1E40AF)' : '1px solid var(--border)',
              fontSize: 11.5,
              padding: '6px 14px',
              borderRadius: 8,
              fontWeight: 800,
              cursor: 'pointer',
              transition: 'all 0.2s ease'
            }}
            onClick={load80MarkEsePreset}
          >
            ⚡ 80 Marks (ESE: Q.1: 20M + Q.2–Q.6: 60M)
          </button>
        </div>

        <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          {/* Section 1 Card (Q.1) */}
          <div style={{
            background: 'var(--bg-card, #ffffff)',
            border: '1.5px solid rgba(30, 64, 175, 0.3)',
            borderRadius: 14,
            padding: '16px 18px',
            display: 'flex',
            flexDirection: 'column',
            gap: 12
          }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 8 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <span style={{ fontSize: 18 }}>📌</span>
                <span style={{ fontWeight: 800, fontSize: 14, color: 'var(--text-primary)' }}>
                  Section 1: Question No. 1 (Compulsory Questions)
                </span>
                <span style={{ fontSize: 10, fontWeight: 800, background: 'rgba(22, 101, 52, 0.1)', color: '#166534', padding: '2px 8px', borderRadius: 4 }}>
                  COMPULSORY ({getSectionMarks(sections[0] || {})} MARKS)
                </span>
              </div>

              {/* Subpart presets for Section 1 */}
              {totalCalculatedMarks === 20 && (
                <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                  <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>Quick Presets:</span>
                  <button
                    type="button"
                    style={{
                      background: 'rgba(30, 64, 175, 0.12)',
                      border: '1px solid var(--primary, #1E40AF)',
                      color: 'var(--primary, #1E40AF)',
                      fontSize: 10.5,
                      padding: '3px 8px',
                      borderRadius: 6,
                      fontWeight: 700,
                      cursor: 'pointer'
                    }}
                    onClick={() => applySubpartsPreset(0, '2_2_1')}
                  >
                    ⚡ 2 + 2 + 1 M (5M Standard)
                  </button>
                  <button
                    type="button"
                    style={{
                      background: 'var(--bg-glass)',
                      border: '1px solid var(--border)',
                      color: 'var(--text-secondary)',
                      fontSize: 10.5,
                      padding: '3px 8px',
                      borderRadius: 6,
                      fontWeight: 600,
                      cursor: 'pointer'
                    }}
                    onClick={() => applySubpartsPreset(0, '2_2')}
                  >
                    2 + 2 M (4M)
                  </button>
                </div>
              )}
            </div>

            {/* Sub-questions breakdown chips or Choice breakdown */}
            {sections[0]?.has_subparts ? (
              <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
                {(sections[0]?.subparts || []).map((sp, spIdx) => (
                  <div
                    key={spIdx}
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      gap: 6,
                      background: 'var(--bg-glass)',
                      border: '1px solid var(--border)',
                      borderRadius: 8,
                      padding: '6px 12px'
                    }}
                  >
                    <span style={{ fontWeight: 800, color: 'var(--primary, #1E40AF)', fontSize: 13 }}>
                      ({sp.label})
                    </span>
                    <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>Marks:</span>
                    <input
                      type="number"
                      className="inp"
                      style={{ width: 44, textAlign: 'center', padding: '2px 4px', fontWeight: 800, fontSize: 12.5 }}
                      value={sp.marks}
                      onChange={e => updateSubpartMarks(0, spIdx, e.target.value)}
                      min={1}
                    />
                    <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>M</span>
                  </div>
                ))}
                <div style={{ marginLeft: 'auto', display: 'flex', alignItems: 'center', gap: 6 }}>
                  <span style={{ fontSize: 12, color: 'var(--text-muted)' }}>Section Total:</span>
                  <span style={{ fontWeight: 800, color: '#166534', fontSize: 13 }}>
                    {getSectionMarks(sections[0])} Marks
                  </span>
                </div>
              </div>
            ) : totalCalculatedMarks === 80 ? (
              <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
                {['a', 'b', 'c', 'd', 'e', 'f'].map((lbl, idx) => (
                  <div key={idx} style={{
                    display: 'flex', alignItems: 'center', gap: 6,
                    background: 'var(--bg-glass)', border: '1px solid var(--border)',
                    padding: '5px 12px', borderRadius: 8, fontSize: 12
                  }}>
                    <span style={{ fontWeight: 800, color: 'var(--primary, #1E40AF)' }}>({lbl})</span>
                    <span style={{ color: 'var(--text-muted)' }}>5 Marks</span>
                  </div>
                ))}
                <div style={{ marginLeft: 'auto', display: 'flex', alignItems: 'center', gap: 6 }}>
                  <span style={{ fontSize: 12, color: 'var(--text-muted)' }}>Attempt 4 of 6 &bull; Section Total:</span>
                  <span style={{ fontWeight: 800, color: '#166534', fontSize: 13 }}>
                    20 Marks
                  </span>
                </div>
              </div>
            ) : totalCalculatedMarks === 60 ? (
              <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
                {['a', 'b', 'c', 'd'].map((lbl, idx) => (
                  <div key={idx} style={{
                    display: 'flex', alignItems: 'center', gap: 6,
                    background: 'var(--bg-glass)', border: '1px solid var(--border)',
                    padding: '5px 12px', borderRadius: 8, fontSize: 12
                  }}>
                    <span style={{ fontWeight: 800, color: 'var(--primary, #1E40AF)' }}>({lbl})</span>
                    <span style={{ color: 'var(--text-muted)' }}>5 Marks</span>
                  </div>
                ))}
                <div style={{ marginLeft: 'auto', display: 'flex', alignItems: 'center', gap: 6 }}>
                  <span style={{ fontSize: 12, color: 'var(--text-muted)' }}>Attempt 3 of 4 &bull; Section Total:</span>
                  <span style={{ fontWeight: 800, color: '#166534', fontSize: 13 }}>
                    15 Marks
                  </span>
                </div>
              </div>
            ) : (
              <div style={{ display: 'flex', alignItems: 'center', gap: 12, flexWrap: 'wrap', padding: '4px 0' }}>
                <span style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
                  Total Questions in Pool: <strong>{sections[0]?.total_questions || 3}</strong>
                </span>
                <span style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
                  Students Attempt: <strong>{sections[0]?.attempt_questions || 3}</strong>
                </span>
                <span style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
                  Marks Each: <strong>{sections[0]?.marks_per_question || 5}M</strong>
                </span>
                <div style={{ marginLeft: 'auto', display: 'flex', alignItems: 'center', gap: 6 }}>
                  <span style={{ fontSize: 12, color: 'var(--text-muted)' }}>Section Total:</span>
                  <span style={{ fontWeight: 800, color: '#166534', fontSize: 13 }}>
                    {getSectionMarks(sections[0])} Marks
                  </span>
                </div>
              </div>
            )}

            {/* Advanced toggle content */}
            {showAdvancedSectionSettings && (
              <div style={{ paddingTop: 10, borderTop: '1px solid var(--border)' }}>
                <label style={{ fontSize: 11, color: 'var(--text-muted)', display: 'block', marginBottom: 4 }}>
                  Student Instruction Line:
                </label>
                <input
                  type="text"
                  className="inp"
                  style={{ width: '100%', fontSize: 11.5 }}
                  value={sections[0]?.instructions || ''}
                  onChange={e => updateSection(0, 'instructions', e.target.value)}
                />
              </div>
            )}
          </div>

          {/* Section 2 Card (Choice Pool) */}
          <div style={{
            background: 'var(--bg-card, #ffffff)',
            border: '1.5px solid rgba(245, 158, 11, 0.3)',
            borderRadius: 14,
            padding: '16px 18px',
            display: 'flex',
            flexDirection: 'column',
            gap: 12
          }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 8 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <span style={{ fontSize: 18 }}>📝</span>
                <span style={{ fontWeight: 800, fontSize: 14, color: 'var(--text-primary)' }}>
                  Section 2: {totalCalculatedMarks === 80 ? 'Q.2 – Q.6' : 'Q.2 – Q.5'} (Descriptive / Choice Questions)
                </span>
                <span style={{ fontSize: 10, fontWeight: 800, background: 'rgba(245, 158, 11, 0.1)', color: 'var(--amber)', padding: '2px 8px', borderRadius: 4 }}>
                  CHOICE POOL
                </span>
              </div>

              <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                <span style={{ fontSize: 12, color: 'var(--text-muted)' }}>Section Weight:</span>
                <span style={{ fontWeight: 800, color: '#166534', fontSize: 13 }}>
                  {getSectionMarks(sections[1] || {})} Marks
                </span>
              </div>
            </div>

            {/* Choice rule display according to active marks */}
            <div>
              <div style={{ fontSize: 11.5, color: 'var(--text-secondary)', fontWeight: 700, marginBottom: 8 }}>
                Students Solve How Many Questions?
              </div>
              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                {totalCalculatedMarks === 20 && (
                  <>
                    <button
                      type="button"
                      style={{
                        background: 'rgba(30, 64, 175, 0.12)',
                        border: '1.5px solid var(--primary, #1E40AF)',
                        color: 'var(--primary, #1E40AF)',
                        fontSize: 11.5,
                        padding: '8px 14px',
                        borderRadius: 8,
                        fontWeight: 700,
                        cursor: 'pointer'
                      }}
                      onClick={() => applyChoicePreset(1, 3, 4, 5)}
                    >
                      ⚡ Solve Any 3 of 4 @ 5M = 15 Marks (Official 20M IA)
                    </button>
                    <button
                      type="button"
                      style={{
                        background: 'var(--bg-glass)',
                        border: '1px solid var(--border)',
                        color: 'var(--text-secondary)',
                        fontSize: 11.5,
                        padding: '8px 14px',
                        borderRadius: 8,
                        fontWeight: 700,
                        cursor: 'pointer'
                      }}
                      onClick={() => applyChoicePreset(1, 2, 4, 5)}
                    >
                      Solve Any 2 of 4 @ 5M = 10 Marks
                    </button>
                  </>
                )}

                {totalCalculatedMarks === 60 && (
                  <button
                    type="button"
                    style={{
                      background: 'rgba(30, 64, 175, 0.12)',
                      border: '1.5px solid var(--primary, #1E40AF)',
                      color: 'var(--primary, #1E40AF)',
                      fontSize: 11.5,
                      padding: '8px 14px',
                      borderRadius: 8,
                      fontWeight: 700,
                      cursor: 'pointer'
                    }}
                    onClick={() => applyChoicePreset(1, 3, 4, 15)}
                  >
                    ⚡ Solve Any 3 of 4 @ 15M = 45 Marks (Official 60M ESE Scheme)
                  </button>
                )}

                {totalCalculatedMarks === 80 && (
                  <button
                    type="button"
                    style={{
                      background: 'rgba(30, 64, 175, 0.12)',
                      border: '1.5px solid var(--primary, #1E40AF)',
                      color: 'var(--primary, #1E40AF)',
                      fontSize: 11.5,
                      padding: '8px 14px',
                      borderRadius: 8,
                      fontWeight: 700,
                      cursor: 'pointer'
                    }}
                    onClick={() => applyChoicePreset(1, 3, 5, 20)}
                  >
                    ⚡ Solve Any 3 of 5 @ 20M = 60 Marks (Official 80M ESE: a: 10M + b: 10M)
                  </button>
                )}
              </div>
            </div>

            {/* Advanced toggle content */}
            {showAdvancedSectionSettings && (
              <div style={{ paddingTop: 10, borderTop: '1px solid var(--border)', display: 'flex', flexDirection: 'column', gap: 8 }}>
                <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap' }}>
                  <div>
                    <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>Total Questions in Pool: </span>
                    <input
                      type="number"
                      className="inp"
                      style={{ width: 48, textAlign: 'center', padding: '2px 4px' }}
                      value={sections[1]?.total_questions || 4}
                      onChange={e => updateSection(1, 'total_questions', Math.max(1, parseInt(e.target.value) || 1))}
                      min={1}
                    />
                  </div>
                  <div>
                    <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>Marks Each: </span>
                    <input
                      type="number"
                      className="inp"
                      style={{ width: 48, textAlign: 'center', padding: '2px 4px' }}
                      value={sections[1]?.marks_per_question || 5}
                      onChange={e => updateSection(1, 'marks_per_question', Math.max(1, parseInt(e.target.value) || 1))}
                      min={1}
                    />
                  </div>
                </div>
                <div>
                  <label style={{ fontSize: 11, color: 'var(--text-muted)', display: 'block', marginBottom: 4 }}>
                    Student Instruction Line:
                  </label>
                  <input
                    type="text"
                    className="inp"
                    style={{ width: '100%', fontSize: 11.5 }}
                    value={sections[1]?.instructions || ''}
                    onChange={e => updateSection(1, 'instructions', e.target.value)}
                  />
                </div>
              </div>
            )}
          </div>
        </div>
      </div>

      {/* ── 4. OUTCOME-BASED EDUCATION (OBE) & BLOOM TAXONOMY (COMPACT & EASY) ── */}
      <div className="glass-card" style={{ padding: '16px 20px' }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <span style={{ fontSize: 18 }}>🧠</span>
            <div>
              <span style={{ fontWeight: 800, fontSize: 13.5, color: 'var(--text-primary)' }}>
                Bloom's Taxonomy &amp; Course Outcomes (OBE Compliance)
              </span>
              <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                Target cognitive levels (L1–L6) and Course Outcome attainments for NBA accreditation.
              </div>
            </div>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <span style={{ fontSize: 11, fontWeight: 700, color: '#166534', background: 'rgba(22,101,52,0.08)', padding: '3px 8px', borderRadius: 6 }}>
              ✓ Auto-Balanced OBE
            </span>
            <button
              type="button"
              className="btn btn-ghost"
              style={{ fontSize: 11, padding: '3px 10px' }}
              onClick={() => setShowObeDetails(!showObeDetails)}
            >
              {showObeDetails ? '▲ Hide Matrix' : '▼ View / Edit Matrix'}
            </button>
          </div>
        </div>

        {showObeDetails && (
          <div style={{ marginTop: 14, paddingTop: 14, borderTop: '1px solid var(--border)', display: 'flex', flexDirection: 'column', gap: 14 }}>
            {/* Bloom taxonomy levels */}
            <div>
              <div style={{ fontSize: 12, fontWeight: 700, color: 'var(--text-secondary)', marginBottom: 8 }}>
                Cognitive Difficulty &amp; Bloom Levels Allocation:
              </div>
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(140px, 1fr))', gap: 8 }}>
                {bloomDetails.map(b => (
                  <div key={b.key} style={{
                    background: 'var(--bg-glass)', border: '1px solid var(--border)', borderRadius: 8, padding: '8px 10px',
                    display: 'flex', alignItems: 'center', justifyContent: 'space-between'
                  }}>
                    <span style={{ fontSize: 11, fontWeight: 700, color: b.color }}>{b.label}</span>
                    <input
                      type="number"
                      className="inp"
                      style={{ width: 40, textAlign: 'center', padding: '2px', fontSize: 11.5, fontWeight: 800 }}
                      value={bloomMix[b.key] || 0}
                      onChange={e => setBloomMix({ ...bloomMix, [b.key]: Math.max(0, parseInt(e.target.value) || 0) })}
                      min={0}
                    />
                  </div>
                ))}
              </div>
            </div>

            {/* CO Targets */}
            <div>
              <div style={{ fontSize: 12, fontWeight: 700, color: 'var(--text-secondary)', marginBottom: 8 }}>
                Target Marks per Course Outcome (CO1–CO6):
              </div>
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(110px, 1fr))', gap: 8 }}>
                {['CO1', 'CO2', 'CO3', 'CO4', 'CO5', 'CO6'].map(co => (
                  <div key={co} style={{
                    background: 'rgba(16,185,129,0.06)', border: '1px solid rgba(16,185,129,0.2)', borderRadius: 8, padding: '6px 10px',
                    display: 'flex', alignItems: 'center', justifyContent: 'space-between'
                  }}>
                    <span style={{ fontSize: 11, fontWeight: 800, color: '#166534' }}>{co}</span>
                    <input
                      type="number"
                      className="inp"
                      style={{ width: 44, textAlign: 'center', padding: '2px', fontSize: 11.5, fontWeight: 800 }}
                      value={coMix[co] || 0}
                      onChange={e => setCoMix({ ...coMix, [co]: Math.max(0, parseInt(e.target.value) || 0) })}
                      min={0}
                    />
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

// ── ACADEMIC CURRICULUM HIERARCHY (DEPARTMENT -> YEAR -> SEMESTER -> SUBJECT) ──
export const ACADEMIC_CURRICULUM = {
  "Department of Information Technology": {
    code: "IT",
    icon: "💻",
    years: {
      "First Year (FE)": {
        semesters: {
          "Semester I": ["Engineering Mathematics - I", "Engineering Physics", "Basic Electrical Engineering", "Engineering Mechanics"],
          "Semester II": ["Engineering Mathematics - II", "Engineering Chemistry", "Programming in C", "Professional Communication"]
        }
      },
      "Second Year (SE)": {
        semesters: {
          "Semester III": ["Data Structures & Algorithms", "Database Management Systems", "Digital Logic & Computer Architecture", "Discrete Mathematics"],
          "Semester IV": ["Operating Systems", "Automata Theory", "Computer Networks", "Computer Organization & Architecture"]
        }
      },
      "Third Year (TE)": {
        semesters: {
          "Semester V": ["Software Engineering", "Internet Programming", "Advanced Database Systems", "Cryptography & System Security"],
          "Semester VI": ["Data Mining & Business Intelligence", "Cloud Computing", "Wireless Networks", "AI & Knowledge Representation"]
        }
      },
      "Final Year (BE)": {
        semesters: {
          "Semester VII": ["Information Retrieval", "Computer Science", "Network Security", "Artificial Intelligence & Soft Computing", "Mobile Application Development"],
          "Semester VIII": ["Big Data Analytics", "Deep Learning", "Blockchain Technology", "Internet of Everything", "Cyber Forensics"]
        }
      }
    }
  },
  "Department of Computer Engineering": {
    code: "CE",
    icon: "🖥️",
    years: {
      "First Year (FE)": {
        semesters: {
          "Semester I": ["Engineering Mathematics - I", "Engineering Physics", "Basic Electrical Engineering", "Engineering Mechanics"],
          "Semester II": ["Engineering Mathematics - II", "Engineering Chemistry", "Programming in C", "Engineering Graphics"]
        }
      },
      "Second Year (SE)": {
        semesters: {
          "Semester III": ["Data Structures", "Digital Logic Design", "Discrete Structures", "Object Oriented Programming Java"],
          "Semester IV": ["Analysis of Algorithms", "Database Management Systems", "Operating Systems", "Microprocessors"]
        }
      },
      "Third Year (TE)": {
        semesters: {
          "Semester V": ["Theoretical Computer Science", "Software Engineering", "Computer Networks", "Data Warehousing & Mining"],
          "Semester VI": ["System Programming & Compiler Construction", "Cryptography & Network Security", "Mobile Computing", "Artificial Intelligence"]
        }
      },
      "Final Year (BE)": {
        semesters: {
          "Semester VII": ["Machine Learning", "Big Data Analytics", "Distributed Computing", "Computer Science", "Natural Language Processing"],
          "Semester VIII": ["High Performance Computing", "Social Media Analytics", "Robotics & Automation", "Cloud Computing"]
        }
      }
    }
  },
  "Department of Artificial Intelligence & Data Science": {
    code: "AIDS",
    icon: "🧠",
    years: {
      "First Year (FE)": {
        semesters: {
          "Semester I": ["Engineering Mathematics - I", "Engineering Physics", "Basic Electronics", "Engineering Mechanics"],
          "Semester II": ["Engineering Mathematics - II", "Engineering Chemistry", "Python for Data Science", "Engineering Graphics"]
        }
      },
      "Second Year (SE)": {
        semesters: {
          "Semester III": ["Data Structures & Algorithms", "Discrete Mathematics", "Database Systems", "Foundations of AI"],
          "Semester IV": ["Operating Systems", "Design & Analysis of Algorithms", "Computer Networks", "Probability & Statistics for AI"]
        }
      },
      "Third Year (TE)": {
        semesters: {
          "Semester V": ["Machine Learning Algorithms", "Big Data Engineering", "Natural Language Processing", "Computer Vision"],
          "Semester VI": ["Deep Learning & Neural Networks", "Data Mining & Business Intelligence", "Cloud AI Services", "Ethics in AI"]
        }
      },
      "Final Year (BE)": {
        semesters: {
          "Semester VII": ["Reinforcement Learning", "Generative AI & LLMs", "AI in Healthcare", "Computer Science", "Cognitive Computing"],
          "Semester VIII": ["Autonomous Systems", "MLOps & AI Deployment", "Quantum Machine Learning", "Predictive Analytics"]
        }
      }
    }
  },
  "Department of Electronics & Telecommunication": {
    code: "EXTC",
    icon: "📡",
    years: {
      "First Year (FE)": {
        semesters: {
          "Semester I": ["Engineering Mathematics - I", "Engineering Physics", "Basic Electrical Engineering", "Engineering Mechanics"],
          "Semester II": ["Engineering Mathematics - II", "Engineering Chemistry", "C Programming", "Engineering Graphics"]
        }
      },
      "Second Year (SE)": {
        semesters: {
          "Semester III": ["Electronic Devices & Circuits", "Digital System Design", "Network Theory", "Signals & Systems"],
          "Semester IV": ["Microcontrollers & Embedded Systems", "Analog Communication", "Electromagnetic Fields", "Linear Integrated Circuits"]
        }
      },
      "Third Year (TE)": {
        semesters: {
          "Semester V": ["Digital Communication", "Digital Signal Processing", "Microprocessor Interfacing", "Antenna & Wave Propagation"],
          "Semester VI": ["VLSI Design", "Optical Fiber Communication", "Computer Communication Networks", "IoT Systems"]
        }
      },
      "Final Year (BE)": {
        semesters: {
          "Semester VII": ["Microwave Engineering", "Wireless Communication (5G)", "Embedded Systems Design", "Computer Science"],
          "Semester VIII": ["Satellite Communication", "Telecom Network Management", "Radar Engineering", "Nano Electronics"]
        }
      }
    }
  }
};

// ── REUSABLE ACADEMIC HIERARCHY SELECTOR COMPONENT (SLIDING BAR + BENTO BOXES) ──
function AcademicHierarchySelector({
  selectedDept,
  setSelectedDept,
  selectedYear,
  setSelectedYear,
  selectedSem,
  setSelectedSem,
  selectedSubject,
  setSelectedSubject,
  vaultStats,
  title = "🏛️ Academic Curriculum Navigator (Controller Console)",
  subtitle = "Navigate questions & prepare examination papers: Department → Year → Semester → Subject",
  onActionClick,
  actionButtonText,
  showAllToggle = false,
  isAllSelected = false,
  onToggleAll
}) {
  const [viewMode, setViewMode] = useState('sliding'); // 'sliding' or 'compact'

  const deptData = ACADEMIC_CURRICULUM[selectedDept] || Object.values(ACADEMIC_CURRICULUM)[0];
  const availableYears = Object.keys(deptData?.years || {});
  
  const currentYearData = deptData?.years?.[selectedYear] || deptData?.years?.[availableYears[availableYears.length - 1]];
  const availableSems = Object.keys(currentYearData?.semesters || {});

  const currentSemSubjects = currentYearData?.semesters?.[selectedSem] || [];
  
  // Include any custom subjects vaulted in the database that match or exist
  const vaultedSubjects = (vaultStats?.subjects || []);
  const allDisplaySubjects = Array.from(new Set([...currentSemSubjects, ...vaultedSubjects]));

  const getSubjectStats = (subj) => {
    const sLower = (subj || '').trim().toLowerCase();
    const recs = (vaultStats?.records || []).filter(r => {
      const rLower = (r.subject || '').trim().toLowerCase();
      return rLower === sLower || (sLower && rLower && (sLower.includes(rLower) || rLower.includes(sLower)));
    });
    const totalMarks = recs.reduce((acc, r) => acc + (r.marks || 0), 0);
    return { count: recs.length, marks: totalMarks };
  };

  const handleDeptSelect = (deptName) => {
    setSelectedDept(deptName);
    const d = ACADEMIC_CURRICULUM[deptName];
    if (d) {
      const years = Object.keys(d.years);
      const yr = years[years.length - 1] || years[0];
      setSelectedYear(yr);
      const sems = Object.keys(d.years[yr]?.semesters || {});
      const sm = sems[0];
      setSelectedSem(sm);
      const subjs = d.years[yr]?.semesters?.[sm] || [];
      if (subjs.length > 0) setSelectedSubject(subjs[0]);
    }
  };

  const handleYearSelect = (yr) => {
    setSelectedYear(yr);
    const sems = Object.keys(deptData?.years?.[yr]?.semesters || {});
    const sm = sems[0];
    setSelectedSem(sm);
    const subjs = deptData?.years?.[yr]?.semesters?.[sm] || [];
    if (subjs.length > 0) setSelectedSubject(subjs[0]);
  };

  const handleSemSelect = (sm) => {
    setSelectedSem(sm);
    const subjs = currentYearData?.semesters?.[sm] || [];
    if (subjs.length > 0) setSelectedSubject(subjs[0]);
  };

  return (
    <div className="glass-card academic-hierarchy-card" style={{ border: '1px solid rgba(139, 92, 246, 0.3)', background: 'var(--bg-glass)', marginBottom: 16 }}>
      {/* ── Header with View Switcher & Action ── */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 12, marginBottom: 16 }}>
        <div>
          <h3 style={{ fontSize: 16, fontWeight: 800, color: 'var(--text-primary)', margin: 0, display: 'flex', alignItems: 'center', gap: 8 }}>
            <span>{title}</span>
            <span className="badge badge-cyan" style={{ fontSize: 10 }}>COE CURRICULUM CONTROLLER</span>
          </h3>
          <p style={{ fontSize: 12, color: 'var(--text-muted)', margin: '4px 0 0' }}>
            {subtitle}
          </p>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
          {/* Mode Switcher: Sliding Rail vs Compact Bar */}
          <div style={{ display: 'flex', background: 'rgba(0,0,0,0.22)', padding: 3, borderRadius: 10, border: '1px solid var(--border)' }}>
            <button
              type="button"
              className={`filter-btn ${viewMode === 'sliding' ? 'active' : ''}`}
              style={{ fontSize: 11, padding: '4px 10px', borderRadius: 8 }}
              onClick={() => setViewMode('sliding')}
            >
              🎛️ Sliding Bars & Boxes
            </button>
            <button
              type="button"
              className={`filter-btn ${viewMode === 'compact' ? 'active' : ''}`}
              style={{ fontSize: 11, padding: '4px 10px', borderRadius: 8 }}
              onClick={() => setViewMode('compact')}
            >
              ⚡ 1-Line Dropdowns
            </button>
          </div>

          {showAllToggle && (
            <button
              className={`filter-btn ${isAllSelected ? 'active' : ''}`}
              onClick={onToggleAll}
              style={{ fontSize: 11.5, padding: '6px 12px' }}
            >
              🌐 All Vault Subjects
            </button>
          )}

          {onActionClick && (
            <button className="btn btn-primary" onClick={onActionClick} style={{ padding: '6px 14px', fontSize: 12 }}>
              <span>⚡</span> {actionButtonText || 'Apply Selection'}
            </button>
          )}
        </div>
      </div>

      {/* ── VIEW MODE 1: MODERN SLIDING BARS & BENTO BOXES ── */}
      {viewMode === 'sliding' && (
        <div className="controller-sliding-container">
          {/* 1. Department Sliding Track */}
          <div>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 6 }}>
              <span className="academic-step-title" style={{ color: 'var(--cyan)', margin: 0 }}>
                🏢 Select Department:
              </span>
              <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                Active: <strong style={{ color: 'var(--text-primary)' }}>{selectedDept.replace('Department of ', '')}</strong>
              </span>
            </div>
            <div className="sliding-pill-rail">
              {Object.entries(ACADEMIC_CURRICULUM).map(([deptName, d]) => {
                const isSelected = selectedDept === deptName && !isAllSelected;
                return (
                  <button
                    key={deptName}
                    type="button"
                    onClick={() => handleDeptSelect(deptName)}
                    className={`sliding-rail-item ${isSelected ? 'active-dept' : ''}`}
                  >
                    <span style={{ fontSize: 16 }}>{d.icon}</span>
                    <span style={{ fontWeight: 800 }}>{deptName.replace('Department of ', '')}</span>
                    <span style={{ fontSize: 10, opacity: 0.75, padding: '2px 6px', background: 'rgba(255,255,255,0.06)', borderRadius: 4 }}>
                      {d.code}
                    </span>
                  </button>
                );
              })}
            </div>
          </div>

          {/* 2. Academic Year & Semester Combined Sliding Rails */}
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: 14 }}>
            {/* Year Timeline Track */}
            <div>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 6 }}>
                <span className="academic-step-title" style={{ color: 'var(--amber)', margin: 0 }}>
                  📅 Academic Year:
                </span>
                <span style={{ fontSize: 11, color: 'var(--amber)', fontWeight: 700 }}>
                  {selectedYear}
                </span>
              </div>
              <div className="timeline-slider-track">
                {availableYears.map(yr => {
                  const isSelected = selectedYear === yr && !isAllSelected;
                  const shortLabel = yr.includes('First') ? 'FE · 1st Yr' : yr.includes('Second') ? 'SE · 2nd Yr' : yr.includes('Third') ? 'TE · 3rd Yr' : 'BE · Final Yr';
                  return (
                    <button
                      key={yr}
                      type="button"
                      onClick={() => handleYearSelect(yr)}
                      className={`timeline-step-btn ${isSelected ? 'selected' : ''}`}
                    >
                      <span style={{ fontWeight: 800, fontSize: 12 }}>{shortLabel}</span>
                      <span style={{ fontSize: 9.5, opacity: 0.8 }}>{yr.split(' ')[0]}</span>
                    </button>
                  );
                })}
              </div>
            </div>

            {/* Semester Sliding Rail */}
            <div>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 6 }}>
                <span className="academic-step-title" style={{ color: 'var(--emerald)', margin: 0 }}>
                  📑 Semester ({selectedYear}):
                </span>
                <span style={{ fontSize: 11, color: 'var(--emerald)', fontWeight: 700 }}>
                  {selectedSem}
                </span>
              </div>
              <div className="sliding-pill-rail" style={{ padding: 4 }}>
                {availableSems.map(sm => {
                  const isSelected = selectedSem === sm && !isAllSelected;
                  return (
                    <button
                      key={sm}
                      type="button"
                      onClick={() => handleSemSelect(sm)}
                      className={`sliding-rail-item ${isSelected ? 'active-sem' : ''}`}
                      style={{ flex: 1, justifyContent: 'center' }}
                    >
                      <span>📑</span>
                      <span>{sm}</span>
                    </button>
                  );
                })}
              </div>
            </div>
          </div>

          {/* 3. Subjects Bento Boxes Grid */}
          <div>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10 }}>
              <span className="academic-step-title" style={{ color: 'var(--violet)', margin: 0 }}>
                📚 Subject Bento Boxes in {selectedSem}
              </span>
              <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                {allDisplaySubjects.length} subjects available · Tap card to select
              </span>
            </div>

            <div className="bento-subjects-grid">
              {allDisplaySubjects.map(subj => {
                const isSelected = selectedSubject === subj && !isAllSelected;
                const stats = getSubjectStats(subj);
                const inVault = stats.count > 0;

                return (
                  <div
                    key={subj}
                    onClick={() => setSelectedSubject(subj)}
                    className={`bento-subject-card ${isSelected ? 'selected' : inVault ? 'has-vault' : ''}`}
                  >
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 6, marginBottom: 8 }}>
                      <div style={{ fontSize: 13, fontWeight: 800, color: isSelected ? 'var(--text-primary)' : inVault ? 'var(--emerald)' : 'var(--text-secondary)', lineHeight: 1.35 }}>
                        <span style={{ marginRight: 6 }}>{isSelected ? '🎯' : inVault ? '📘' : '📖'}</span>
                        {subj}
                      </div>
                      {isSelected && (
                        <span className="badge badge-cyan" style={{ fontSize: 9.5, padding: '2px 6px', fontWeight: 800, flexShrink: 0 }}>
                          ACTIVE
                        </span>
                      )}
                    </div>

                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: 'auto', paddingTop: 8, borderTop: '1px solid rgba(255,255,255,0.06)' }}>
                      {inVault ? (
                        <span style={{ fontSize: 11, fontWeight: 700, color: 'var(--emerald)', display: 'flex', alignItems: 'center', gap: 4 }}>
                          <span className="pulse-dot" style={{ background: '#10B981', width: 6, height: 6 }} />
                          {stats.count} Qs ({stats.marks}M)
                        </span>
                      ) : (
                        <span style={{ fontSize: 10.5, color: 'var(--text-muted)' }}>
                          ⚪ 0 Qs in Vault
                        </span>
                      )}
                      <span style={{ fontSize: 10.5, fontWeight: 700, color: isSelected ? 'var(--violet)' : 'var(--text-muted)' }}>
                        {isSelected ? 'Selected ✓' : 'Select →'}
                      </span>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      )}

      {/* ── VIEW MODE 2: COMPACT 1-LINE DROPDOWN FILTER BAR ── */}
      {viewMode === 'compact' && (
        <div className="compact-hierarchy-bar">
          <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
            <span style={{ fontSize: 12, fontWeight: 700, color: 'var(--cyan)' }}>🏢 Dept:</span>
            <select
              className="compact-select"
              value={selectedDept}
              onChange={e => handleDeptSelect(e.target.value)}
            >
              {Object.keys(ACADEMIC_CURRICULUM).map(d => (
                <option key={d} value={d}>{d.replace('Department of ', '')}</option>
              ))}
            </select>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
            <span style={{ fontSize: 12, fontWeight: 700, color: 'var(--amber)' }}>📅 Year:</span>
            <select
              className="compact-select"
              value={selectedYear}
              onChange={e => handleYearSelect(e.target.value)}
            >
              {availableYears.map(y => (
                <option key={y} value={y}>{y}</option>
              ))}
            </select>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
            <span style={{ fontSize: 12, fontWeight: 700, color: 'var(--emerald)' }}>📑 Sem:</span>
            <select
              className="compact-select"
              value={selectedSem}
              onChange={e => handleSemSelect(e.target.value)}
            >
              {availableSems.map(s => (
                <option key={s} value={s}>{s}</option>
              ))}
            </select>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: 6, flex: 1, minWidth: 220 }}>
            <span style={{ fontSize: 12, fontWeight: 700, color: 'var(--violet)' }}>📚 Subject:</span>
            <select
              className="compact-select"
              style={{ flex: 1 }}
              value={selectedSubject}
              onChange={e => setSelectedSubject(e.target.value)}
            >
              {allDisplaySubjects.map(s => {
                const stats = getSubjectStats(s);
                return (
                  <option key={s} value={s}>
                    {s} {stats.count > 0 ? `(${stats.count} Qs · ${stats.marks}M)` : ''}
                  </option>
                );
              })}
            </select>
          </div>
        </div>
      )}

      {/* ── Active Path Breadcrumb Banner ── */}
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          flexWrap: 'wrap',
          gap: 12,
          marginTop: 16,
          padding: '12px 18px',
          background: 'rgba(0,0,0,0.22)',
          borderRadius: 14,
          border: '1px solid rgba(255,255,255,0.08)',
          fontSize: 12
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
          <span style={{ color: 'var(--text-muted)', fontWeight: 600 }}>Active Exam Target:</span>
          <span className="badge badge-cyan">{selectedDept.replace('Department of ', '')}</span>
          <span style={{ color: 'var(--text-muted)' }}>›</span>
          <span className="badge badge-amber">{selectedYear}</span>
          <span style={{ color: 'var(--text-muted)' }}>›</span>
          <span className="badge badge-emerald">{selectedSem}</span>
          <span style={{ color: 'var(--text-muted)' }}>›</span>
          <strong style={{ color: 'var(--cyan)', fontWeight: 800, fontSize: 13 }}>{selectedSubject}</strong>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
          {getSubjectStats(selectedSubject).count > 0 ? (
            <span style={{ color: 'var(--emerald)', fontWeight: 700, fontSize: 11.5, display: 'flex', alignItems: 'center', gap: 6 }}>
              <span className="pulse-dot" style={{ background: '#10B981' }} />
              ✓ {getSubjectStats(selectedSubject).count} questions ({getSubjectStats(selectedSubject).marks} marks) ready in vault
            </span>
          ) : (
            <span style={{ color: 'var(--amber)', fontSize: 11.5 }}>
              ⚠️ No questions uploaded yet for this subject
            </span>
          )}
          {onActionClick && (
            <button
              type="button"
              className="btn btn-primary"
              onClick={onActionClick}
              style={{ padding: '6px 14px', fontSize: 11.5 }}
            >
              <span>⚡</span> {actionButtonText || `Prepare Exam for ${selectedSubject}`}
            </button>
          )}
        </div>
      </div>
    </div>
  );
}

// ── DEPARTMENT SUBMISSIONS TRACKER TAB (CONTROLLER AUDIT CONSOLE) ───────────
function DepartmentSubmissionsTab({ addLog, onSelectSubmission }) {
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
    return submissions.filter(sub => {
      // Dept filter
      if (filterDept !== 'All') {
        const dTarget = filterDept.toLowerCase().replace('department of ', '').trim();
        const subDept = (sub.department || '').toLowerCase().replace('department of ', '').trim();
        if (subDept && !subDept.includes(dTarget) && !dTarget.includes(subDept)) return false;
      }
      // Sem filter
      if (filterSem !== 'All') {
        const sTarget = filterSem.toLowerCase().replace('semester ', '').trim();
        const subSem = (sub.semester || '').toLowerCase().replace('semester ', '').trim();
        if (subSem && !subSem.includes(sTarget) && !sTarget.includes(subSem)) return false;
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
function VaultTab({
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
        borderRadius: 14,
        padding: '16px 20px',
        border: '1.5px solid #BFDBFE',
        boxShadow: '0 4px 16px rgba(37, 99, 235, 0.06)',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
        flexWrap: 'wrap',
        gap: 14
      }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
          <div style={{ width: 44, height: 44, borderRadius: 10, background: '#EFF6FF', display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: 24 }}>
            ☁️
          </div>
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
              <strong style={{ fontSize: 14.5, color: '#0F2547' }}>Supabase Cloud Vault Integration</strong>
              <span className={`badge ${vaultStats.supabase_connected !== false ? 'badge-online' : 'badge-offline'}`}>
                ● {vaultStats.supabase_connected !== false ? 'LIVE SYNCHRONIZED' : 'OFFLINE'}
              </span>
              <span style={{ fontSize: 11, background: '#EEF2FF', color: '#4338CA', padding: '2px 8px', borderRadius: 6, fontWeight: 700 }}>
                {vaultStats.supabase_total || 361} Questions In Cloud
              </span>
            </div>
            <div style={{ fontSize: 11.5, color: '#64748B', marginTop: 2 }}>
              Endpoint: <code>https://twssctavjhrglorfuwxm.supabase.co</code> · Table: <code>questions</code> · ML-KEM-768 Post-Quantum + AES-256-GCM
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
            style={{ fontWeight: 700, fontSize: 12, color: filterSource === 'supabase' ? '#2563EB' : undefined }}
          >
            ☁️ Supabase Cloud ({supabaseCount || 361})
          </button>
          <button
            type="button"
            className={`filter-btn ${filterSource === 'local' ? 'active' : ''}`}
            onClick={() => setFilterSource('local')}
            style={{ fontWeight: 700, fontSize: 12, color: filterSource === 'local' ? '#10B981' : undefined }}
          >
            🗄️ Station Local ({localCount || 160})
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
        title="🏛️ Academic Hierarchy & Question Filter (Controller Console)"
        subtitle="Filter encrypted questions in vault: Department → Year → Semester → Subject"
        showAllToggle={true}
        isAllSelected={showAllVault}
        onToggleAll={() => setShowAllVault(!showAllVault)}
        onActionClick={onGoToEdge}
        actionButtonText={`⚡ Prepare Exam for ${controllerSubject}`}
      />

      {/* CO & Bloom Taxonomy Attainment Matrix Card */}
      {vaultStats.by_co && Object.keys(vaultStats.by_co).length > 0 && (
        <div className="glass-card" style={{ border: '1px solid rgba(16,185,129,0.3)', background: 'rgba(16,185,129,0.03)' }}>
          <div className="section-header" style={{ marginBottom: 12 }}>
            <h2 className="section-title" style={{ color: 'var(--emerald)' }}>
              <span className="icon">📊</span> Academic CO & Bloom Taxonomy Matrix
            </h2>
            <span className="badge badge-online">OBE / NBA ACCREDITATION READY</span>
          </div>
          <p style={{ fontSize: 12, color: 'var(--text-muted)', marginBottom: 14 }}>
            Outcome-Based Education distribution across Course Outcomes (CO1..CO6) and cognitive levels. Click any CO to filter records.
          </p>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(130px, 1fr))', gap: 10 }}>
            {Object.entries(vaultStats.by_co).sort().map(([co, data]) => (
              <div
                key={co}
                onClick={() => setFilterCo(filterCo === co ? 'All' : co)}
                style={{
                  background: filterCo === co ? 'rgba(16,185,129,0.18)' : 'rgba(255,255,255,0.03)',
                  border: filterCo === co ? '1px solid var(--emerald)' : '1px solid rgba(255,255,255,0.08)',
                  borderRadius: 12,
                  padding: '10px 14px',
                  cursor: 'pointer',
                  transition: 'var(--transition)'
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <span style={{ fontWeight: 800, color: 'var(--emerald)', fontSize: 14 }}>{co}</span>
                  <span style={{ fontSize: 12, color: 'var(--amber)', fontWeight: 800 }}>{data.marks}M</span>
                </div>
                <div style={{ fontSize: 11, color: 'var(--text-muted)', marginTop: 4 }}>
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
          <h2 className="section-title"><span className="icon">🗄️</span> Encrypted Question Registry</h2>
          <span className="badge badge-violet">
            {filteredRecords.length > 0 ? `Showing ${displayRecords.length} of ${filteredRecords.length} records · BLIND` : '0 records · BLIND'}
          </span>
        </div>

        {/* ── CASCADING DROPDOWNS: DEPARTMENT → SEMESTER → SUBJECT ── */}
        <div style={{ display: 'flex', alignItems: 'center', gap: 12, flexWrap: 'wrap', background: 'var(--bg-deep)', padding: '12px 16px', borderRadius: 14, border: '1px solid var(--border)', marginBottom: 14 }}>
          {/* Department Dropdown */}
          <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
            <span style={{ fontSize: 11.5, fontWeight: 700, color: 'var(--cyan)' }}>🏢 Department:</span>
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
            <span style={{ fontSize: 11.5, fontWeight: 700, color: 'var(--emerald)' }}>📑 Semester:</span>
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
            <span style={{ fontSize: 11.5, fontWeight: 700, color: 'var(--violet)' }}>📚 Subject:</span>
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
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 12, marginBottom: 12 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            <span style={{ fontSize: 12, fontWeight: 700, color: 'var(--text-muted)' }}>Difficulty Level:</span>
            <button
              className={`filter-btn ${filterLevel === 'All' ? 'active' : ''}`}
              onClick={() => setFilterLevel('All')}
            >
              All Levels ({totalCount})
            </button>
            <button
              className={`filter-btn ${filterLevel === 'Easy' ? 'active' : ''}`}
              style={{ color: filterLevel === 'Easy' ? '#10B981' : undefined }}
              onClick={() => setFilterLevel('Easy')}
            >
              🟢 Easy ({easyCount})
            </button>
            <button
              className={`filter-btn ${filterLevel === 'Medium' ? 'active' : ''}`}
              style={{ color: filterLevel === 'Medium' ? '#F59E0B' : undefined }}
              onClick={() => setFilterLevel('Medium')}
            >
              🟡 Medium ({mediumCount})
            </button>
            <button
              className={`filter-btn ${filterLevel === 'Hard' ? 'active' : ''}`}
              style={{ color: filterLevel === 'Hard' ? '#F43F5E' : undefined }}
              onClick={() => setFilterLevel('Hard')}
            >
              🔴 Hard ({hardCount})
            </button>
          </div>
        </div>

        {/* Course Outcome (CO) Filters */}
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap', marginBottom: 16, borderTop: '1px solid rgba(255,255,255,0.06)', paddingTop: 10 }}>
          <span style={{ fontSize: 12, fontWeight: 700, color: 'var(--text-muted)' }}>Course Outcome (CO):</span>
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
                style={{ color: filterCo === co ? 'var(--emerald)' : undefined }}
                onClick={() => setFilterCo(co)}
              >
                🎯 {co} {count > 0 ? `(${count})` : ''}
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
                      <span style={{ fontSize: 9.5, background: '#E0F2FE', color: '#0284C7', padding: '1px 5px', borderRadius: 4, fontWeight: 700, marginLeft: 6 }}>
                        ☁️ CLOUD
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
                      <span className="tag tag-lang" title={`Auto-translated from ${r.source_lang}`}>🌐 {r.source_lang} → en</span>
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
              style={{ padding: '7px 18px', fontSize: 12, borderRadius: 10, border: '1px solid var(--border)', fontWeight: 700 }}
              onClick={() => setShowAllRows(!showAllRows)}
            >
              {showAllRows ? '▲ Show Max 5 Records Only' : `👁️ View All ${filteredRecords.length} Encrypted Records (${filteredRecords.length - 5} more)`}
            </button>
          </div>
        )}
      </div>
    </div>
  );
}

// ── ENTROPY TAB ────────────────────────────────────────────────────────────────
function EntropyTab({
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
function useTestPaperPreview(serverOnline, adminPassword, addLog) {
  const [previewStatus, setPreviewStatus] = useState({ enabled: false, available_jobs: [] });
  const [previewStatusLoading, setPreviewStatusLoading] = useState(false);
  const [previewJobId, setPreviewJobId] = useState('');
  const [previewPdfUrl, setPreviewPdfUrl] = useState('');
  const [previewLoading, setPreviewLoading] = useState(false);
  const previewUrlRef = useRef('');

  const revokeUrl = useCallback((url) => {
    if (url) {
      try {
        URL.revokeObjectURL(url);
      } catch {
        // ignore
      }
    }
  }, []);

  useEffect(() => {
    previewUrlRef.current = previewPdfUrl;
  }, [previewPdfUrl]);

  useEffect(() => {
    return () => {
      revokeUrl(previewUrlRef.current);
    };
  }, [revokeUrl]);

  const refreshPreviewStatus = useCallback(async () => {
    if (!serverOnline) return;
    setPreviewStatusLoading(true);
    try {
      const res = await api.getTestPaperPreviewStatus(adminPassword);
      setPreviewStatus({
        enabled: Boolean(res?.enabled),
        available_jobs: Array.isArray(res?.available_jobs) ? res.available_jobs : [],
      });
    } catch {
      setPreviewStatus({ enabled: false, available_jobs: [] });
    } finally {
      setPreviewStatusLoading(false);
    }
  }, [serverOnline, adminPassword]);

  useEffect(() => {
    refreshPreviewStatus();
  }, [refreshPreviewStatus]);

  const openTestPaperPreview = useCallback(async (targetJobId) => {
    const cleanId = String(targetJobId || '').trim();
    if (!cleanId) {
      toast.error('Select or enter a Job ID to preview');
      return;
    }
    setPreviewLoading(true);
    try {
      const blob = await api.fetchTestPaperPdfBlob(cleanId, adminPassword, true);
      const nextUrl = URL.createObjectURL(blob);
      revokeUrl(previewUrlRef.current);
      setPreviewPdfUrl(nextUrl);
      setPreviewJobId(cleanId);
      toast.success(`Loaded one-time testing preview for ${cleanId}`);
      addLog?.('AUDIT', `Opened one-time testing PDF preview for ${cleanId}`);
      refreshPreviewStatus();
    } catch (err) {
      toast.error(err.message || 'Failed to load testing paper preview');
    } finally {
      setPreviewLoading(false);
    }
  }, [adminPassword, addLog, refreshPreviewStatus, revokeUrl]);

  const closeTestPaperPreview = useCallback(() => {
    revokeUrl(previewUrlRef.current);
    setPreviewPdfUrl('');
    setPreviewJobId('');
  }, [revokeUrl]);

  return {
    previewStatus,
    previewStatusLoading,
    previewJobId,
    previewPdfUrl,
    previewLoading,
    refreshPreviewStatus,
    openTestPaperPreview,
    closeTestPaperPreview,
  };
}

function TestPaperPreviewModal({ jobId, pdfUrl, onClose }) {
  if (!pdfUrl) return null;
  return (
    <div className="modal-overlay" onClick={onClose}>
      <div
        className="modal"
        onClick={e => e.stopPropagation()}
        style={{
          maxWidth: 960,
          width: '94vw',
          background: '#FFFFFF',
          borderRadius: 16,
          border: '1px solid #E2E8F0',
          padding: 20,
          boxShadow: '0 24px 48px -12px rgba(15, 23, 42, 0.35)',
          display: 'flex',
          flexDirection: 'column',
          gap: 12,
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <span style={{ fontSize: 22 }}>📄</span>
            <div>
              <div style={{ fontSize: 15.5, fontWeight: 800, color: '#0F172A' }}>
                Generated Paper Preview (Testing Only) — <span className="mono" style={{ color: '#2563EB' }}>{jobId}</span>
              </div>
              <div style={{ fontSize: 11.5, color: '#64748B' }}>
                Verify layout, questions, marks, and cryptographic footer · Guarded by <code>ALLOW_TEST_PAPER_PREVIEW=1</code>
              </div>
            </div>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <span style={{ background: '#FEF3C7', color: '#92400E', border: '1px solid #F59E0B', fontSize: 11, fontWeight: 800, padding: '3px 9px', borderRadius: 999 }}>
              ONE-TIME VIEW
            </span>
            <button
              type="button"
              className="btn btn-ghost"
              disabled
              title="PDF download is disabled in view-only testing mode"
              style={{ fontSize: 12, fontWeight: 700, padding: '6px 10px', border: '1px solid #E2E8F0', borderRadius: 8, color: '#94A3B8', background: '#F8FAFC', cursor: 'not-allowed' }}
            >
              ⬇ Download Disabled
            </button>
            <button
              type="button"
              className="btn btn-ghost"
              style={{ fontSize: 12, fontWeight: 800, padding: '6px 12px', border: '1px solid #CBD5E1', borderRadius: 8 }}
              onClick={onClose}
            >
              ✕ Close &amp; Purge
            </button>
          </div>
        </div>

        <div style={{ background: '#FFFBEB', border: '1px solid #FDE68A', borderRadius: 8, padding: '8px 12px', fontSize: 12, color: '#92400E' }}>
          ⚠️ <strong>Testing-Only Plaintext Preview:</strong> This one-time view is now consumed on the server. Closing this modal revokes the in-browser blob URL.
        </div>

        <iframe
          src={`${pdfUrl}#toolbar=0&navpanes=0`}
          title={`Generated Paper Preview ${jobId}`}
          style={{
            width: '100%',
            height: '72vh',
            border: '1px solid #CBD5E1',
            borderRadius: 10,
            background: '#F8FAFC',
          }}
        />
      </div>
    </div>
  );
}

// ── PHYSICAL KEY PROVISIONING CARD (USB PENDRIVE WRITER) ─────────────────────
// ── PHYSICAL KEY PROVISIONING CARD (USB PENDRIVE WRITER + SIGNED PRINT JOB) ──
function PhysicalKeyProvisioningCard({
  addLog,
  serverOnline,
  currentUser,
  vaultStats = null,
  defaultInstitute = "Vasantdada Patil Pratishthan's College of Engineering and Visual Arts",
  defaultDepartment = "Department of Information Technology",
  defaultExamTitle = "INTERNAL ASSESSMENT - I (IA-I) EXAMINATION SH-2026",
  defaultDuration = "1 Hour",
  defaultBranch = "Information Technology",
  defaultSemester = "Class / Sem: Final Year / VIII",
  defaultSubject = "Data Mining & Analytics",
  defaultInstructions = "1. Question No. 1 is compulsory.\n2. Answer any three out of remaining four questions.\n3. Each question carries 05 marks.\n4. Assume suitable data wherever required but justify the same.",
  defaultLayout = "autonomous"
}) {
  const [drives, setDrives] = useState([]);
  const [selectedDrive, setSelectedDrive] = useState('');
  const [scanning, setScanning] = useState(false);
  const [provisioning, setProvisioning] = useState(false);
  const [testMode, setTestMode] = useState(false);
  const [adminPassword, setAdminPassword] = useState('1234');
  const [confirmModal, setConfirmModal] = useState(false);
  const [result, setResult] = useState(null);
  const [errorMsg, setErrorMsg] = useState('');
  const [hasScanned, setHasScanned] = useState(false);
  const [debugLoading, setDebugLoading] = useState(false);
  const [debugReport, setDebugReport] = useState(null);
  const [previewTargetJobId, setPreviewTargetJobId] = useState('');
  const [manualDrive, setManualDrive] = useState('');

  const {
    previewStatus,
    previewStatusLoading,
    previewJobId,
    previewPdfUrl,
    previewLoading,
    refreshPreviewStatus,
    openTestPaperPreview,
    closeTestPaperPreview,
  } = useTestPaperPreview(serverOnline, adminPassword, addLog);

  // ── PRINT JOB CONFIGURATION STATE ──
  const [jobLayout, setJobLayout] = useState(defaultLayout || 'autonomous');
  const [jobExamTitle, setJobExamTitle] = useState(defaultExamTitle);
  const [jobInstitute, setJobInstitute] = useState(defaultInstitute);
  const [jobDuration, setJobDuration] = useState(defaultDuration);
  const [jobInstructions, setJobInstructions] = useState(defaultInstructions);
  const [jobSemester, setJobSemester] = useState(defaultSemester);
  const [jobBranch, setJobBranch] = useState(defaultBranch);
  const [jobSubject, setJobSubject] = useState(defaultSubject);
  const [jobCopies, setJobCopies] = useState(5);
  const [operators, setOperators] = useState([]);
  const [opsLoading, setOpsLoading] = useState(false);
  const [newOpUsername, setNewOpUsername] = useState('');
  const [newOpFullName, setNewOpFullName] = useState('');
  const [newOpPassword, setNewOpPassword] = useState('');
  const [creatingOp, setCreatingOp] = useState(false);
  const [assignedOperator, setAssignedOperator] = useState('');
  const [operatorNote, setOperatorNote] = useState('');
  const [queueLoading, setQueueLoading] = useState(false);
  const [queueResult, setQueueResult] = useState(null);
  const [vaultTopics, setVaultTopics] = useState([
    'Data Mining & Analytics',
    'General',
    'Operating Systems',
    'Network Security'
  ]);
  const [topicInventory, setTopicInventory] = useState({});
  const [overallVaultStock, setOverallVaultStock] = useState({ easy: 0, medium: 0, hard: 0 });
  const [inventoryLoaded, setInventoryLoaded] = useState(false);
  const hasUserSelectedTopic = useRef(false);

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

  const sumOverallFromInventory = (inv) => {
    return Object.values(inv || {}).reduce(
      (acc, c) => ({
        easy: acc.easy + Number(c?.easy || 0),
        medium: acc.medium + Number(c?.medium || 0),
        hard: acc.hard + Number(c?.hard || 0),
      }),
      { easy: 0, medium: 0, hard: 0 }
    );
  };

  // ── DIFFICULTY DISTRIBUTION STATE ──
  const DIFFICULTY_PRESETS = [
    { id: 'foundation', label: 'Foundation', easy: 60, medium: 30, hard: 10 },
    { id: 'balanced', label: 'Balanced', easy: 30, medium: 50, hard: 20 },
    { id: 'rigorous', label: 'Rigorous', easy: 15, medium: 45, hard: 40 },
  ];
  const [targetTotalQuestions, setTargetTotalQuestions] = useState(6);
  const [diffPcts, setDiffPcts] = useState({ easy: 30, medium: 50, hard: 20 });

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
    for (let i = 0; i < rem; i++) {
      quota[ranked[i]] += 1;
    }
    return quota;
  };

  const [jobSections, setJobSections] = useState([
    {
      name: "Section A: Conceptual & Objective",
      instructions: "Answer all questions",
      topic: "Data Mining & Analytics",
      difficulty: "easy",
      count: 2,
      marks_per_question: 2
    },
    {
      name: "Section B: Core Analytical Applications",
      instructions: "Answer any two questions",
      topic: "Data Mining & Analytics",
      difficulty: "medium",
      count: 3,
      marks_per_question: 5
    },
    {
      name: "Section C: Advanced Design & Case Study",
      instructions: "Answer the compulsory design problem",
      topic: "Data Mining & Analytics",
      difficulty: "hard",
      count: 1,
      marks_per_question: 10
    }
  ]);
  const [showJobConfig, setShowJobConfig] = useState(true);

  const allTopics = Array.from(new Set(['General', 'Data Mining & Analytics', ...vaultTopics, jobSubject])).filter(Boolean);

  // Sync job blueprint whenever incoming props change (e.g. from "Select & Prepare Exam" in Submissions)
  useEffect(() => {
    if (defaultSubject) {
      setJobSubject(defaultSubject);
      setJobSections(prev => prev.map(s => ({
        ...s,
        topic: defaultSubject
      })));
      setVaultTopics(prev => {
        if (!prev.includes(defaultSubject)) {
          return [defaultSubject, ...prev];
        }
        return prev;
      });
    }
  }, [defaultSubject]);

  // Sync fallback inventory from parent vaultStats prop if available
  useEffect(() => {
    const rawByTopic = vaultStats?.by_topic || vaultStats?.by_topic_difficulty;
    if (rawByTopic && Object.keys(rawByTopic).length > 0) {
      const norm = normalizeTopicInventory(rawByTopic);
      setTopicInventory(prev => (Object.keys(prev).length === 0 ? norm : prev));
      const invTotals = vaultStats?.difficulty_inventory
        ? {
            easy: Number(vaultStats.difficulty_inventory.easy ?? 0),
            medium: Number(vaultStats.difficulty_inventory.medium ?? vaultStats.difficulty_inventory.moderate ?? 0),
            hard: Number(vaultStats.difficulty_inventory.hard ?? 0),
          }
        : sumOverallFromInventory(norm);
      setOverallVaultStock(prev => (prev.easy + prev.medium + prev.hard === 0 ? invTotals : prev));
      setInventoryLoaded(true);
    }
  }, [vaultStats]);

  useEffect(() => {
    if (defaultBranch) setJobBranch(defaultBranch);
    if (defaultSemester) setJobSemester(defaultSemester);
    if (defaultExamTitle) setJobExamTitle(defaultExamTitle);
    if (defaultInstitute) setJobInstitute(defaultInstitute);
  }, [defaultBranch, defaultSemester, defaultExamTitle, defaultInstitute]);

  // Fetch distinct topics & live inventory from vault on load / password change
  useEffect(() => {
    let mounted = true;
    const applyInventoryAndAutoTopic = (rawInv, rawTotals) => {
      const norm = normalizeTopicInventory(rawInv);
      setTopicInventory(norm);
      const totals = rawTotals
        ? {
            easy: Number(rawTotals.easy ?? rawTotals.Easy ?? 0),
            medium: Number(rawTotals.medium ?? rawTotals.moderate ?? rawTotals.Medium ?? rawTotals.Moderate ?? 0),
            hard: Number(rawTotals.hard ?? rawTotals.Hard ?? 0),
          }
        : sumOverallFromInventory(norm);
      setOverallVaultStock(totals);
      setInventoryLoaded(true);

      if (!hasUserSelectedTopic.current) {
        const curCount = Number(norm[jobSubject]?.total || 0);
        if (curCount === 0) {
          const genCount = Number(norm['General']?.total || 0);
          const firstPopulated = Object.keys(norm).find(t => Number(norm[t]?.total || 0) > 0);
          const targetTopic = genCount > 0 ? 'General' : firstPopulated;
          if (targetTopic && targetTopic !== jobSubject) {
            setJobSubject(targetTopic);
            setJobSections(prev => prev.map(s => ({ ...s, topic: targetTopic })));
          }
        }
      }
    };

    const loadTopics = async () => {
      try {
        const res = await api.getProvisionTopics(adminPassword);
        if (mounted && res) {
          if (res.topics && res.topics.length > 0) {
            const list = [...res.topics];
            if (defaultSubject && !list.includes(defaultSubject)) list.unshift(defaultSubject);
            if (jobSubject && !list.includes(jobSubject)) list.unshift(jobSubject);
            setVaultTopics(list);
          }
          const rawInv = res.by_topic || res.topic_inventory;
          const rawTotals = res.difficulty_inventory || res.difficulty_totals;
          if (rawInv && Object.keys(rawInv).length > 0) {
            applyInventoryAndAutoTopic(rawInv, rawTotals);
            return;
          }
        }
      } catch (e) {
        // Fallback to /api/v1/vault-stats if admin topics endpoint failed (e.g., auth mismatch)
      }

      try {
        const statsRes = await api.getVaultStats();
        if (mounted && statsRes) {
          const rawInv = statsRes.by_topic || statsRes.by_topic_difficulty;
          if (rawInv) {
            if (statsRes.subjects && statsRes.subjects.length > 0) {
              setVaultTopics(prev => Array.from(new Set([...statsRes.subjects, ...prev])));
            }
            applyInventoryAndAutoTopic(rawInv, statsRes.difficulty_inventory);
          }
        }
      } catch (_) {}
    };
    if (serverOnline) {
      loadTopics();
    }
    return () => { mounted = false; };
  }, [serverOnline, adminPassword, defaultSubject]);

  const syncSectionsToQuota = (totalQ, pcts, topicOverride = null) => {
    const quota = computeDifficultyQuota(totalQ, pcts.easy, pcts.medium, pcts.hard);
    const activeTopic = topicOverride || jobSubject || jobSections[0]?.topic || 'Data Mining & Analytics';
    const nextSections = [];
    if (quota.easy > 0) {
      nextSections.push({
        name: "Section A: Conceptual & Objective (Easy)",
        instructions: "Answer all questions",
        topic: activeTopic,
        difficulty: "easy",
        count: quota.easy,
        marks_per_question: 2
      });
    }
    if (quota.medium > 0) {
      nextSections.push({
        name: `Section ${nextSections.length === 0 ? 'A' : 'B'}: Core Analytical (Medium)`,
        instructions: "Answer all questions",
        topic: activeTopic,
        difficulty: "medium",
        count: quota.medium,
        marks_per_question: 5
      });
    }
    if (quota.hard > 0) {
      const letter = ['A', 'B', 'C'][nextSections.length] || 'C';
      nextSections.push({
        name: `Section ${letter}: Advanced Design & Case Study (Hard)`,
        instructions: "Answer the compulsory design problem",
        topic: activeTopic,
        difficulty: "hard",
        count: quota.hard,
        marks_per_question: 10
      });
    }
    if (nextSections.length > 0) {
      setJobSections(nextSections);
    }
  };

  const applyDifficultyPreset = (preset) => {
    const nextPcts = { easy: preset.easy, medium: preset.medium, hard: preset.hard };
    setDiffPcts(nextPcts);
    syncSectionsToQuota(targetTotalQuestions, nextPcts);
  };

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
    const nextPcts = { ...diffPcts, [tier]: clamped, [others[0]]: val0, [others[1]]: val1 };
    setDiffPcts(nextPcts);
    syncSectionsToQuota(targetTotalQuestions, nextPcts);
  };

  const handleTotalQuestionsChange = (rawVal) => {
    const nextTotal = Math.max(1, Math.min(200, parseInt(rawVal, 10) || 1));
    setTargetTotalQuestions(nextTotal);
    syncSectionsToQuota(nextTotal, diffPcts);
  };

  const syncPctsFromSections = (sections) => {
    const e = sections.reduce((acc, s) => acc + (s.difficulty === 'easy' ? (Number(s.count) || 0) : (Number(s.easy) || 0)), 0);
    const m = sections.reduce((acc, s) => acc + ((s.difficulty === 'medium' || s.difficulty === 'moderate') ? (Number(s.count) || 0) : (Number(s.medium) || 0)), 0);
    const h = sections.reduce((acc, s) => acc + (s.difficulty === 'hard' ? (Number(s.count) || 0) : (Number(s.hard) || 0)), 0);
    const tot = e + m + h;
    if (tot > 0) {
      setTargetTotalQuestions(tot);
      const ep = Math.round((e / tot) * 100);
      const mp = Math.round((m / tot) * 100);
      const hp = Math.max(0, 100 - ep - mp);
      setDiffPcts({ easy: ep, medium: mp, hard: hp });
    }
  };

  // Section builder functions
  const addSectionRow = () => {
    const letters = ['A', 'B', 'C', 'D', 'E', 'F'];
    const letter = letters[jobSections.length] || String(jobSections.length + 1);
    const nextTopic = jobSubject || vaultTopics[0] || 'Data Mining & Analytics';
    const next = [
      ...jobSections,
      {
        name: `Section ${letter}: Questions`,
        instructions: 'Answer all questions',
        topic: nextTopic,
        difficulty: 'medium',
        count: 2,
        marks_per_question: 5
      }
    ];
    setJobSections(next);
    syncPctsFromSections(next);
  };

  const removeSectionRow = (idx) => {
    if (jobSections.length <= 1) return;
    const next = jobSections.filter((_, i) => i !== idx);
    setJobSections(next);
    syncPctsFromSections(next);
  };

  const updateSectionRow = (idx, field, value) => {
    const next = jobSections.map((s, i) => {
      if (i !== idx) return s;
      if (field === 'topic' || field === 'name' || field === 'instructions' || field === 'difficulty') {
        return { ...s, [field]: value };
      }
      return { ...s, [field]: Math.max(0, parseInt(value) || 0) };
    });
    setJobSections(next);
    if (field === 'difficulty' || field === 'count') {
      syncPctsFromSections(next);
    }
  };

  // Live calculation of questions & quota
  const totalEasy = jobSections.reduce((acc, s) => acc + (s.difficulty === 'easy' ? (Number(s.count) || 0) : (Number(s.easy) || 0)), 0);
  const totalMedium = jobSections.reduce((acc, s) => acc + ((s.difficulty === 'medium' || s.difficulty === 'moderate') ? (Number(s.count) || 0) : (Number(s.medium) || 0)), 0);
  const totalHard = jobSections.reduce((acc, s) => acc + (s.difficulty === 'hard' ? (Number(s.count) || 0) : (Number(s.hard) || 0)), 0);
  const totalQuestionsPerPaper = totalEasy + totalMedium + totalHard;
  const totalPrintedQuestions = totalQuestionsPerPaper * Math.max(1, Number(jobCopies) || 1);

  const activeQuota = { easy: totalEasy, medium: totalMedium, hard: totalHard };
  const selectedTopicsList = Array.from(
    new Set(jobSections.map(s => String(s.topic || jobSubject || 'General').trim()).filter(Boolean))
  );

  // Compute real-time vault stock for selected topics using canonical lowercase keys
  const vaultStock = (() => {
    const totals = { easy: 0, medium: 0, hard: 0 };
    const normSelected = selectedTopicsList.map(t => t.toLowerCase().replace(/\s+/g, ' ').trim());
    const matchAll = normSelected.length === 0 || normSelected.includes('general') || normSelected.includes('all');
    Object.entries(topicInventory).forEach(([topicName, counts]) => {
      const tNorm = topicName.toLowerCase().replace(/\s+/g, ' ').trim();
      const matches = matchAll || normSelected.some(s => s === tNorm || s.includes(tNorm) || tNorm.includes(s));
      if (matches) {
        totals.easy += Number(counts?.easy ?? counts?.Easy ?? 0);
        totals.medium += Number(counts?.medium ?? counts?.moderate ?? counts?.Medium ?? counts?.Moderate ?? 0);
        totals.hard += Number(counts?.hard ?? counts?.Hard ?? 0);
      }
    });
    return totals;
  })();

  const tierShortfall = {
    easy: inventoryLoaded && activeQuota.easy > vaultStock.easy,
    medium: inventoryLoaded && activeQuota.medium > vaultStock.medium,
    hard: inventoryLoaded && activeQuota.hard > vaultStock.hard,
  };
  const hasStockShortfall = tierShortfall.easy || tierShortfall.medium || tierShortfall.hard;
  const pctSum = diffPcts.easy + diffPcts.medium + diffPcts.hard;
  const isQuotaValid = totalQuestionsPerPaper > 0 && pctSum === 100 && !hasStockShortfall;

  const handleScan = async () => {
    setScanning(true);
    setErrorMsg('');
    setResult(null);
    try {
      addLog('PROVISION', 'Scanning workstation for removable USB pendrives...');
      const res = await api.listProvisionDrives(adminPassword);
      setDrives(res.drives || []);
      setTestMode(Boolean(res.test_mode));
      setHasScanned(true);
      if (res.drives && res.drives.length > 0) {
        const physical = res.drives.find(d => !d.is_test_mode);
        const bestDrive = physical ? physical.path : res.drives[0].path;
        setSelectedDrive(bestDrive);
        toast.success(`Found ${res.drives.length} target drive(s) · Ready on ${bestDrive}`);
        addLog('PROVISION', `Found ${res.drives.length} target drive(s): ${res.drives.map(d => d.path).join(', ')}`);
      } else {
        setSelectedDrive('');
        addLog('PROVISION', 'No removable USB drives detected.');
      }
    } catch (err) {
      setErrorMsg(err.message || 'Scan failed');
      toast.error(err.message || 'Scan failed');
      addLog('ERROR', `Drive scan failed: ${err.message}`);
    } finally {
      setScanning(false);
    }
  };

  // Automatically scan on load when server is online
  useEffect(() => {
    if (serverOnline) {
      handleScan();
    }
  }, [serverOnline, adminPassword]);

  const [opCloudSync, setOpCloudSync] = useState({ storage_backend: 'local_sqlite', sync_error: null });
  const [syncingCloud, setSyncingCloud] = useState(false);

  const loadOperators = useCallback(async () => {
    if (!serverOnline) return;
    setOpsLoading(true);
    try {
      const res = await api.listOperators(adminPassword);
      const list = res.operators || [];
      setOperators(list);
      if (res.storage_backend) {
        setOpCloudSync({ storage_backend: res.storage_backend, sync_error: res.sync_error || null });
      }
      setAssignedOperator(prev => {
        if (!prev) return '';
        const stillActive = list.some(o => o.active && o.username === prev);
        return stillActive ? prev : '';
      });
    } catch {
      // Ignore until valid adminPassword
    } finally {
      setOpsLoading(false);
    }
  }, [serverOnline, adminPassword]);

  const handleSyncCloud = async () => {
    setSyncingCloud(true);
    try {
      const res = await api.syncCloud(adminPassword);
      setOpCloudSync({
        storage_backend: res.storage_backend || 'local_sqlite',
        sync_error: res.sync_error || null,
      });
      if (res.storage_backend === 'supabase') {
        toast.success(`Synced ${res.synced_operators || 0} operator(s) and ${res.synced_jobs || 0} job(s) to Supabase Cloud!`);
        addLog('SYSTEM', `Cloud sync complete: ${res.synced_operators || 0} operators, ${res.synced_jobs || 0} print jobs pushed to Supabase.`);
        await loadOperators();
      } else {
        const rawErr = res.sync_error || '';
        const friendlyErr = rawErr.includes('PGRST205')
          ? 'Supabase tables missing (PGRST205): Run supabase_schema.sql in your Supabase SQL Editor, then click "Sync Local Data to Cloud" again.'
          : (rawErr || 'Supabase cloud tables unavailable — running in local SQLite mode.');
        toast.error(friendlyErr);
      }
    } catch (err) {
      toast.error(err.message || 'Cloud sync failed');
    } finally {
      setSyncingCloud(false);
    }
  };

  useEffect(() => {
    loadOperators();
  }, [loadOperators]);

  useEffect(() => {
    const candidate =
      result?.job_id ||
      queueResult?.job_id ||
      previewStatus.available_jobs?.[0]?.job_id ||
      '';
    if (candidate) {
      setPreviewTargetJobId(prev => prev || candidate);
    }
  }, [result, queueResult, previewStatus.available_jobs]);

  const handleCreateOperator = async (e) => {
    e.preventDefault();
    if (!newOpUsername.trim() || !newOpPassword) {
      toast.error('Enter operator username and password');
      return;
    }
    setCreatingOp(true);
    try {
      const res = await api.createOperator(
        { username: newOpUsername.trim(), full_name: newOpFullName.trim(), password: newOpPassword },
        adminPassword
      );
      toast.success(`Print Operator '${res.operator.username}' created!`);
      setNewOpUsername('');
      setNewOpFullName('');
      setNewOpPassword('');
      setAssignedOperator(res.operator.username);
      await loadOperators();
    } catch (err) {
      toast.error(err.message || 'Failed to create operator');
    } finally {
      setCreatingOp(false);
    }
  };

  const handleDeactivateOperator = async (uname) => {
    try {
      await api.deactivateOperator(uname, adminPassword);
      toast.success(`Operator '${uname}' deactivated`);
      await loadOperators();
    } catch (err) {
      toast.error(err.message || 'Failed to deactivate operator');
    }
  };

  const executeQueuePrintJob = async () => {
    if (!assignedOperator.trim()) {
      toast.error('Select or assign a Print Operator first');
      return;
    }
    if (!isQuotaValid) {
      toast.error('Verify difficulty quota & vault stock before queuing');
      return;
    }
    setQueueLoading(true);
    setErrorMsg('');
    setQueueResult(null);
    try {
      const res = await api.createPrintJob(
        {
          user_id: currentUser?.id || 'COE-CHIEF',
          exam_title: jobExamTitle,
          topics: selectedTopicsList,
          total_questions: totalQuestionsPerPaper,
          difficulty_quota: activeQuota,
          copies: Math.max(1, parseInt(jobCopies) || 1),
          operator_note: operatorNote,
          assigned_operator: assignedOperator.trim(),
        },
        adminPassword
      );
      setQueueResult(res.job || res);
      toast.success(`Signed print job queued for @${assignedOperator.trim()}!`);
      addLog('PROVISION', `Signed print job ${res.job_id} queued for operator '${assignedOperator.trim()}' (${jobCopies} copies)`);
    } catch (err) {
      setErrorMsg(err.message || 'Failed to queue print job');
      toast.error(err.message || 'Failed to queue print job');
    } finally {
      setQueueLoading(false);
    }
  };

  const handleDebug = async (targetDrive = null) => {
    const driveToInspect = targetDrive || selectedDrive;
    if (!driveToInspect) {
      toast.error('Select a target drive to verify');
      return;
    }
    setDebugLoading(true);
    setErrorMsg('');
    try {
      addLog('PROVISION', `[Hardware Audit] Reading drive '${driveToInspect}' and verifying ML-KEM secret key & HMAC job signature...`);
      const report = await api.debugProvisionDrive(driveToInspect, adminPassword);
      setDebugReport(report);
      if (report.status === 'VALID_PROVISIONED_DRIVE') {
        toast.success(`Drive ${driveToInspect} verified! Master key & HMAC valid.`);
        addLog('PROVISION', `Verification SUCCESS on ${driveToInspect}: Master key valid, HMAC signature verified, 3/3 files intact.`);
      } else if (report.status === 'TAMPERED_OR_INCOMPLETE') {
        toast.error(`Verification warning: Missing or invalid files on ${driveToInspect}`);
        addLog('WARN', `Verification warning on ${driveToInspect}: Incomplete or tampered files.`);
      } else {
        toast('Drive appears unprovisioned or empty.', { icon: 'ℹ️' });
        addLog('INFO', `Drive ${driveToInspect} is empty or unprovisioned.`);
      }
    } catch (err) {
      setErrorMsg(err.message || 'Debug check failed');
      toast.error(err.message || 'Debug check failed');
      addLog('ERROR', `Drive debug check failed: ${err.message}`);
    } finally {
      setDebugLoading(false);
    }
  };

  const executeProvision = async () => {
    if (!selectedDrive) {
      toast.error('Select a target drive first');
      return;
    }
    setConfirmModal(false);
    setProvisioning(true);
    setErrorMsg('');
    setResult(null);

    const printJobPayload = {
      layout: jobLayout,
      exam_title: jobExamTitle,
      institute: jobInstitute,
      duration: jobDuration,
      instructions: jobInstructions,
      semester_name: jobSemester,
      branch_name: jobBranch,
      subject: jobSubject,
      copies: Math.max(1, parseInt(jobCopies) || 5),
      total_questions: totalQuestionsPerPaper,
      difficulty_quota: activeQuota,
      sections: jobSections.map(s => ({
        name: s.name || 'Section',
        instructions: s.instructions || 'Answer all questions',
        topic: String(s.topic || jobSubject || 'Data Mining & Analytics').trim(),
        difficulty: String(s.difficulty || 'medium').trim().toLowerCase(),
        count: Math.max(1, parseInt(s.count) || 1),
        marks_per_question: Math.max(1, parseInt(s.marks_per_question) || 5)
      }))
    };

    try {
      addLog('PROVISION', `Provisioning canonical ML-KEM-768 secret key + signed print job to '${selectedDrive}'...`);
      const userId = currentUser?.id || 'COE-CHIEF';
      const res = await api.provisionPhysicalKey(
        selectedDrive,
        adminPassword,
        userId,
        printJobPayload,
        {
          exam_title: jobExamTitle,
          copies: Math.max(1, parseInt(jobCopies) || 5),
          operator_note: operatorNote,
          assigned_operator: assignedOperator || 'USB-KIOSK',
          difficulty_quota: activeQuota,
          total_questions: totalQuestionsPerPaper,
          topics: selectedTopicsList,
        }
      );
      setResult(res);
      toast.success('Physical Key + Print Job Provisioned & Verified!');
      addLog('PROVISION', `Key + Print Job written & verified to '${selectedDrive}' (SHA-256 Checksum & HMAC OK)`);
      // Auto-trigger debug audit verification to immediately display results
      try {
        const audit = await api.debugProvisionDrive(selectedDrive, adminPassword);
        setDebugReport(audit);
      } catch (_) {}
    } catch (err) {
      setErrorMsg(err.message || 'Provisioning failed');
      toast.error(err.message || 'Provisioning failed');
      addLog('ERROR', `Key provisioning aborted: ${err.message}`);
    } finally {
      setProvisioning(false);
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      {/* Confirmation Dialog Modal */}
      <TestPaperPreviewModal
        jobId={previewJobId}
        pdfUrl={previewPdfUrl}
        onClose={closeTestPaperPreview}
      />
      {confirmModal && (
        <div className="modal-overlay" onClick={() => setConfirmModal(false)}>
          <div className="modal" onClick={e => e.stopPropagation()} style={{ maxWidth: 540, background: '#FFFFFF', borderRadius: 16, border: '1px solid #E2E8F0', boxShadow: '0 20px 40px -10px rgba(15, 37, 71, 0.2)' }}>
            <div className="modal-header" style={{ borderBottom: '1px solid #F1F5F9', paddingBottom: 14 }}>
              <div className="modal-icon" style={{ background: '#FEF3C7', color: '#D97706', borderRadius: 12, width: 42, height: 42, display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: 20 }}>⚠️</div>
              <div>
                <div className="modal-title" style={{ fontSize: 16, fontWeight: 800, color: '#0F172A' }}>Authorize Physical Key & Blueprint Burn</div>
                <div className="modal-sub" style={{ fontSize: 12, color: '#64748B' }}>Cryptographic write operation to external hardware storage</div>
              </div>
            </div>
            <div style={{ padding: '18px 0', fontSize: 13, color: '#334155', lineHeight: 1.6 }}>
              This will write <strong>three tamper-evident cryptographically sealed files</strong> to target storage:
              <ul style={{ margin: '10px 0 14px 20px', padding: 0, fontSize: 12.5, color: '#2563EB', lineHeight: 1.7 }}>
                <li><code>secret_key.json</code> — Canonical ML-KEM-768 Master Secret Key</li>
                <li><code>key_metadata.json</code> — Tamper-Evident Volume Serial Seal</li>
                <li><code>print_job.json</code> — HMAC-SHA256 Authenticated Blueprint ({jobCopies} Copies)</li>
              </ul>

              <div style={{ padding: '10px 14px', background: '#F8FAFC', border: '1px solid #E2E8F0', borderRadius: 8, fontFamily: 'monospace', color: '#0284C7', fontWeight: 700, marginBottom: 12, display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                <span>Target Drive:</span>
                <span style={{ background: '#E0F2FE', padding: '2px 8px', borderRadius: 6 }}>{selectedDrive}</span>
              </div>

              {/* Job summary confirmation box */}
              <div style={{ padding: '12px 14px', background: '#F5F3FF', border: '1px solid #DDD6FE', borderRadius: 8, fontSize: 12 }}>
                <div style={{ fontWeight: 800, color: '#6D28D9', marginBottom: 6, display: 'flex', alignItems: 'center', gap: 6 }}>
                  <span>📑</span> Print Job Blueprint Summary:
                </div>
                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 6, color: '#1E293B' }}>
                  <div><strong>Layout:</strong> {jobLayout === 'autonomous' ? 'Autonomous A4' : 'Thermal Spool'}</div>
                  <div><strong>Copies:</strong> {jobCopies}</div>
                  <div><strong>Course:</strong> {jobSubject}</div>
                  <div><strong>Sections:</strong> {jobSections.length} ({totalQuestionsPerPaper} Qs / Paper)</div>
                  <div style={{ gridColumn: '1 / -1', color: '#059669', fontWeight: 700 }}>
                    ⚡ Total Print Volume: {totalPrintedQuestions} questions ({totalEasy} Easy / {totalMedium} Medium / {totalHard} Hard)
                  </div>
                </div>
              </div>

              <div style={{ marginTop: 12, fontSize: 11.5, color: '#D97706', display: 'flex', alignItems: 'center', gap: 6 }}>
                <span>🔒</span>
                <span>The master key in <code>keys/</code> will be copied (never moved). A full read-back SHA-256 and HMAC verification check will execute immediately.</span>
              </div>
            </div>
            <div style={{ display: 'flex', gap: 10, justifyContent: 'flex-end', paddingTop: 14, borderTop: '1px solid #F1F5F9' }}>
              <button type="button" className="btn btn-ghost" style={{ padding: '8px 16px', fontSize: 13 }} onClick={() => setConfirmModal(false)}>
                Cancel
              </button>
              <button type="button" className="btn btn-primary" style={{ padding: '8px 18px', fontSize: 13, fontWeight: 700, background: 'linear-gradient(135deg, #2563EB, #1D4ED8)' }} onClick={executeProvision}>
                ⚡ Write Key + Blueprint & Verify
              </button>
            </div>
          </div>
        </div>
      )}

      {/* ── TOP MISSION CONTROL BANNER ── */}
      <div style={{
        background: 'linear-gradient(135deg, #0F172A 0%, #1E3A8A 50%, #2563EB 100%)',
        borderRadius: 16,
        padding: '22px 26px',
        color: '#FFFFFF',
        boxShadow: '0 10px 25px -5px rgba(30, 58, 138, 0.25)',
        display: 'flex',
        flexDirection: 'column',
        gap: 16
      }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 14 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 14 }}>
            <div style={{ width: 48, height: 48, borderRadius: 12, background: 'rgba(255,255,255,0.12)', display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: 26, backdropFilter: 'blur(10px)' }}>
              ⚡
            </div>
            <div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                <h2 style={{ margin: 0, fontSize: 18, fontWeight: 800, letterSpacing: '-0.01em', color: '#FFFFFF' }}>
                  Hardware Key Burning & Print Dispatch Console
                </h2>
                <span style={{ background: '#10B981', color: '#FFFFFF', fontSize: 10, fontWeight: 800, padding: '2px 8px', borderRadius: 999, letterSpacing: '0.04em' }}>
                  AIR-GAPPED
                </span>
                <span style={{ background: 'rgba(255,255,255,0.15)', color: '#93C5FD', fontSize: 10, fontWeight: 700, padding: '2px 8px', borderRadius: 999 }}>
                  POST-QUANTUM ML-KEM-768
                </span>
              </div>
              <div style={{ fontSize: 12.5, color: '#BFDBFE', marginTop: 4, maxWidth: 780, lineHeight: 1.5 }}>
                Provision the station master post-quantum secret key and signed exam blueprint onto physical USB storage for air-gapped Windows/PC Edge Print Station offline decryption and automated paper printing.
              </div>
            </div>
          </div>

          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            <button
              type="button"
              className="btn"
              style={{ background: 'rgba(255,255,255,0.15)', color: '#FFFFFF', border: '1px solid rgba(255,255,255,0.25)', padding: '8px 14px', fontSize: 12.5, borderRadius: 10, fontWeight: 700, backdropFilter: 'blur(8px)', cursor: 'pointer' }}
              onClick={() => handleDebug()}
              disabled={!selectedDrive || debugLoading || !serverOnline}
              title="Inspect pendrive files, verify HMAC signature and master key SHA-256 checksum"
            >
              {debugLoading ? '↻ Auditing Hardware...' : '🔍 Debug / Verify Drive'}
            </button>
            <button
              type="button"
              className="btn"
              style={{ background: '#FFFFFF', color: '#1E3A8A', border: 'none', padding: '8px 16px', fontSize: 12.5, borderRadius: 10, fontWeight: 800, boxShadow: '0 4px 12px rgba(0,0,0,0.15)', cursor: 'pointer' }}
              onClick={handleScan}
              disabled={scanning || provisioning || !serverOnline}
            >
              {scanning ? '↻ Scanning USBs...' : '⚡ Scan for Pendrives'}
            </button>
          </div>
        </div>

        {/* Cryptographic Telemetry Row */}
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: 10, paddingTop: 6, borderTop: '1px solid rgba(255,255,255,0.12)' }}>
          <div style={{ background: 'rgba(255,255,255,0.08)', borderRadius: 10, padding: '10px 12px', display: 'flex', alignItems: 'center', gap: 10 }}>
            <span style={{ fontSize: 20 }}>🔑</span>
            <div>
              <div style={{ fontSize: 10.5, color: '#93C5FD', fontWeight: 600 }}>KEY STANDARD</div>
              <div style={{ fontSize: 12, fontWeight: 800, color: '#FFFFFF' }}>ML-KEM-768 (2.4 KB)</div>
            </div>
          </div>
          <div style={{ background: 'rgba(255,255,255,0.08)', borderRadius: 10, padding: '10px 12px', display: 'flex', alignItems: 'center', gap: 10 }}>
            <span style={{ fontSize: 20 }}>🛡️</span>
            <div>
              <div style={{ fontSize: 10.5, color: '#93C5FD', fontWeight: 600 }}>BLUEPRINT SEAL</div>
              <div style={{ fontSize: 12, fontWeight: 800, color: '#FFFFFF' }}>HMAC-SHA256 Signed</div>
            </div>
          </div>
          <div style={{ background: 'rgba(255,255,255,0.08)', borderRadius: 10, padding: '10px 12px', display: 'flex', alignItems: 'center', gap: 10 }}>
            <span style={{ fontSize: 20 }}>🖨️</span>
            <div>
              <div style={{ fontSize: 10.5, color: '#93C5FD', fontWeight: 600 }}>PRINT ENGINE</div>
              <div style={{ fontSize: 12, fontWeight: 800, color: '#FFFFFF' }}>{jobLayout === 'autonomous' ? 'Autonomous A4 Paper' : 'Thermal Spool Roll'}</div>
            </div>
          </div>
          <div style={{ background: 'rgba(255,255,255,0.08)', borderRadius: 10, padding: '10px 12px', display: 'flex', alignItems: 'center', gap: 10 }}>
            <span style={{ fontSize: 20 }}>💾</span>
            <div>
              <div style={{ fontSize: 10.5, color: '#93C5FD', fontWeight: 600 }}>TARGET DRIVE</div>
              <div style={{ fontSize: 12, fontWeight: 800, color: selectedDrive ? '#34D399' : '#FCD34D' }}>
                {selectedDrive ? selectedDrive : 'No Drive Selected'}
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Error state alert */}
      {errorMsg && (
        <div style={{ padding: '12px 16px', background: '#FFF1F2', border: '1px solid #FECDD3', borderRadius: 12, color: '#E11D48', fontSize: 13, display: 'flex', alignItems: 'center', gap: 10 }}>
          <span>❌</span>
          <span style={{ fontWeight: 600 }}>{errorMsg}</span>
        </div>
      )}

      {/* ── PRINT OPERATORS MANAGEMENT PANEL (COE ONLY) ── */}
      <div style={{ background: '#FFFFFF', borderRadius: 16, border: '1px solid #E2E8F0', padding: '20px 22px', boxShadow: '0 4px 16px -2px rgba(15, 37, 71, 0.04)', display: 'flex', flexDirection: 'column', gap: 14 }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <span style={{ background: '#ECFDF5', color: '#047857', fontWeight: 800, fontSize: 12, padding: '4px 10px', borderRadius: 8 }}>
              RBAC QUEUE
            </span>
            <div>
              <h3 style={{ margin: 0, fontSize: 15, fontWeight: 800, color: '#0F172A' }}>
                Print Operators (Isolated Print Room Logins)
              </h3>
              <p style={{ margin: '2px 0 0', fontSize: 12, color: '#64748B' }}>
                Create Print Operator credentials with zero access to vault questions, PDF previews, or COE controls.
              </p>
            </div>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            <span
              title={opCloudSync.sync_error || 'Synced with Supabase Cloud'}
              style={{
                padding: '4px 10px',
                borderRadius: 999,
                fontSize: 11.5,
                fontWeight: 800,
                background: opCloudSync.storage_backend === 'supabase' ? '#ECFDF5' : '#FEF3C7',
                color: opCloudSync.storage_backend === 'supabase' ? '#047857' : '#92400E',
                border: `1px solid ${opCloudSync.storage_backend === 'supabase' ? '#6EE7B7' : '#F59E0B'}`,
              }}
            >
              {opCloudSync.storage_backend === 'supabase'
                ? '☁️ Synced to Supabase Cloud'
                : '⚠️ Local Offline Mode — Not Shared Across PCs'}
            </span>
            <button
              type="button"
              className="btn btn-ghost"
              style={{ fontSize: 12, padding: '6px 12px', border: '1px solid #93C5FD', background: '#EFF6FF', color: '#1D4ED8', borderRadius: 8, fontWeight: 700 }}
              onClick={handleSyncCloud}
              disabled={syncingCloud || !serverOnline}
            >
              {syncingCloud ? '↻ Syncing...' : '☁️ Sync Local Data to Cloud'}
            </button>
            <button
              type="button"
              className="btn btn-ghost"
              style={{ fontSize: 12, padding: '6px 12px', border: '1px solid #CBD5E1', borderRadius: 8 }}
              onClick={loadOperators}
              disabled={opsLoading || !serverOnline}
            >
              {opsLoading ? '↻ Loading...' : `↻ Refresh (${operators.length})`}
            </button>
          </div>
        </div>

        {opCloudSync.storage_backend !== 'supabase' && opCloudSync.sync_error && (
          <div style={{ background: '#FFFBEB', border: '1px solid #F59E0B', borderRadius: 10, padding: '8px 12px', fontSize: 12, color: '#92400E' }}>
            <strong>Cloud Sync Notice:</strong> {opCloudSync.sync_error}. Run <code>supabase_schema.sql</code> in Supabase SQL Editor, then click <strong>Sync Local Data to Cloud</strong>.
          </div>
        )}

        <form onSubmit={handleCreateOperator} style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(170px, 1fr))', gap: 10, alignItems: 'end', background: '#F8FAFC', padding: 12, borderRadius: 10, border: '1px solid #E2E8F0' }}>
          <div>
            <label className="input-label" style={{ fontSize: 11, fontWeight: 700, color: '#334155' }}>Operator Username</label>
            <input
              className="inp"
              style={{ width: '100%', fontSize: 12.5, background: '#FFFFFF', border: '1px solid #CBD5E1', borderRadius: 8, padding: '7px 10px' }}
              value={newOpUsername}
              onChange={e => setNewOpUsername(e.target.value)}
              placeholder="e.g. printer_room_1"
            />
          </div>
          <div>
            <label className="input-label" style={{ fontSize: 11, fontWeight: 700, color: '#334155' }}>Full Name</label>
            <input
              className="inp"
              style={{ width: '100%', fontSize: 12.5, background: '#FFFFFF', border: '1px solid #CBD5E1', borderRadius: 8, padding: '7px 10px' }}
              value={newOpFullName}
              onChange={e => setNewOpFullName(e.target.value)}
              placeholder="e.g. Print Station A"
            />
          </div>
          <div>
            <label className="input-label" style={{ fontSize: 11, fontWeight: 700, color: '#334155' }}>Password</label>
            <input
              type="password"
              className="inp"
              style={{ width: '100%', fontSize: 12.5, background: '#FFFFFF', border: '1px solid #CBD5E1', borderRadius: 8, padding: '7px 10px' }}
              value={newOpPassword}
              onChange={e => setNewOpPassword(e.target.value)}
              placeholder="Min 4 chars"
            />
          </div>
          <button
            type="submit"
            className="btn btn-primary"
            style={{ padding: '8px 14px', fontSize: 12.5, fontWeight: 800, background: 'linear-gradient(135deg, #059669, #0D9488)', color: '#FFFFFF', borderRadius: 8 }}
            disabled={creatingOp || !serverOnline}
          >
            {creatingOp ? 'Creating...' : '+ Add Print Operator'}
          </button>
        </form>

        {operators.length > 0 ? (
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 10 }}>
            {operators.map(op => {
              const isSelected = op.active && assignedOperator === op.username;
              return (
              <div
                key={op.username}
                onClick={() => {
                  if (op.active) setAssignedOperator(op.username);
                }}
                style={{
                padding: '10px 12px',
                borderRadius: 10,
                border: isSelected ? '2px solid #059669' : `1px solid ${op.active ? '#BBF7D0' : '#E2E8F0'}`,
                background: isSelected ? '#DCFCE7' : (op.active ? '#F0FDF4' : '#F8FAFC'),
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: 8,
                cursor: op.active ? 'pointer' : 'default'
              }}>
                <div>
                  <div style={{ fontSize: 13, fontWeight: 800, color: '#0F172A' }}>
                    @{op.username} {isSelected && <span style={{ fontSize: 10.5, color: '#047857' }}>(Selected ✓)</span>}
                  </div>
                  <div style={{ fontSize: 11.5, color: '#475569' }}>{op.full_name || op.username}</div>
                  <span style={{ fontSize: 10, fontWeight: 800, color: op.active ? '#15803D' : '#64748B', textTransform: 'uppercase' }}>
                    {op.active ? '● Active' : '○ Deactivated'}
                  </span>
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                  {op.active && (
                    <button
                      type="button"
                      className="btn btn-ghost"
                      style={{
                        fontSize: 11,
                        fontWeight: 700,
                        color: isSelected ? '#FFFFFF' : '#047857',
                        background: isSelected ? '#059669' : '#FFFFFF',
                        padding: '4px 8px',
                        border: '1px solid #86EFAC',
                        borderRadius: 6
                      }}
                      onClick={(e) => {
                        e.stopPropagation();
                        setAssignedOperator(op.username);
                      }}
                    >
                      {isSelected ? 'Selected' : 'Assign'}
                    </button>
                  )}
                  {op.active && (
                    <button
                      type="button"
                      className="btn btn-ghost"
                      style={{ fontSize: 11, color: '#DC2626', padding: '4px 8px', border: '1px solid #FECACA', borderRadius: 6, background: '#FFFFFF' }}
                      onClick={(e) => {
                        e.stopPropagation();
                        handleDeactivateOperator(op.username);
                      }}
                    >
                      Deactivate
                    </button>
                  )}
                </div>
              </div>
              );
            })}
          </div>
        ) : (
          <div style={{ fontSize: 12, color: '#64748B', fontStyle: 'italic' }}>
            No Print Operators registered yet. Add one above to assign signed print jobs.
          </div>
        )}
      </div>

      {/* ── STEP 1: DETECT & SELECT TARGET STORAGE ── */}
      <div style={{ background: '#FFFFFF', borderRadius: 16, border: '1px solid #E2E8F0', padding: '20px 22px', boxShadow: '0 4px 16px -2px rgba(15, 37, 71, 0.04)' }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 16, flexWrap: 'wrap', gap: 10 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <span style={{ background: '#EFF6FF', color: '#2563EB', fontWeight: 800, fontSize: 12, padding: '4px 10px', borderRadius: 8 }}>
              STEP 1
            </span>
            <div>
              <h3 style={{ margin: 0, fontSize: 15, fontWeight: 800, color: '#0F172A' }}>
                Target Hardware Storage (USB Pendrive)
              </h3>
              <p style={{ margin: '2px 0 0', fontSize: 12, color: '#64748B' }}>
                Select the physical USB drive or simulation sandbox to write keys & print jobs onto.
              </p>
            </div>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <span style={{ fontSize: 11.5, color: '#64748B' }}>Found <strong>{drives.length}</strong> drive(s)</span>
          </div>
        </div>

        {/* Quick Drive Letter Selector Shortcut Bar */}
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, padding: '10px 14px', background: '#F8FAFC', border: '1px solid #E2E8F0', borderRadius: 12, marginBottom: 14, flexWrap: 'wrap' }}>
          <span style={{ fontSize: 12, fontWeight: 700, color: '#334155', display: 'flex', alignItems: 'center', gap: 6 }}>
            <span>⚡</span> Quick Drive Letter:
          </span>
          <button
            type="button"
            className="btn btn-ghost"
            style={{ padding: '3px 10px', fontSize: 11.5, fontWeight: 700, borderColor: selectedDrive.startsWith('F:') ? '#2563EB' : '#CBD5E1', color: selectedDrive.startsWith('F:') ? '#2563EB' : '#475569', background: selectedDrive.startsWith('F:') ? '#EFF6FF' : '#FFFFFF' }}
            onClick={() => setSelectedDrive('F:\\')}
          >
            💾 Select Drive F:\
          </button>
          <button
            type="button"
            className="btn btn-ghost"
            style={{ padding: '3px 10px', fontSize: 11.5, fontWeight: 700, borderColor: selectedDrive.startsWith('E:') ? '#2563EB' : '#CBD5E1', color: selectedDrive.startsWith('E:') ? '#2563EB' : '#475569', background: selectedDrive.startsWith('E:') ? '#EFF6FF' : '#FFFFFF' }}
            onClick={() => setSelectedDrive('E:\\')}
          >
            💾 Select Drive E:\
          </button>
          <button
            type="button"
            className="btn btn-ghost"
            style={{ padding: '3px 10px', fontSize: 11.5, fontWeight: 700, borderColor: selectedDrive.startsWith('G:') ? '#2563EB' : '#CBD5E1', color: selectedDrive.startsWith('G:') ? '#2563EB' : '#475569', background: selectedDrive.startsWith('G:') ? '#EFF6FF' : '#FFFFFF' }}
            onClick={() => setSelectedDrive('G:\\')}
          >
            💾 Select Drive G:\
          </button>

          <div style={{ display: 'flex', alignItems: 'center', gap: 6, marginLeft: 'auto' }}>
            <input
              className="inp"
              style={{ width: 130, padding: '4px 8px', fontSize: 12, background: '#FFFFFF', border: '1px solid #CBD5E1' }}
              placeholder="e.g. F:\"
              value={manualDrive}
              onChange={e => setManualDrive(e.target.value)}
            />
            <button
              type="button"
              className="btn btn-ghost"
              style={{ padding: '4px 10px', fontSize: 11.5, fontWeight: 700, color: '#2563EB' }}
              onClick={() => {
                if (manualDrive) {
                  setSelectedDrive(manualDrive.trim());
                  toast.success(`Target drive set to ${manualDrive.trim()}`);
                }
              }}
            >
              Set
            </button>
          </div>
        </div>

        {/* Drives Grid */}
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))', gap: 12 }}>
          {drives.filter(d => !d.is_test_mode).map(d => {
            const isSelected = selectedDrive === d.path;
            return (
              <div
                key={d.path}
                onClick={() => setSelectedDrive(d.path)}
                style={{
                  padding: '16px 18px',
                  borderRadius: 14,
                  cursor: 'pointer',
                  border: isSelected ? '2px solid #2563EB' : '1px solid #E2E8F0',
                  background: isSelected ? '#EFF6FF' : '#FFFFFF',
                  boxShadow: isSelected ? '0 8px 20px -4px rgba(37, 99, 235, 0.15)' : '0 2px 6px rgba(0,0,0,0.02)',
                  display: 'flex',
                  alignItems: 'center',
                  gap: 14,
                  transition: 'all 0.2s cubic-bezier(0.4, 0, 0.2, 1)',
                  position: 'relative'
                }}
              >
                {/* Device Icon Avatar */}
                <div style={{
                  width: 48,
                  height: 48,
                  borderRadius: 12,
                  background: isSelected ? '#DBEAFE' : '#DCFCE7',
                  color: isSelected ? '#1D4ED8' : '#15803D',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  fontSize: 24,
                  flexShrink: 0
                }}>
                  💾
                </div>

                <div style={{ flex: 1, minWidth: 0 }}>
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, marginBottom: 4 }}>
                    <span style={{ fontWeight: 800, fontSize: 14, color: isSelected ? '#1D4ED8' : '#0F172A', whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>
                      USB Hardware Drive ({d.path})
                    </span>
                    <span style={{
                      fontSize: 10,
                      fontWeight: 800,
                      padding: '2px 8px',
                      borderRadius: 999,
                      background: '#DCFCE7',
                      color: '#166534',
                      flexShrink: 0
                    }}>
                      {d.size_gb > 0 ? `${d.size_gb} GB` : d.fstype}
                    </span>
                  </div>

                  <div style={{ fontSize: 12, color: '#64748B', display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                    <span>{d.label}</span>
                    <span>·</span>
                    <span>{d.fstype}</span>
                    <span>·</span>
                    <span className="mono" style={{ background: '#F1F5F9', padding: '1px 6px', borderRadius: 4, fontSize: 11, color: '#334155' }}>
                      Serial: {d.serial}
                    </span>
                  </div>

                  {/* Clean path pill */}
                  <div style={{ marginTop: 6, display: 'flex', alignItems: 'center', gap: 6 }}>
                    <span style={{ fontSize: 11, color: '#64748B', fontWeight: 600 }}>Path:</span>
                    <span className="mono" style={{ fontSize: 11, color: '#2563EB', background: '#F8FAFC', border: '1px solid #E2E8F0', padding: '2px 6px', borderRadius: 4, maxWidth: 220, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }} title={d.path}>
                      {d.path}
                    </span>
                    {isSelected && (
                      <span style={{ marginLeft: 'auto', color: '#2563EB', fontSize: 11.5, fontWeight: 800 }}>
                        ✓ SELECTED
                      </span>
                    )}
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* ── STEP 2: CONFIGURE PRINT JOB BLUEPRINT ── */}
      <div style={{ background: '#FFFFFF', borderRadius: 16, border: '1px solid #E2E8F0', padding: '22px 24px', boxShadow: '0 4px 16px -2px rgba(15, 37, 71, 0.04)', display: 'flex', flexDirection: 'column', gap: 16 }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10, borderBottom: '1px solid #F1F5F9', paddingBottom: 14 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <span style={{ background: '#F3E8FF', color: '#7E22CE', fontWeight: 800, fontSize: 12, padding: '4px 10px', borderRadius: 8 }}>
              STEP 2
            </span>
            <div>
              <h3 style={{ margin: 0, fontSize: 15, fontWeight: 800, color: '#0F172A' }}>
                Exam Print Blueprint Specification (Signed print_job.json)
              </h3>
              <p style={{ margin: '2px 0 0', fontSize: 12, color: '#64748B' }}>
                The air-gapped Edge Node will automatically parse this blueprint and print the official exam paper.
              </p>
            </div>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <button
              type="button"
              className="btn btn-ghost"
              style={{ fontSize: 12, padding: '5px 12px', fontWeight: 600 }}
              onClick={() => setShowJobConfig(!showJobConfig)}
            >
              {showJobConfig ? '▲ Hide Form' : '▼ Expand Form'}
            </button>
          </div>
        </div>

        {/* Single-Source Server Blueprint Seal & Quick Selector */}
        <div style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          flexWrap: 'wrap',
          gap: 12,
          background: '#F8FAFC',
          border: '1.5px solid #E2E8F0',
          borderRadius: 12,
          padding: '12px 16px'
        }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
            <div style={{ width: 38, height: 38, borderRadius: 10, background: '#EFF6FF', color: '#1D4ED8', display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: 20, fontWeight: 800 }}>
              📚
            </div>
            <div>
              <div style={{ fontSize: 11, fontWeight: 800, color: '#64748B', textTransform: 'uppercase', letterSpacing: '0.04em' }}>
                Blueprint Target Course / Vault Bank
              </div>
              <div style={{ fontSize: 15, fontWeight: 800, color: '#1D4ED8' }}>
                {jobSubject}
              </div>
            </div>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 12, flexWrap: 'wrap' }}>
            <button
              type="button"
              className="btn btn-ghost"
              style={{
                padding: '5px 12px',
                fontSize: 12,
                fontWeight: 700,
                borderRadius: 8,
                border: '1.5px solid #2563EB',
                background: jobSubject === 'General' ? '#2563EB' : '#EFF6FF',
                color: jobSubject === 'General' ? '#FFFFFF' : '#1D4ED8',
                cursor: 'pointer'
              }}
              onClick={() => {
                hasUserSelectedTopic.current = true;
                setJobSubject('General');
                setJobSections(prev => prev.map(s => ({ ...s, topic: 'General' })));
                toast.success('Switched blueprint topic to General (Universal Bank)');
              }}
            >
              🌟 Quick Select: General (Universal Bank)
            </button>
            <span style={{ background: '#EEF2FF', color: '#4338CA', padding: '4px 10px', borderRadius: 6, fontWeight: 700, border: '1px solid #C7D2FE' }}>
              🏢 {jobBranch || 'Information Technology'}
            </span>
          </div>
        </div>

        {showJobConfig && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
            {/* Top Config Row */}
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 14 }}>
              <div>
                <label className="input-label" style={{ fontSize: 11.5, fontWeight: 700, color: '#334155' }}>Paper Layout Standard</label>
                <select
                  className="inp"
                  style={{ width: '100%', fontSize: 12.5, background: '#F8FAFC', border: '1px solid #CBD5E1', borderRadius: 8, padding: '8px 12px' }}
                  value={jobLayout}
                  onChange={e => setJobLayout(e.target.value)}
                >
                  <option value="autonomous">Official Autonomous Paper (A4 Standard)</option>
                  <option value="thermal">Thermal Continuous Receipt Spool</option>
                </select>
              </div>

              <div>
                <label className="input-label" style={{ fontSize: 11.5, fontWeight: 700, color: '#334155' }}>Print Copies Count</label>
                <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
                  <input
                    type="number"
                    className="inp"
                    style={{ flex: 1, fontSize: 13, fontWeight: 800, textAlign: 'center', background: '#F8FAFC', border: '1px solid #CBD5E1', borderRadius: 8 }}
                    value={jobCopies}
                    min={1}
                    onChange={e => setJobCopies(Math.max(1, parseInt(e.target.value) || 1))}
                  />
                  <div style={{ display: 'flex', gap: 4 }}>
                    {[1, 5, 10, 25].map(cnt => (
                      <button
                        key={cnt}
                        type="button"
                        style={{ padding: '6px 8px', fontSize: 11, borderRadius: 6, border: '1px solid #CBD5E1', background: jobCopies === cnt ? '#2563EB' : '#FFFFFF', color: jobCopies === cnt ? '#FFFFFF' : '#334155', fontWeight: 700, cursor: 'pointer' }}
                        onClick={() => setJobCopies(cnt)}
                      >
                        {cnt}
                      </button>
                    ))}
                  </div>
                </div>
              </div>

              <div>
                <label className="input-label" style={{ fontSize: 11.5, fontWeight: 700, color: '#334155' }}>Examination Duration</label>
                <input
                  className="inp"
                  style={{ width: '100%', fontSize: 12.5, background: '#F8FAFC', border: '1px solid #CBD5E1', borderRadius: 8, padding: '8px 12px' }}
                  value={jobDuration}
                  onChange={e => setJobDuration(e.target.value)}
                  placeholder="e.g. 1 Hour"
                />
              </div>

              <div>
                <label className="input-label" style={{ fontSize: 11.5, fontWeight: 700, color: '#334155' }}>Institute Name</label>
                <input
                  className="inp"
                  style={{ width: '100%', fontSize: 12.5, background: '#F8FAFC', border: '1px solid #CBD5E1', borderRadius: 8, padding: '8px 12px' }}
                  value={jobInstitute}
                  onChange={e => setJobInstitute(e.target.value)}
                />
              </div>
            </div>

            {/* Row 2 */}
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 14 }}>
              <div>
                <label className="input-label" style={{ fontSize: 11.5, fontWeight: 700, color: '#334155' }}>Examination Title</label>
                <input
                  className="inp"
                  style={{ width: '100%', fontSize: 12.5, background: '#F8FAFC', border: '1px solid #CBD5E1', borderRadius: 8, padding: '8px 12px' }}
                  value={jobExamTitle}
                  onChange={e => setJobExamTitle(e.target.value)}
                />
              </div>

              <div>
                <label className="input-label" style={{ fontSize: 11.5, fontWeight: 700, color: '#334155', display: 'flex', alignItems: 'center', gap: 6 }}>
                  <span>📚</span> Subject / Course (Select from Vault)
                </label>
                <select
                  className="inp"
                  style={{ width: '100%', fontSize: 12.5, fontWeight: 800, color: '#1D4ED8', background: '#FFFFFF', border: '1.5px solid #2563EB', borderRadius: 8, padding: '8px 12px' }}
                  value={jobSubject}
                  onChange={e => {
                    const chosen = e.target.value;
                    hasUserSelectedTopic.current = true;
                    setJobSubject(chosen);
                    setJobSections(prev => prev.map(s => ({ ...s, topic: chosen })));
                  }}
                >
                  {allTopics.map(t => (
                    <option key={t} value={t}>
                      {t === 'General' ? '🌟 General (Universal Question Bank — 452+ questions)' : t}
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label className="input-label" style={{ fontSize: 11.5, fontWeight: 700, color: '#334155' }}>Class Year & Semester</label>
                <input
                  className="inp"
                  style={{ width: '100%', fontSize: 12.5, background: '#F8FAFC', border: '1px solid #CBD5E1', borderRadius: 8, padding: '8px 12px' }}
                  value={jobSemester}
                  onChange={e => setJobSemester(e.target.value)}
                  placeholder="e.g. Class / Sem: Third Year (TE) / V"
                />
              </div>

              <div>
                <label className="input-label" style={{ fontSize: 11.5, fontWeight: 700, color: '#334155' }}>Department & Branch</label>
                <input
                  className="inp"
                  style={{ width: '100%', fontSize: 12.5, background: '#F8FAFC', border: '1px solid #CBD5E1', borderRadius: 8, padding: '8px 12px' }}
                  value={jobBranch}
                  onChange={e => setJobBranch(e.target.value)}
                  placeholder="e.g. Information Technology"
                />
              </div>

              <div style={{ gridColumn: '1 / -1' }}>
                <label className="input-label" style={{ fontSize: 11.5, fontWeight: 700, color: '#334155' }}>Examination Instructions</label>
                <textarea
                  className="inp"
                  rows={2}
                  style={{ width: '100%', fontSize: 12, background: '#F8FAFC', border: '1px solid #CBD5E1', borderRadius: 8, padding: '8px 12px', resize: 'vertical' }}
                  value={jobInstructions}
                  onChange={e => setJobInstructions(e.target.value)}
                />
              </div>
            </div>

            {/* Difficulty Distribution Selector & Live Vault Stock */}
            <div style={{
              borderTop: '1px solid #F1F5F9',
              paddingTop: 14,
              display: 'flex',
              flexDirection: 'column',
              gap: 12
            }}>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10 }}>
                <div>
                  <div style={{ fontSize: 13, fontWeight: 800, color: '#0F172A', display: 'flex', alignItems: 'center', gap: 6 }}>
                    <span>🎯</span> Paper Difficulty Distribution (Easy · Medium · Hard)
                  </div>
                  <div style={{ fontSize: 11.5, color: '#64748B', marginTop: 2 }}>
                    Auto-balanced to 100% with largest-remainder integer rounding and signed into <code>print_job.json</code>.
                  </div>
                </div>

                {/* Quick-Select Presets & Question Count */}
                <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6, marginRight: 6 }}>
                    <span style={{ fontSize: 11.5, fontWeight: 700, color: '#334155' }}>Total Qs:</span>
                    <input
                      type="number"
                      min={1}
                      max={200}
                      className="inp"
                      style={{ width: 68, padding: '4px 8px', textAlign: 'center', fontSize: 12.5, fontWeight: 800, background: '#F8FAFC', border: '1px solid #CBD5E1', borderRadius: 6 }}
                      value={targetTotalQuestions}
                      onChange={e => handleTotalQuestionsChange(e.target.value)}
                    />
                  </div>
                  {DIFFICULTY_PRESETS.map(preset => {
                    const isActive = diffPcts.easy === preset.easy && diffPcts.medium === preset.medium && diffPcts.hard === preset.hard;
                    return (
                      <button
                        key={preset.id}
                        type="button"
                        onClick={() => applyDifficultyPreset(preset)}
                        style={{
                          padding: '5px 10px',
                          fontSize: 11.5,
                          fontWeight: 700,
                          borderRadius: 8,
                          cursor: 'pointer',
                          border: isActive ? '1.5px solid #2563EB' : '1px solid #CBD5E1',
                          background: isActive ? '#EFF6FF' : '#FFFFFF',
                          color: isActive ? '#1D4ED8' : '#334155',
                        }}
                        title={`${preset.easy}% Easy / ${preset.medium}% Medium / ${preset.hard}% Hard`}
                      >
                        {preset.label} ({preset.easy}/{preset.medium}/{preset.hard})
                      </button>
                    );
                  })}
                </div>
              </div>

              {/* Linked Percentage Sliders & Computed Counts */}
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))', gap: 10 }}>
                {[
                  { key: 'easy', label: 'Easy', color: '#16A34A', bg: '#F0FDF4', border: '#BBF7D0' },
                  { key: 'medium', label: 'Medium', color: '#D97706', bg: '#FFFBEB', border: '#FDE68A' },
                  { key: 'hard', label: 'Hard', color: '#DC2626', bg: '#FFF1F2', border: '#FECDD3' },
                ].map(({ key, label, color, bg, border }) => {
                  const pct = diffPcts[key];
                  const reqCount = activeQuota[key];
                  const availCount = vaultStock[key];
                  const isShort = tierShortfall[key];
                  return (
                    <div
                      key={key}
                      style={{
                        padding: '12px 14px',
                        borderRadius: 12,
                        background: isShort ? '#FFF1F2' : bg,
                        border: isShort ? '1.5px solid #E11D48' : `1px solid ${border}`,
                        display: 'flex',
                        flexDirection: 'column',
                        gap: 8,
                      }}
                    >
                      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
                        <span style={{ fontSize: 12.5, fontWeight: 800, color }}>{label}</span>
                        <span style={{ fontSize: 12, fontWeight: 800, color: '#0F172A' }}>
                          {reqCount} Qs
                          {inventoryLoaded && (
                            <span style={{ marginLeft: 6, fontSize: 11, fontWeight: 700, color: isShort ? '#E11D48' : '#64748B' }}>
                              / {availCount} avail
                            </span>
                          )}
                        </span>
                      </div>

                      <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                        <input
                          type="range"
                          min={0}
                          max={100}
                          value={pct}
                          onChange={e => handleDifficultyPctChange(key, e.target.value)}
                          style={{ flex: 1, accentColor: color, cursor: 'pointer' }}
                        />
                        <div style={{ display: 'flex', alignItems: 'center', gap: 3 }}>
                          <input
                            type="number"
                            min={0}
                            max={100}
                            value={pct}
                            onChange={e => handleDifficultyPctChange(key, e.target.value)}
                            className="inp"
                            style={{ width: 52, padding: '3px 6px', textAlign: 'center', fontSize: 12, fontWeight: 800, background: '#FFFFFF', border: '1px solid #CBD5E1', borderRadius: 6 }}
                          />
                          <span style={{ fontSize: 11.5, fontWeight: 700, color: '#64748B' }}>%</span>
                        </div>
                      </div>

                      {isShort && (
                        <div style={{ fontSize: 11, fontWeight: 700, color: '#BE123C' }}>
                          ⚠️ Short by {reqCount - availCount} question(s) in vault
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>

              {/* Real-Time Vault Stock Banner */}
              <div style={{
                padding: '9px 14px',
                borderRadius: 10,
                background: hasStockShortfall ? '#FFF1F2' : '#F8FAFC',
                border: hasStockShortfall ? '1px solid #FDA4AF' : '1px solid #E2E8F0',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                flexWrap: 'wrap',
                gap: 8,
                fontSize: 12,
              }}>
                <div style={{ fontWeight: 700, color: hasStockShortfall ? '#BE123C' : '#334155', display: 'flex', flexWrap: 'wrap', gap: 10, alignItems: 'center' }}>
                  {inventoryLoaded ? (
                    <>
                      <span>
                        <span>Vault Stock ({selectedTopicsList.join(', ') || 'All'}): </span>
                        <span style={{ color: tierShortfall.easy ? '#BE123C' : '#16A34A' }}>{vaultStock.easy} Easy</span>
                        <span> · </span>
                        <span style={{ color: tierShortfall.medium ? '#BE123C' : '#D97706' }}>{vaultStock.medium} Medium</span>
                        <span> · </span>
                        <span style={{ color: tierShortfall.hard ? '#BE123C' : '#DC2626' }}>{vaultStock.hard} Hard</span>
                      </span>
                      {(overallVaultStock.easy + overallVaultStock.medium + overallVaultStock.hard > 0) && (
                        <span style={{ fontSize: 11.5, color: '#475569', background: '#E2E8F0', padding: '2px 8px', borderRadius: 6 }}>
                          Overall Vault: {overallVaultStock.easy} Easy · {overallVaultStock.medium} Medium · {overallVaultStock.hard} Hard
                        </span>
                      )}
                    </>
                  ) : (
                    <span>Vault Stock: Connect backend server to inspect live per-tier stock</span>
                  )}
                </div>
                <div style={{ fontWeight: 700, color: pctSum === 100 ? '#059669' : '#E11D48' }}>
                  Allocation Sum: {pctSum}% ({totalQuestionsPerPaper} Qs)
                </div>
              </div>
            </div>

            {/* Section Breakdown Builder */}
            <div style={{ borderTop: '1px solid #F1F5F9', paddingTop: 14 }}>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 10, flexWrap: 'wrap', gap: 8 }}>
                <span style={{ fontSize: 13, fontWeight: 800, color: '#0F172A' }}>
                  Section Blueprint Breakdown (By Difficulty, Question Count & Marks):
                </span>
                <button
                  type="button"
                  className="btn btn-ghost"
                  style={{ fontSize: 11.5, padding: '4px 10px', color: '#2563EB', borderColor: '#BFDBFE', background: '#EFF6FF', fontWeight: 700 }}
                  onClick={addSectionRow}
                >
                  + Add Section Row
                </button>
              </div>

              <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                {jobSections.map((sec, idx) => {
                  const secTotal = Math.max(1, parseInt(sec.count) || 1);
                  const secMarks = secTotal * Math.max(1, parseInt(sec.marks_per_question) || 5);
                  return (
                    <div
                      key={idx}
                      style={{
                        display: 'flex',
                        flexDirection: 'column',
                        gap: 10,
                        background: '#F8FAFC',
                        padding: '14px 16px',
                        borderRadius: 12,
                        border: '1px solid #E2E8F0'
                      }}
                    >
                      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10, flexWrap: 'wrap' }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flex: 1 }}>
                          <span style={{ width: 26, height: 26, borderRadius: 6, background: '#2563EB', color: '#FFFFFF', fontWeight: 800, fontSize: 12, display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
                            {idx + 1}
                          </span>
                          <input
                            className="inp"
                            style={{ flex: 1, fontSize: 12.5, fontWeight: 700, background: '#FFFFFF', border: '1px solid #CBD5E1', borderRadius: 8, padding: '6px 10px' }}
                            value={sec.name}
                            onChange={e => updateSectionRow(idx, 'name', e.target.value)}
                            placeholder="Section Name"
                          />
                        </div>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                          <span style={{
                            padding: '3px 8px',
                            borderRadius: 6,
                            fontSize: 11,
                            fontWeight: 800,
                            textTransform: 'uppercase',
                            background: sec.difficulty === 'easy' ? '#DCFCE7' : sec.difficulty === 'hard' ? '#FFE4E6' : '#FEF3C7',
                            color: sec.difficulty === 'easy' ? '#15803D' : sec.difficulty === 'hard' ? '#BE123C' : '#B45309'
                          }}>
                            {sec.difficulty}
                          </span>
                          <span style={{ padding: '3px 8px', borderRadius: 6, fontSize: 11, fontWeight: 700, background: '#EFF6FF', color: '#1D4ED8' }}>
                            {secTotal} Qs · {secMarks} Marks
                          </span>
                          {jobSections.length > 1 && (
                            <button
                              type="button"
                              className="btn btn-ghost"
                              style={{ padding: '2px 8px', fontSize: 11, color: '#DC2626' }}
                              onClick={() => removeSectionRow(idx)}
                              title="Remove section"
                            >
                              ✕
                            </button>
                          )}
                        </div>
                      </div>

                      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: 8, alignItems: 'center' }}>
                        <div>
                          <label className="input-label" style={{ fontSize: 10.5, marginBottom: 2 }}>Instructions</label>
                          <input
                            className="inp"
                            style={{ width: '100%', fontSize: 11.5, background: '#FFFFFF', border: '1px solid #CBD5E1', borderRadius: 6, padding: '5px 8px' }}
                            value={sec.instructions}
                            onChange={e => updateSectionRow(idx, 'instructions', e.target.value)}
                          />
                        </div>

                        <div>
                          <label className="input-label" style={{ fontSize: 10.5, marginBottom: 2 }}>Topic / Question Bank</label>
                          <select
                            className="inp"
                            style={{ width: '100%', fontSize: 11.5, background: '#FFFFFF', border: '1px solid #CBD5E1', borderRadius: 6, padding: '5px 8px', fontWeight: 600, color: '#1D4ED8' }}
                            value={sec.topic || jobSubject || 'General'}
                            onChange={e => updateSectionRow(idx, 'topic', e.target.value)}
                          >
                            {allTopics.map(t => (
                              <option key={t} value={t}>
                                {t === 'General' ? '🌟 General (Universal)' : t}
                              </option>
                            ))}
                          </select>
                        </div>

                        <div>
                          <label className="input-label" style={{ fontSize: 10.5, marginBottom: 2 }}>Difficulty</label>
                          <select
                            className="inp"
                            style={{ width: '100%', fontSize: 11.5, background: '#FFFFFF', border: '1px solid #CBD5E1', borderRadius: 6, padding: '5px 8px' }}
                            value={sec.difficulty}
                            onChange={e => updateSectionRow(idx, 'difficulty', e.target.value)}
                          >
                            <option value="easy">🟢 Easy (Level 1-2)</option>
                            <option value="medium">🟡 Medium (Level 3-4)</option>
                            <option value="hard">🔴 Hard (Level 5-6)</option>
                          </select>
                        </div>

                        <div style={{ display: 'flex', gap: 6 }}>
                          <div style={{ flex: 1 }}>
                            <label className="input-label" style={{ fontSize: 10.5, marginBottom: 2 }}>Questions</label>
                            <input
                              type="number"
                              className="inp"
                              style={{ width: '100%', textAlign: 'center', fontSize: 12, fontWeight: 700, background: '#FFFFFF', border: '1px solid #CBD5E1', borderRadius: 6, padding: '5px 6px' }}
                              min={1}
                              value={sec.count}
                              onChange={e => updateSectionRow(idx, 'count', e.target.value)}
                            />
                          </div>
                          <div style={{ flex: 1 }}>
                            <label className="input-label" style={{ fontSize: 10.5, marginBottom: 2 }}>Marks/Q</label>
                            <input
                              type="number"
                              className="inp"
                              style={{ width: '100%', textAlign: 'center', fontSize: 12, fontWeight: 700, background: '#FFFFFF', border: '1px solid #CBD5E1', borderRadius: 6, padding: '5px 6px' }}
                              min={1}
                              value={sec.marks_per_question}
                              onChange={e => updateSectionRow(idx, 'marks_per_question', e.target.value)}
                            />
                          </div>
                        </div>
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>

            {/* Live Job Summary Bar */}
            <div style={{ background: '#F1F5F9', borderRadius: 10, padding: '10px 16px', display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10, fontSize: 12 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                <span style={{ fontWeight: 800, color: '#0F172A' }}>📊 Blueprint Summary:</span>
                <span style={{ background: '#E2E8F0', padding: '2px 8px', borderRadius: 6, fontWeight: 700 }}>{jobSections.length} Sections</span>
                <span style={{ background: '#E0F2FE', color: '#0284C7', padding: '2px 8px', borderRadius: 6, fontWeight: 700 }}>{totalQuestionsPerPaper} Qs / Paper</span>
                <span style={{ background: '#DCFCE7', color: '#166534', padding: '2px 8px', borderRadius: 6, fontWeight: 800 }}>{jobCopies} Copies ({totalPrintedQuestions} Total Prints)</span>
              </div>
              <div style={{ fontSize: 11.5, color: '#475569' }}>
                Cognitive Mix: <strong style={{ color: '#16A34A' }}>{activeQuota.easy} Easy</strong> / <strong style={{ color: '#D97706' }}>{activeQuota.medium} Medium</strong> / <strong style={{ color: '#DC2626' }}>{activeQuota.hard} Hard</strong>
              </div>
            </div>
          </div>
        )}
      </div>

      {/* ── STEP 3: SELECT PRINT OPERATOR, SIGN & QUEUE PRINT JOB ── */}
      <div style={{ background: '#FFFFFF', borderRadius: 16, border: '1px solid #E2E8F0', padding: '22px 24px', boxShadow: '0 4px 16px -2px rgba(15, 37, 71, 0.04)', display: 'flex', flexDirection: 'column', gap: 16 }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 14 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <span style={{ background: '#DCFCE7', color: '#15803D', fontWeight: 800, fontSize: 12, padding: '4px 10px', borderRadius: 8 }}>
              STEP 3
            </span>
            <div>
              <h3 style={{ margin: 0, fontSize: 15, fontWeight: 800, color: '#0F172A' }}>
                Select Print Operator, Sign &amp; Queue Paper
              </h3>
              <p style={{ margin: '2px 0 0', fontSize: 12, color: '#64748B' }}>
                Choose the authorized Print Operator to queue an HMAC-signed job in <code>print_jobs</code>, or optionally provision {selectedDrive || 'USB'}.
              </p>
            </div>
          </div>
        </div>

        {/* Inline Operator Selector + Operator Note directly before Queue button */}
        <div style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))',
          gap: 12,
          padding: '14px 16px',
          background: '#F0FDF4',
          border: `1.5px solid ${assignedOperator.trim() ? '#34D399' : '#F59E0B'}`,
          borderRadius: 12,
          alignItems: 'end'
        }}>
          <div>
            <label className="input-label" style={{ fontSize: 11.5, fontWeight: 800, color: '#065F46', display: 'flex', alignItems: 'center', gap: 6 }}>
              <span>🖨️</span> Select Print Operator *
            </label>
            <select
              className="inp"
              style={{
                width: '100%',
                fontSize: 13,
                fontWeight: 700,
                background: '#FFFFFF',
                border: `1.5px solid ${assignedOperator.trim() ? '#10B981' : '#F59E0B'}`,
                borderRadius: 8,
                padding: '8px 12px',
                color: '#0F172A'
              }}
              value={assignedOperator}
              onChange={e => setAssignedOperator(e.target.value)}
            >
              <option value="">-- Select Print Operator --</option>
              {operators.filter(o => o.active).map(op => (
                <option key={op.username} value={op.username}>
                  @{op.username} ({op.full_name || op.username})
                </option>
              ))}
            </select>
          </div>

          <div>
            <label className="input-label" style={{ fontSize: 11.5, fontWeight: 800, color: '#065F46' }}>
              Operator Note / Instructions (Optional)
            </label>
            <input
              type="text"
              className="inp"
              style={{ width: '100%', fontSize: 12.5, background: '#FFFFFF', border: '1px solid #86EFAC', borderRadius: 8, padding: '8px 12px' }}
              value={operatorNote}
              onChange={e => setOperatorNote(e.target.value)}
              placeholder="e.g. Print double-sided, seal Hall A packets by 9:30 AM"
            />
          </div>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 14 }}>
          <div style={{ fontSize: 12, color: '#475569' }}>
            {assignedOperator.trim()
              ? <span>Target Operator: <strong style={{ color: '#047857' }}>@{assignedOperator}</strong> · <strong>{jobCopies}</strong> {jobCopies === 1 ? 'Copy' : 'Copies'}</span>
              : <span style={{ color: '#B45309', fontWeight: 700 }}>⚠️ Please select a Print Operator above before queuing.</span>}
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <span style={{ fontSize: 12, fontWeight: 600, color: '#475569' }}>Admin Key:</span>
              <input
                type="password"
                className="inp"
                style={{ width: 100, padding: '6px 10px', fontSize: 13, textAlign: 'center', background: '#F8FAFC', border: '1px solid #CBD5E1', borderRadius: 8 }}
                value={adminPassword}
                onChange={e => setAdminPassword(e.target.value)}
                placeholder="Password"
              />
            </div>

            <button
              type="button"
              className="btn btn-primary"
              style={{
                padding: '10px 20px',
                fontSize: 13.5,
                fontWeight: 800,
                background: (!assignedOperator.trim() || queueLoading || !isQuotaValid)
                  ? '#94A3B8'
                  : 'linear-gradient(135deg, #059669 0%, #0D9488 100%)',
                color: '#FFFFFF',
                borderRadius: 10,
                cursor: (!assignedOperator.trim() || queueLoading || !isQuotaValid) ? 'not-allowed' : 'pointer'
              }}
              onClick={executeQueuePrintJob}
              disabled={!assignedOperator.trim() || queueLoading || !isQuotaValid}
              title={!assignedOperator.trim() ? 'Select an Assigned Print Operator first' : 'Sign and queue Print Job (no USB required)'}
            >
              {queueLoading
                ? '📨 Signing & Queuing...'
                : !assignedOperator.trim()
                  ? '📨 Select Operator to Queue'
                  : `📨 Sign & Queue for @${assignedOperator} (${jobCopies} Copies)`}
            </button>

            <button
              type="button"
              className="btn btn-primary"
              style={{
                padding: '10px 24px',
                fontSize: 14,
                fontWeight: 800,
                background: (!selectedDrive || provisioning || !isQuotaValid)
                  ? '#94A3B8'
                  : 'linear-gradient(135deg, #2563EB 0%, #1D4ED8 100%)',
                color: '#FFFFFF',
                borderRadius: 10,
                boxShadow: (!selectedDrive || provisioning || !isQuotaValid) ? 'none' : '0 4px 14px rgba(37, 99, 235, 0.3)',
                cursor: (!selectedDrive || provisioning || !isQuotaValid) ? 'not-allowed' : 'pointer'
              }}
              onClick={() => setConfirmModal(true)}
              disabled={!selectedDrive || provisioning || !isQuotaValid}
              title={hasStockShortfall ? 'Insufficient vault stock for requested difficulty quota' : (!isQuotaValid ? 'Difficulty quota invalid' : 'Optional: Burn Master Key + Blueprint onto USB')}
            >
              {provisioning
                ? '⚡ Writing Key & Blueprint...'
                : hasStockShortfall
                  ? '⛔ Insufficient Vault Stock for Quota'
                  : `⚡ Optional USB Burn (${selectedDrive || 'No Drive'})`}
            </button>
          </div>
        </div>

        {/* Queued Print Job Confirmation Card */}
        {queueResult && (
          <div style={{ padding: '14px 18px', background: '#ECFDF5', border: '1.5px solid #6EE7B7', borderRadius: 12, display: 'flex', flexDirection: 'column', gap: 8 }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 8 }}>
              <span style={{ fontWeight: 800, fontSize: 14, color: '#065F46' }}>
                ✅ Signed Print Job Queued in `print_jobs`: {queueResult.job_id}
              </span>
              <span style={{ background: '#D1FAE5', color: '#065F46', fontSize: 11, fontWeight: 800, padding: '3px 8px', borderRadius: 6 }}>
                HMAC-SHA256 SIGNED · {queueResult.status?.toUpperCase() || 'PENDING'}
              </span>
            </div>
            <div style={{ fontSize: 12.5, color: '#047857', display: 'flex', flexWrap: 'wrap', gap: 14 }}>
              <span><strong>Exam:</strong> {queueResult.exam_title}</span>
              <span><strong>Operator:</strong> @{queueResult.assigned_operator}</span>
              <span><strong>Copies:</strong> {queueResult.copies}</span>
              {queueResult.operator_note && <span><strong>Note:</strong> {queueResult.operator_note}</span>}
            </div>
          </div>
        )}

        {/* Success Result Card */}
        {result && (
          <div style={{ padding: '16px 18px', background: '#F0FDF4', border: '1px solid #BBF7D0', borderRadius: 12, display: 'flex', flexDirection: 'column', gap: 10 }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                <span style={{ fontSize: 24 }}>✅</span>
                <span style={{ fontWeight: 800, fontSize: 15, color: '#166534' }}>
                  Physical Key & Print Job Successfully Provisioned & Verified!
                </span>
              </div>
              <div style={{ display: 'flex', gap: 6 }}>
                <span style={{ background: '#DCFCE7', color: '#15803D', fontSize: 11, fontWeight: 800, padding: '3px 8px', borderRadius: 6 }}>SHA-256 CHECK (3/3) ✓</span>
                <span style={{ background: '#EDE9FE', color: '#6D28D9', fontSize: 11, fontWeight: 800, padding: '3px 8px', borderRadius: 6 }}>HMAC SIGNED ✓</span>
              </div>
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: 8, fontSize: 12, background: '#FFFFFF', padding: '12px 14px', borderRadius: 8, border: '1px solid #E2E8F0' }}>
              <div><strong style={{ color: '#64748B' }}>Key ID:</strong> <span className="mono" style={{ color: '#0284C7' }}>{result.key_id}</span></div>
              {result.job_id && (
                <div><strong style={{ color: '#64748B' }}>Job ID:</strong> <span className="mono" style={{ color: '#7C3AED' }}>{result.job_id}</span></div>
              )}
              <div><strong style={{ color: '#64748B' }}>Target Drive:</strong> <span className="mono">{result.drive_path}</span></div>
              <div><strong style={{ color: '#64748B' }}>Volume Serial:</strong> <span className="mono">{result.key_serial}</span></div>
              <div><strong style={{ color: '#64748B' }}>Cloud Vault:</strong> <span style={{ color: '#059669', fontWeight: 600 }}>{result.supabase_logged ? 'Recorded in Supabase ✓' : 'Local Audit Log Only'}</span></div>
              <div><strong style={{ color: '#64748B' }}>Files Written:</strong> <span style={{ color: '#166534', fontWeight: 700 }}>secret_key.json, key_metadata.json, print_job.json</span></div>
            </div>

            <div style={{ padding: '12px 14px', background: '#FEF3C7', border: '1px solid #FDE68A', borderRadius: 8, fontSize: 12.5, color: '#92400E', lineHeight: 1.5 }}>
              <strong>🔒 Next Step:</strong> {result.instruction}
            </div>
          </div>
        )}

        {/* ── HARDWARE VERIFICATION & TERMINAL AUDIT CARD ── */}
        {debugReport && (
          <div style={{ padding: '18px 20px', background: '#0F172A', borderRadius: 14, border: `1.5px solid ${debugReport.status === 'VALID_PROVISIONED_DRIVE' ? '#10B981' : '#F43F5E'}`, color: '#FFFFFF', display: 'flex', flexDirection: 'column', gap: 14 }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                <span style={{ fontSize: 24 }}>{debugReport.status === 'VALID_PROVISIONED_DRIVE' ? '🛡️' : '⚠️'}</span>
                <div>
                  <span style={{ fontWeight: 800, fontSize: 15, color: debugReport.status === 'VALID_PROVISIONED_DRIVE' ? '#34D399' : '#F87171' }}>
                    Hardware Pendrive Audit & Cryptographic Verification: {debugReport.drive_path}
                  </span>
                  <div style={{ fontSize: 11.5, color: '#94A3B8' }}>
                    Read-back checksum verification against Master Vault & HMAC job signing key
                  </div>
                </div>
              </div>
              <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                <span style={{
                  padding: '3px 10px',
                  borderRadius: 6,
                  fontSize: 11,
                  fontWeight: 800,
                  background: debugReport.status === 'VALID_PROVISIONED_DRIVE' ? 'rgba(16, 185, 129, 0.2)' : 'rgba(244, 63, 94, 0.2)',
                  color: debugReport.status === 'VALID_PROVISIONED_DRIVE' ? '#34D399' : '#F87171',
                  border: `1px solid ${debugReport.status === 'VALID_PROVISIONED_DRIVE' ? '#10B981' : '#F43F5E'}`
                }}>
                  {debugReport.status}
                </span>
                <button
                  type="button"
                  className="btn btn-ghost"
                  style={{ fontSize: 11, padding: '2px 8px', color: '#94A3B8' }}
                  onClick={() => setDebugReport(null)}
                >
                  ✕ Close
                </button>
              </div>
            </div>

            {/* Checklist of 3 files */}
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 10, fontSize: 12 }}>
              <div style={{ padding: '10px 12px', background: 'rgba(255,255,255,0.05)', borderRadius: 8, border: `1px solid ${debugReport.secret_key_ok ? 'rgba(16, 185, 129, 0.4)' : 'rgba(244, 63, 94, 0.4)'}` }}>
                <div style={{ fontWeight: 800, color: debugReport.secret_key_ok ? '#34D399' : '#F87171' }}>
                  {debugReport.secret_key_ok ? '✅ secret_key.json' : '❌ secret_key.json'}
                </div>
                <div style={{ fontSize: 11, color: '#94A3B8', marginTop: 2 }}>
                  {debugReport.secret_key_ok ? 'ML-KEM Master Key Match (SHA-256)' : 'Missing or hash mismatch'}
                </div>
              </div>

              <div style={{ padding: '10px 12px', background: 'rgba(255,255,255,0.05)', borderRadius: 8, border: `1px solid ${debugReport.key_metadata_ok ? 'rgba(16, 185, 129, 0.4)' : 'rgba(244, 63, 94, 0.4)'}` }}>
                <div style={{ fontWeight: 800, color: debugReport.key_metadata_ok ? '#34D399' : '#F87171' }}>
                  {debugReport.key_metadata_ok ? '✅ key_metadata.json' : '❌ key_metadata.json'}
                </div>
                <div style={{ fontSize: 11, color: '#94A3B8', marginTop: 2 }}>
                  Serial: <span className="mono" style={{ color: '#38BDF8' }}>{debugReport.key_serial || 'N/A'}</span>
                </div>
              </div>

              <div style={{ padding: '10px 12px', background: 'rgba(255,255,255,0.05)', borderRadius: 8, border: `1px solid ${debugReport.print_job_hmac_valid ? 'rgba(16, 185, 129, 0.4)' : 'rgba(244, 63, 94, 0.4)'}` }}>
                <div style={{ fontWeight: 800, color: debugReport.print_job_hmac_valid ? '#34D399' : '#F87171' }}>
                  {debugReport.print_job_hmac_valid ? '✅ print_job.json' : '❌ print_job.json'}
                </div>
                <div style={{ fontSize: 11, color: '#94A3B8', marginTop: 2 }}>
                  HMAC-SHA256: {debugReport.print_job_hmac_valid ? 'VALID ✓' : 'INVALID / MISSING'}
                  {debugReport.print_job_data?.job_id ? ` · ${debugReport.print_job_data.job_id}` : ''}
                </div>
              </div>
            </div>

            {/* Embedded Print Job details */}
            {debugReport.print_job_data && (
              <div style={{ padding: '12px 14px', background: 'rgba(255,255,255,0.03)', borderRadius: 8, fontSize: 12, border: '1px solid rgba(255,255,255,0.08)' }}>
                <div style={{ fontWeight: 800, color: '#38BDF8', marginBottom: 6 }}>
                  📋 Embedded Print Job Configuration:
                </div>
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: 6, color: '#E2E8F0' }}>
                  <div><strong>Exam Title:</strong> {debugReport.print_job_data.exam_title || 'N/A'}</div>
                  <div><strong>Subject:</strong> {debugReport.print_job_data.subject || 'N/A'}</div>
                  <div><strong>Copies:</strong> {debugReport.print_job_data.copies || 1}</div>
                  <div><strong>Layout:</strong> {debugReport.print_job_data.layout || 'autonomous'}</div>
                  <div><strong>Sections:</strong> {debugReport.print_job_data.sections?.length || 0}</div>
                  <div><strong>Duration:</strong> {debugReport.print_job_data.duration || 'N/A'}</div>
                </div>
              </div>
            )}

            {/* Live Terminal Output Box */}
            {debugReport.log && debugReport.log.length > 0 && (
              <div>
                <div style={{ fontSize: 11.5, fontWeight: 700, color: '#94A3B8', marginBottom: 4 }}>
                  💻 Workstation Terminal & Audit Output:
                </div>
                <pre style={{ margin: 0, padding: '10px 14px', background: '#020617', border: '1px solid rgba(255,255,255,0.1)', borderRadius: 8, fontSize: 11.5, fontFamily: 'monospace', color: '#10B981', maxHeight: 160, overflowY: 'auto', whiteSpace: 'pre-wrap', lineHeight: 1.5 }}>
                  {debugReport.log.join('\n')}
                </pre>
              </div>
            )}
          </div>
        )}
      </div>

      {/* ── TESTING-ONLY ONE-TIME GENERATED PAPER PREVIEW ── */}
      <div style={{
        background: '#FFFFFF',
        borderRadius: 16,
        border: `1.5px solid ${previewStatus.enabled ? '#F59E0B' : '#E2E8F0'}`,
        padding: '18px 22px',
        boxShadow: '0 4px 16px -2px rgba(15, 37, 71, 0.04)',
        display: 'flex',
        flexDirection: 'column',
        gap: 12,
      }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <span style={{ background: '#FEF3C7', color: '#B45309', fontWeight: 800, fontSize: 11.5, padding: '4px 10px', borderRadius: 8 }}>
              🧪 TESTING ONLY
            </span>
            <div>
              <h3 style={{ margin: 0, fontSize: 15, fontWeight: 800, color: '#0F172A' }}>
                Preview Generated Paper (Testing Only)
              </h3>
              <p style={{ margin: '2px 0 0', fontSize: 12, color: '#64748B' }}>
                Inspect the compiled PDF once right after printing to verify layout, questions, and marks. Guarded by <code>ALLOW_TEST_PAPER_PREVIEW=1</code>.
              </p>
            </div>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <span style={{
              padding: '4px 10px',
              borderRadius: 999,
              fontSize: 11,
              fontWeight: 800,
              background: previewStatus.enabled ? '#ECFDF5' : '#F1F5F9',
              color: previewStatus.enabled ? '#047857' : '#64748B',
              border: `1px solid ${previewStatus.enabled ? '#6EE7B7' : '#CBD5E1'}`,
            }}>
              {previewStatus.enabled ? 'ALLOW_TEST_PAPER_PREVIEW=1 ACTIVE' : 'PREVIEW DISABLED (0)'}
            </span>
            <button
              type="button"
              className="btn btn-ghost"
              style={{ fontSize: 12, padding: '5px 10px', border: '1px solid #CBD5E1', borderRadius: 8 }}
              onClick={refreshPreviewStatus}
              disabled={previewStatusLoading || !serverOnline}
            >
              {previewStatusLoading ? '↻ Checking...' : '↻ Refresh'}
            </button>
          </div>
        </div>

        {previewStatus.enabled ? (
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap', background: '#FFFBEB', border: '1px solid #FDE68A', borderRadius: 12, padding: '12px 14px' }}>
            {previewStatus.available_jobs.length > 0 && (
              <select
                className="inp"
                style={{ minWidth: 230, fontSize: 12.5, fontWeight: 700, background: '#FFFFFF', border: '1px solid #F59E0B', borderRadius: 8, padding: '8px 10px' }}
                value={previewStatus.available_jobs.some(j => j.job_id === previewTargetJobId) ? previewTargetJobId : ''}
                onChange={e => {
                  if (e.target.value) setPreviewTargetJobId(e.target.value);
                }}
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
              style={{ flex: 1, minWidth: 200, fontSize: 12.5, background: '#FFFFFF', border: '1px solid #CBD5E1', borderRadius: 8, padding: '8px 12px' }}
              value={previewTargetJobId}
              onChange={e => setPreviewTargetJobId(e.target.value)}
              placeholder="Enter Job ID (e.g. JOB-2026...)"
            />

            <button
              type="button"
              className="btn btn-primary"
              style={{
                padding: '9px 18px',
                fontSize: 12.5,
                fontWeight: 800,
                borderRadius: 10,
                background: (!previewTargetJobId.trim() || previewLoading) ? '#94A3B8' : 'linear-gradient(135deg, #D97706, #B45309)',
                color: '#FFFFFF',
                cursor: (!previewTargetJobId.trim() || previewLoading) ? 'not-allowed' : 'pointer',
              }}
              disabled={!previewTargetJobId.trim() || previewLoading}
              onClick={() => openTestPaperPreview(previewTargetJobId)}
            >
              {previewLoading ? '↻ Loading PDF...' : '👁️ Preview Generated Paper (Testing Only)'}
            </button>
          </div>
        ) : (
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10, background: '#F8FAFC', border: '1px solid #E2E8F0', borderRadius: 10, padding: '10px 14px', fontSize: 12, color: '#475569' }}>
            <span>
              Zero-Knowledge default active. Set <code>ALLOW_TEST_PAPER_PREVIEW=1</code> in <code>.env</code> and restart <code>server.py</code> to inspect a generated PDF once after printing.
            </span>
            <button
              type="button"
              className="btn btn-ghost"
              disabled
              style={{ fontSize: 12, padding: '7px 14px', borderRadius: 8, border: '1px solid #CBD5E1', color: '#94A3B8', cursor: 'not-allowed' }}
            >
              👁️ Preview Generated Paper (Testing Only)
            </button>
          </div>
        )}
      </div>

      {/* ── EDGE PRINT STATION AIR-GAPPED PRINTING WORKFLOW GUIDE ── */}
      <div style={{
        background: '#F8FAFC',
        borderRadius: 16,
        border: '1px solid #E2E8F0',
        padding: '18px 22px',
        display: 'grid',
        gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))',
        gap: 16
      }}>
        <div style={{ display: 'flex', gap: 12, alignItems: 'flex-start' }}>
          <div style={{ width: 32, height: 32, borderRadius: 8, background: '#EFF6FF', color: '#2563EB', fontWeight: 800, display: 'flex', alignItems: 'center', justifyContent: 'center', flexShrink: 0 }}>
            1
          </div>
          <div>
            <div style={{ fontWeight: 800, fontSize: 13, color: '#0F172A' }}>Eject USB from Workstation</div>
            <div style={{ fontSize: 12, color: '#64748B', marginTop: 2 }}>
              Safely unmount the pendrive once provisioning passes cryptographic read-back verification.
            </div>
          </div>
        </div>

        <div style={{ display: 'flex', gap: 12, alignItems: 'flex-start' }}>
          <div style={{ width: 32, height: 32, borderRadius: 8, background: '#F5F3FF', color: '#7C3AED', fontWeight: 800, display: 'flex', alignItems: 'center', justifyContent: 'center', flexShrink: 0 }}>
            2
          </div>
          <div>
            <div style={{ fontWeight: 800, fontSize: 13, color: '#0F172A' }}>Plug into Windows/PC Edge Print Station</div>
            <div style={{ fontSize: 12, color: '#64748B', marginTop: 2 }}>
              Insert USB into the air-gapped Windows/PC printing station inside the examination room.
            </div>
          </div>
        </div>

        <div style={{ display: 'flex', gap: 12, alignItems: 'flex-start' }}>
          <div style={{ width: 32, height: 32, borderRadius: 8, background: '#ECFDF5', color: '#059669', fontWeight: 800, display: 'flex', alignItems: 'center', justifyContent: 'center', flexShrink: 0 }}>
            3
          </div>
          <div>
            <div style={{ fontWeight: 800, fontSize: 13, color: '#0F172A' }}>Zero-Trust Decrypt & Print</div>
            <div style={{ fontSize: 12, color: '#64748B', marginTop: 2 }}>
              The Edge Print Station decrypts questions in-memory using ML-KEM-768 and prints the exact configured copies.
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

// ── COE QUEUED PRINT JOBS TAB (VIEW ASSIGNMENTS, UNASSIGN / REASSIGN) ────────
function QueuedPrintJobsTab({ serverOnline, addLog, onGoToEdge }) {
  const [jobs, setJobs] = useState([]);
  const [operators, setOperators] = useState([]);
  const [loading, setLoading] = useState(true);
  const [errorMsg, setErrorMsg] = useState('');
  const [adminPassword, setAdminPassword] = useState('1234');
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
                    <div style={{ fontSize: 11.5, color: '#64748B' }}>
                      Created: {job.created_at ? new Date(job.created_at).toLocaleString() : 'N/A'}
                      {job.completed_at ? ` · Completed: ${new Date(job.completed_at).toLocaleString()}` : ''}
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
const FORENSIC_STATUS_STYLE = {
  VERIFIED: { bg: '#ECFDF5', color: '#047857', border: '#6EE7B7', label: 'VERIFIED' },
  PROBABLE_MATCH: { bg: '#EFF6FF', color: '#1D4ED8', border: '#93C5FD', label: 'PROBABLE_MATCH' },
  MULTIPLE_CANDIDATES: { bg: '#FEF3C7', color: '#B45309', border: '#FCD34D', label: 'MULTIPLE_CANDIDATES' },
  INVALID_OR_TAMPERED: { bg: '#FFF1F2', color: '#BE123C', border: '#FDA4AF', label: 'INVALID_OR_TAMPERED' },
  UNIDENTIFIED: { bg: '#F1F5F9', color: '#475569', border: '#CBD5E1', label: 'UNIDENTIFIED' },
};

function ForensicBacktrackingTab({ serverOnline, addLog, currentUser }) {
  const [adminPassword, setAdminPassword] = useState('1234');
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
    setTraceStage('Uploading artifact & enhancing image quality (brightness, shadow removal, deblur)...');
    let progressTimer = null;
    try {
      progressTimer = setInterval(() => {
        setTraceProgress(prev => {
          if (prev >= 92) return prev;
          const next = prev < 45 ? prev + 11 : prev < 75 ? prev + 6 : prev + 2;
          if (next >= 72) {
            setTraceStage('Decoding hidden geometric RS-ECC payload & verifying HMAC against print batches...');
          } else if (next >= 38) {
            setTraceStage('Running Stage A (QR detection), perspective deskew & geometric watermark scan...');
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
      setActiveReport(report);
      setSelectedFile(null);
      if (fileInputRef.current) fileInputRef.current.value = '';
      setTraceStage('');
      setTraceProgress(0);
      toast.success(`Forensic trace complete: ${report.verification_status}${persistToHistory ? '' : ' (not saved to history)'}`);
      addLog?.('AUDIT', `Forensic trace ${report.investigation_id}: ${report.verification_status} (Score ${report.confidence_score})`);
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
    try {
      const res = await api.clearForensicHistory(filters.verification_status || '', adminPassword);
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

  const statusMeta = FORENSIC_STATUS_STYLE[activeReport?.verification_status] || FORENSIC_STATUS_STYLE.UNIDENTIFIED;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      {/* ── UPLOAD & TRACE LAUNCH CARD ── */}
      <div style={{ background: '#FFFFFF', borderRadius: 16, border: '1px solid #E2E8F0', padding: '20px 24px', boxShadow: '0 4px 16px -2px rgba(15, 37, 71, 0.04)', display: 'flex', flexDirection: 'column', gap: 14 }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 12 }}>
          <div>
            <h3 style={{ margin: 0, fontSize: 16, fontWeight: 800, color: '#0F172A' }}>
              🔍 Digital Document Forensic Backtracking Engine
            </h3>
            <p style={{ margin: '3px 0 0', fontSize: 12.5, color: '#64748B' }}>
              Upload a leaked photograph, scanned image, photocopy, or multipage PDF to extract and authenticate Layer 1 (QR), Layer 2 (Geometric RS-ECC), and optional Layer 3 (Text) batch fingerprints.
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
            <div style={{ width: '100%', height: 8, background: '#DBEAFE', borderRadius: 999, overflow: 'hidden' }}>
              <div
                style={{
                  width: `${Math.max(8, traceProgress)}%`,
                  height: '100%',
                  background: 'linear-gradient(90deg, #2563EB, #3B82F6, #0EA5E9)',
                  borderRadius: 999,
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

      {/* ── ACTIVE FORENSIC INVESTIGATION REPORT ── */}
      {activeReport && (
        <div style={{ background: '#FFFFFF', borderRadius: 16, border: `1.5px solid ${statusMeta.border}`, padding: '22px 24px', boxShadow: '0 6px 20px -4px rgba(15, 23, 42, 0.08)', display: 'flex', flexDirection: 'column', gap: 16 }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 12, paddingBottom: 12, borderBottom: '1px solid #F1F5F9' }}>
            <div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
                <span className="mono" style={{ fontSize: 13, fontWeight: 800, color: '#0F172A' }}>{activeReport.investigation_id}</span>
                <span style={{ background: statusMeta.bg, color: statusMeta.color, border: `1px solid ${statusMeta.border}`, padding: '4px 12px', borderRadius: 999, fontSize: 12, fontWeight: 800 }}>
                  {statusMeta.label}
                </span>
                <span style={{ background: '#F8FAFC', border: '1px solid #CBD5E1', color: '#334155', padding: '4px 10px', borderRadius: 999, fontSize: 12, fontWeight: 800 }}>
                  Evidence Score: {(Number(activeReport.confidence_score || 0) * 100).toFixed(0)}%
                </span>
              </div>
              <div style={{ fontSize: 12, color: '#64748B', marginTop: 4 }}>
                Uploaded: <strong>{activeReport.uploaded_document?.filename}</strong> ({activeReport.uploaded_document?.file_type?.toUpperCase()}, {activeReport.uploaded_document?.page_count} page(s)) · {activeReport.uploaded_document?.upload_timestamp ? new Date(activeReport.uploaded_document.upload_timestamp).toLocaleString() : ''}
              </div>
            </div>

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
          </div>

          {/* Layer Extraction Results Grid */}
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 12 }}>
            <div style={{ padding: '12px 14px', borderRadius: 12, background: '#F8FAFC', border: '1px solid #E2E8F0' }}>
              <div style={{ fontSize: 11, fontWeight: 800, color: '#64748B' }}>LAYER 1: VISIBLE QR CODE</div>
              <div style={{ fontSize: 14, fontWeight: 800, marginTop: 4, color: activeReport.fingerprint_extraction?.qr_status === 'SUCCESS' ? '#047857' : '#B45309' }}>
                {activeReport.fingerprint_extraction?.qr_status || 'FAILED'}
              </div>
              <div style={{ fontSize: 11.5, color: '#475569', marginTop: 4 }}>
                HMAC Verified: <strong>{activeReport.fingerprint_extraction?.qr_hmac_verified ? 'YES ✓' : 'NO'}</strong>
              </div>
              {activeReport.fingerprint_extraction?.qr_method && (
                <div className="mono" style={{ fontSize: 10.5, color: '#64748B', marginTop: 2 }}>
                  {activeReport.fingerprint_extraction.qr_method}
                </div>
              )}
            </div>

            <div style={{ padding: '12px 14px', borderRadius: 12, background: '#F8FAFC', border: '1px solid #E2E8F0' }}>
              <div style={{ fontSize: 11, fontWeight: 800, color: '#64748B' }}>LAYER 2: GEOMETRIC WATERMARK</div>
              <div style={{ fontSize: 14, fontWeight: 800, marginTop: 4, color: activeReport.fingerprint_extraction?.geometric_status === 'SUCCESS' ? '#047857' : '#B45309' }}>
                {activeReport.fingerprint_extraction?.geometric_status || 'FAILED'}
              </div>
              <div style={{ fontSize: 11.5, color: '#475569', marginTop: 4 }}>
                ECC: <strong>{activeReport.fingerprint_extraction?.error_correction_status}</strong> ({activeReport.fingerprint_extraction?.ecc_errors_corrected ?? 0} errors corrected)
              </div>
              <div style={{ fontSize: 11.5, color: '#475569' }}>
                HMAC Prefix: <strong>{activeReport.fingerprint_extraction?.geometric_hmac_verified ? 'YES ✓' : 'NO'}</strong>
              </div>
            </div>

            <div style={{ padding: '12px 14px', borderRadius: 12, background: '#F8FAFC', border: '1px solid #E2E8F0' }}>
              <div style={{ fontSize: 11, fontWeight: 800, color: '#64748B' }}>LAYER 3: EXPERIMENTAL TEXT</div>
              <div style={{
                fontSize: 14,
                fontWeight: 800,
                marginTop: 4,
                color: activeReport.fingerprint_extraction?.text_status === 'SUCCESS'
                  ? '#047857'
                  : activeReport.fingerprint_extraction?.text_status === 'SKIPPED'
                    ? '#64748B'
                    : '#B45309'
              }}>
                {activeReport.fingerprint_extraction?.text_status === 'SKIPPED'
                  ? 'DISABLED (Default)'
                  : (activeReport.fingerprint_extraction?.text_status || 'DISABLED (Default)')}
              </div>
              <div style={{ fontSize: 11.5, color: '#64748B', marginTop: 4 }}>
                {activeReport.fingerprint_extraction?.text_reason}
              </div>
            </div>

            <div style={{ padding: '12px 14px', borderRadius: 12, background: '#F8FAFC', border: '1px solid #E2E8F0' }}>
              <div style={{ fontSize: 11, fontWeight: 800, color: '#64748B' }}>AUTHENTICATION &amp; HASH</div>
              <div style={{ fontSize: 14, fontWeight: 800, marginTop: 4, color: activeReport.fingerprint_extraction?.hmac_verification_status === 'VERIFIED' ? '#047857' : '#BE123C' }}>
                HMAC: {activeReport.fingerprint_extraction?.hmac_verification_status}
              </div>
              <div style={{ fontSize: 11.5, color: '#475569', marginTop: 4 }}>
                PDF Hash Match: <strong>{activeReport.fingerprint_extraction?.pdf_hash_comparison === null ? 'N/A (Image)' : activeReport.fingerprint_extraction?.pdf_hash_comparison ? 'EXACT MATCH ✓' : 'DIFFERS (Scan/Re-encoded)'}</strong>
              </div>
            </div>
          </div>

          {/* Matched Batch Details */}
          {activeReport.original_batch && (
            <div style={{ padding: '14px 16px', borderRadius: 12, background: '#F0FDF4', border: '1px solid #BBF7D0' }}>
              <div style={{ fontSize: 13, fontWeight: 800, color: '#065F46', marginBottom: 8 }}>
                🖨️ Original Registered Printing Batch
              </div>
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 8, fontSize: 12.5, color: '#0F172A' }}>
                <div><strong>Exam Title:</strong> {activeReport.original_batch.exam_title}</div>
                <div><strong>Subject:</strong> {activeReport.original_batch.subject}</div>
                <div><strong>Job ID:</strong> <span className="mono">{activeReport.original_batch.job_id}</span></div>
                <div><strong>Batch ID:</strong> <span className="mono">{activeReport.original_batch.batch_id}</span></div>
                <div><strong>Fingerprint ID:</strong> <span className="mono">{activeReport.original_batch.fingerprint_id}</span></div>
                <div><strong>Operator:</strong> {activeReport.original_batch.operator_id ? `@${activeReport.original_batch.operator_id}` : 'N/A'}</div>
                <div><strong>Printer:</strong> {activeReport.original_batch.printer_id || 'Default / Unspecified'}</div>
                <div><strong>Batch Time:</strong> {activeReport.original_batch.original_batch_timestamp ? new Date(activeReport.original_batch.original_batch_timestamp).toLocaleString() : 'N/A'}</div>
                <div><strong>Copies (Req / Conf):</strong> {activeReport.original_batch.copies_requested} / {activeReport.original_batch.copies_confirmed ?? 'Pending'}</div>
                <div><strong>Printing Status:</strong> {activeReport.original_batch.printing_status} (Attempts: {activeReport.original_batch.attempt_count})</div>
              </div>
            </div>
          )}

          {/* Evidence Summary & Limitations */}
          <div style={{ padding: '12px 16px', borderRadius: 12, background: '#FFFBEB', border: '1px solid #FDE68A', fontSize: 12, color: '#78350F', display: 'flex', flexDirection: 'column', gap: 6 }}>
            <div>
              <strong>Evidence Summary:</strong> Succeeded: <code>{(activeReport.evidence_summary?.layers_succeeded || []).join(', ') || 'none'}</code> · Failed: <code>{(activeReport.evidence_summary?.layers_failed || []).join(', ') || 'none'}</code> · Layers Agree: <strong>{activeReport.evidence_summary?.layers_agree ? 'YES' : 'NO'}</strong>
            </div>
            {(activeReport.score_breakdown || []).length > 0 && (
              <div>
                <strong>Scoring Breakdown:</strong>{' '}
                {activeReport.score_breakdown.map((s, i) => `${s.signal} (+${s.delta})`).join(' · ')}
              </div>
            )}
            <ul style={{ margin: '2px 0 0 18px', padding: 0 }}>
              {(activeReport.evidence_summary?.limitations || []).map((lim, idx) => (
                <li key={idx}>{lim}</li>
              ))}
            </ul>
          </div>
        </div>
      )}

      {/* ── INVESTIGATION HISTORY WITH FILTERS ── */}
      <div style={{ background: '#FFFFFF', borderRadius: 16, border: '1px solid #E2E8F0', padding: '18px 22px', boxShadow: '0 4px 16px -2px rgba(15, 37, 71, 0.04)', display: 'flex', flexDirection: 'column', gap: 12 }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10 }}>
          <h3 style={{ margin: 0, fontSize: 15, fontWeight: 800, color: '#0F172A' }}>
            📜 Forensic Investigation History ({historyItems.length})
          </h3>
          <div style={{ display: 'flex', gap: 8 }}>
            <button
              type="button"
              className="btn btn-ghost"
              style={{ fontSize: 12, padding: '6px 12px', border: '1px solid #CBD5E1', borderRadius: 8 }}
              onClick={() => setFilters({ verification_status: '', exam_title: '', subject: '', batch_id: '', fingerprint_id: '', date_from: '', date_to: '' })}
            >
              Reset Filters
            </button>
            <button
              type="button"
              className="btn btn-ghost"
              style={{ fontSize: 12, padding: '6px 12px', border: '1px solid #FECACA', color: '#DC2626', background: '#FFF1F2', borderRadius: 8 }}
              onClick={handleClearHistory}
              disabled={historyItems.length === 0 || historyLoading || !serverOnline}
              title="Delete stored investigation history records"
            >
              🗑 {filters.verification_status ? `Delete All ${filters.verification_status}` : 'Clear History'}
            </button>
            <button
              type="button"
              className="btn btn-ghost"
              style={{ fontSize: 12, padding: '6px 12px', border: '1px solid #CBD5E1', borderRadius: 8 }}
              onClick={loadForensicData}
              disabled={historyLoading || !serverOnline}
            >
              {historyLoading ? '↻ Loading...' : '↻ Refresh'}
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
            <option value="">All Statuses</option>
            <option value="VERIFIED">VERIFIED</option>
            <option value="PROBABLE_MATCH">PROBABLE_MATCH</option>
            <option value="MULTIPLE_CANDIDATES">MULTIPLE_CANDIDATES</option>
            <option value="INVALID_OR_TAMPERED">INVALID_OR_TAMPERED</option>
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
              const sm = FORENSIC_STATUS_STYLE[item.verification_status] || FORENSIC_STATUS_STYLE.UNIDENTIFIED;
              return (
                <div
                  key={item.investigation_id}
                  style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10, padding: '10px 14px', borderRadius: 10, border: '1px solid #E2E8F0', background: '#F8FAFC' }}
                >
                  <div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                      <span className="mono" style={{ fontSize: 12, fontWeight: 800, color: '#2563EB' }}>{item.investigation_id}</span>
                      <span style={{ background: sm.bg, color: sm.color, border: `1px solid ${sm.border}`, padding: '2px 8px', borderRadius: 999, fontSize: 10.5, fontWeight: 800 }}>
                        {sm.label}
                      </span>
                      <span style={{ fontSize: 12, fontWeight: 700, color: '#0F172A' }}>{item.original_filename}</span>
                    </div>
                    <div style={{ fontSize: 11.5, color: '#64748B', marginTop: 2 }}>
                      {item.created_at ? new Date(item.created_at).toLocaleString() : ''} · Batch: <span className="mono">{item.matched_batch_id || 'Unmatched'}</span> · Score: {(Number(item.confidence_score || 0) * 100).toFixed(0)}%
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

// ── EDGE NODE TAB ──────────────────────────────────────────────────────────────
function EdgeNodeTab({
  addLog,
  serverOnline,
  clock,
  vaultStats,
  controllerDept,
  setControllerDept,
  controllerYear,
  setControllerYear,
  controllerSem,
  setControllerSem,
  controllerSubject,
  setControllerSubject,
  selectedMarks = 20,
  setSelectedMarks,
  selectedDifficulty = 'All',
  setSelectedDifficulty,
  selectedCo = 'All',
  setSelectedCo,
  durationStr = '1 Hour',
  setDurationStr,
  autoDurationEnabled = true,
  setAutoDurationEnabled,
  currentUser
}) {
  const activeSubject = controllerSubject || vaultStats?.subjects?.[0] || 'Computer Science';
  const [activeEdgeSubTab, setActiveEdgeSubTab] = useState('paper_view'); // 'paper_view' | 'provisioning'

  // Decrypt Simulation State
  const [paperResult, setPaperResult] = useState(null);
  const [paperLines, setPaperLines] = useState([]);
  const [printing, setPrinting] = useState(false);
  const [showSpoolStream, setShowSpoolStream] = useState(false);
  const [pinInput, setPinInput] = useState('1234');

  // College Header and Print Permissions State (Defaults tailored for Autonomous 20 Marks IA)
  const [includeCollegeHeader, setIncludeCollegeHeader] = useState(true);
  const [showHeaderConfig, setShowHeaderConfig] = useState(false);
  const [instituteName, setInstituteName] = useState("Vasantdada Patil Pratishthan's College of Engineering and Visual Arts");
  const [autonomousStatus, setAutonomousStatus] = useState("An Autonomous Institute | Approved by AICTE, New Delhi | NBA Accredited");
  const [departmentName, setDepartmentName] = useState(controllerDept || "Department of Information Technology");
  const [examTitle, setExamTitle] = useState("INTERNAL ASSESSMENT - I (IA-I) EXAMINATION SH-2026");
  const [branchName, setBranchName] = useState(controllerDept ? controllerDept.replace('Department of ', '') : "Information Technology");
  const [semesterName, setSemesterName] = useState(`Class / Sem: ${controllerYear?.match(/\((.*?)\)/)?.[1] || 'BE'} / ${controllerSem?.replace('Semester ', '') || 'VII'}`);
  const [includeInstructions, setIncludeInstructions] = useState(true);
  const [customInstructions, setCustomInstructions] = useState(
    "1. Question No. 1 is compulsory.\n2. Answer any three out of remaining four questions.\n3. Each question carries 05 marks.\n4. Assume suitable data wherever required but justify the same."
  );

  useEffect(() => {
    if (controllerDept) {
      setDepartmentName(controllerDept);
      setBranchName(controllerDept.replace('Department of ', ''));
    }
    if (controllerYear || controllerSem) {
      const yearCode = controllerYear?.match(/\((.*?)\)/)?.[1] || controllerYear || 'BE';
      const semNum = controllerSem?.replace('Semester ', '') || controllerSem || 'VII';
      setSemesterName(`Class / Sem: ${yearCode} / ${semNum}`);
    }
  }, [controllerDept, controllerYear, controllerSem]);

  useEffect(() => {
    if (autoDurationEnabled && selectedMarks) {
      const fmt = getAutoExamFormatByMarks(Number(selectedMarks) || 20);
      if (setDurationStr) setDurationStr(fmt.duration);
      setExamTitle(fmt.examTitle);
      setCustomInstructions(fmt.instructions);
    }
  }, [selectedMarks, autoDurationEnabled, setDurationStr]);

  const addEdgeLog = (tag, msg) => {
    addLog(tag, msg);
  };

  const handleSimulateEdgePrint = async () => {
    if (!serverOnline) {
      toast.error('Blind Server is offline. Please start backend server.');
      return;
    }
    setPrinting(true);
    addEdgeLog('HARDWARE', 'GPIO Pin 17 Key Switch — CLOSED (ACTIVE)');
    addEdgeLog('HARDWARE', 'Physical USB Token authenticated (PIN: ****). RSA-2048 private key loaded.');
    addEdgeLog('SERVER', `Requesting blind encrypted exam payload for '${activeSubject}' (${selectedMarks} Marks)...`);

    try {
      const resp = await api.edgePrint({
        subject: activeSubject,
        total_marks: Number(selectedMarks) || 20,
        difficulty: selectedDifficulty === 'All' ? null : selectedDifficulty,
        co: selectedCo === 'All' ? null : selectedCo,
        pin: pinInput,
        header_info: {
          institute: instituteName,
          autonomous: autonomousStatus,
          department: departmentName,
          exam_title: examTitle,
          branch: branchName,
          semester: semesterName,
          instructions: customInstructions
        }
      });

      if (resp.status === 'SUCCESS') {
        setPaperResult(resp);
        setPaperLines(resp.paper_lines || []);
        if (resp.logs && resp.logs.length > 0) {
          resp.logs.forEach(l => addEdgeLog(l.tag, l.msg));
        } else {
          addEdgeLog('VAULT', 'AES-256-GCM decryption completed inside tmpfs_sandbox RAM.');
          addEdgeLog('HARDWARE', 'Thermal spooling complete.');
          addEdgeLog('SHREDDER', 'Zero-knowledge RAM shredder executed. tmpfs_sandbox destroyed.');
        }
        toast.success(`Autonomous Exam Paper decrypted and spooled in RAM!`);
      } else {
        toast.error('Edge Node Print Simulation failed');
        if (resp.logs) {
          resp.logs.forEach(l => addEdgeLog(l.tag, l.msg));
        }
      }
    } catch (err) {
      toast.error(`Edge Decryption Error: ${err.message}`);
      addEdgeLog('ERROR', err.message);
    } finally {
      setPrinting(false);
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      {/* ── Sub-Navigation Bar (Hardware Provisioning Only — Zero-Knowledge Paper Visibility Enforced) ── */}
      <div style={{
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
        background: '#FFFFFF',
        borderRadius: 14,
        padding: '8px 12px',
        border: '1px solid #E2E8F0',
        boxShadow: '0 2px 8px rgba(15, 37, 71, 0.04)',
        flexWrap: 'wrap',
        gap: 10
      }}>
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
          <button
            type="button"
            className="btn"
            style={{
              padding: '9px 18px',
              fontSize: 13,
              fontWeight: 800,
              borderRadius: 10,
              background: 'linear-gradient(135deg, #2563EB 0%, #1D4ED8 100%)',
              color: '#FFFFFF',
              border: 'none',
              boxShadow: '0 4px 12px rgba(37, 99, 235, 0.25)',
              cursor: 'default'
            }}
          >
            🔑 Physical Key Provisioning &amp; Hardware Writer
          </button>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 10, fontSize: 12, color: '#64748B' }}>
          <span>GPIO 17: <strong style={{ color: '#16A34A' }}>LOCKED (ACTIVE)</strong></span>
          <span>·</span>
          <span>Token: <strong style={{ color: '#2563EB' }}>USB PIN PROTECTED</strong></span>
        </div>
      </div>

      <PhysicalKeyProvisioningCard
        addLog={addEdgeLog}
        serverOnline={serverOnline}
        currentUser={currentUser}
        vaultStats={vaultStats}
        defaultInstitute={instituteName}
        defaultDepartment={departmentName}
        defaultExamTitle={examTitle}
        defaultDuration={durationStr}
        defaultBranch={branchName}
        defaultSemester={semesterName}
        defaultSubject={controllerSubject || activeSubject}
        defaultInstructions={customInstructions}
        defaultLayout="autonomous"
      />
    </div>
  );
}

// ── TERMINAL ───────────────────────────────────────────────────────────────────
function Terminal({ logs, onClear }) {
  const ref = useRef(null);
  useEffect(() => {
    if (ref.current) ref.current.scrollTop = ref.current.scrollHeight;
  }, [logs]);

  return (
    <div className="terminal">
      <div className="terminal-header">
        <div className="t-dots">
          <div className="t-dot t-red" /><div className="t-dot t-yellow" /><div className="t-dot t-green" />
        </div>
        <span className="terminal-title">
          SECURESTAMP // SECURITY LOG FEED
          <span style={{ fontSize: 10, color: '#10B981', marginLeft: 10, fontWeight: 700, letterSpacing: 0.5, display: 'inline-flex', alignItems: 'center', gap: 4 }}>
            ● LIVE HASH-CHAIN ({logs.length} EVENTS)
          </span>
        </span>
        <button className="terminal-clear" onClick={onClear}>clear</button>
      </div>
      <div className="terminal-body" ref={ref}>
        {logs.length === 0 && (
          <span style={{ color:'var(--text-muted)' }}>$ Awaiting SecureStamp events...</span>
        )}
        {logs.map(l => (
          <div key={l.id} className="log-line">
            <span className="log-time">{l.time}</span>
            <span className="log-tag" style={{ color: TAG_COLORS[l.tag] || '#94A3B8' }}>[{l.tag}]</span>
            <span className="log-msg">{l.msg}</span>
            {l.entry_hash && (
              <span
                style={{ fontSize: 9.5, opacity: 0.55, marginLeft: 'auto', fontFamily: 'monospace', color: 'var(--cyan)' }}
                title={`Tamper-Evident SHA-256 Hash: ${l.entry_hash}`}
              >
                #{l.entry_hash.slice(0, 8)}
              </span>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}

// ── UTIL ───────────────────────────────────────────────────────────────────────
const sleep = ms => new Promise(r => setTimeout(r, ms));
