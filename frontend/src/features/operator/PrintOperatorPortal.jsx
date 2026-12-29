import React, { useState, useEffect, useRef, useCallback } from 'react';
import {
  AlertTriangle,
  BookOpen,
  CheckCircle2,
  ClipboardList,
  Inbox,
  KeyRound,
  Lock,
  Monitor,
  Printer,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Unlock,
} from 'lucide-react';
import toast from 'react-hot-toast';
import { api } from '../../shared/api';
import { LivePrintConsoleLazy as LivePrintConsole } from '../lazyPortals';
import { TestPaperPreviewModal } from '../../shared/ui/PaperPreviewHelpers';
import StationSetupWizard from './StationSetupWizard';
import PrinterSetupHelper from './PrinterSetupHelper';

const READINESS_HELP = {
  ram: 'Ensures sufficient free physical RAM so exam decryption never swaps plaintext to SSD pagefile.',
  background_apps: 'Blocks screen capture, remote desktop, OBS/Teams/AnyDesk, and heavy browsers before printing.',
  workspace: 'Enforces single-display focus with no hidden secondary Virtual Desktops or overlays.',
  clock_sync: 'Verifies station clock skew against the signed cloud time challenge so expired jobs cannot run.',
  printer_hardware: 'Requires direct USB or static Standard TCP/IP port with "Print directly to printer" ON and "Keep printed documents" OFF.',
  secret_custody: 'Confirms no private key files sit inside the repo and the local keystore is valid.',
};

export default function PrintOperatorPortal({ user, serverOnline, onLogout }) {
  const [jobs, setJobs] = useState([]);
  const [loading, setLoading] = useState(true);
  const [errorMsg, setErrorMsg] = useState('');
  const [consoleJob, setConsoleJob] = useState(null);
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
    experimental_text_watermark_enabled: false,
    test_preview_enabled: false,
  });
  const [opPreviewJobId, setOpPreviewJobId] = useState('');
  const [opPreviewPdfUrl, setOpPreviewPdfUrl] = useState('');
  const [preflightResult, setPreflightResult] = useState(null);
  const [preflightingJobId, setPreflightingJobId] = useState('');
  const [readinessReport, setReadinessReport] = useState(null);
  const [readinessLoading, setReadinessLoading] = useState(false);
  const [cleaningRam, setCleaningRam] = useState(false);
  const [checklistViolation, setChecklistViolation] = useState(null);
  const [confirmPaperTray, setConfirmPaperTray] = useState(false);
  const [confirmTonerLevel, setConfirmTonerLevel] = useState(false);
  const [confirmMultiMonitor, setConfirmMultiMonitor] = useState(false);
  const [operatorTab, setOperatorTab] = useState('jobs'); // 'jobs' | 'station_setup' | 'printer_helper'
  const [jobFilter, setJobFilter] = useState('all'); // 'all' | 'pending' | 'completed'
  const [stationLocalInfo, setStationLocalInfo] = useState(null);
  const enteredFullscreenRef = React.useRef(false);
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

  const fetchLocalStationStatus = useCallback(async () => {
    try {
      const info = await api.getStationLocalInfo();
      setStationLocalInfo(info);
    } catch {
      // Ignore when station agent is starting up
    }
  }, []);

  useEffect(() => {
    fetchLocalStationStatus();
  }, [fetchLocalStationStatus]);

  const handleQuickLockStation = async () => {
    try {
      await api.lockStationSession();
      toast.success('Station locked — secret keys wiped from station RAM.');
      await fetchLocalStationStatus();
    } catch (err) {
      toast.error(err.message || 'Failed locking station');
    }
  };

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
    }
  }, [serverOnline, fetchJobs]);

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

  const scanStationReadiness = useCallback(async (jobObj = null, autoCleanRam = false, printerOverride = null) => {
    const targetJob = jobObj || confirmJob;
    if (!targetJob || !serverOnline) return null;
    const reqSheets = Math.max(
      1,
      Number(
        preflightResult?.total_pages_single_sided
        || targetJob.estimated_total_sheets
        || ((targetJob.estimated_pages_per_copy || 1) * (targetJob.copies || 1))
        || 1
      )
    );
    const chosenPrn = printerOverride !== null ? printerOverride : (selectedPrinter || null);
    const expPaper = String(
      targetJob.paper_size
      || targetJob.pattern_blueprint?.exam_metadata?.paper_layout_standard
      || targetJob.blueprint?.exam_metadata?.paper_layout_standard
      || 'A4'
    );
    setReadinessLoading(true);
    try {
      const res = await api.getOperatorReadiness(chosenPrn, reqSheets, expPaper, autoCleanRam);
      setReadinessReport(res);
      if (res?.background_apps?.stopped?.length > 0) {
        toast.success(`Auto-stopped ${res.background_apps.stopped.length} background app(s) (+${res.background_apps.freed_mb} MB RAM)`);
      }
      return res;
    } catch (err) {
      toast.error(err.message || 'Station readiness scan failed');
      return null;
    } finally {
      setReadinessLoading(false);
    }
  }, [confirmJob, serverOnline, preflightResult, selectedPrinter]);

  const handleAutoStopBackgroundApps = async () => {
    setCleaningRam(true);
    try {
      const res = await api.freeOperatorRam();
      toast.success(
        res.stopped?.length
          ? `Stopped ${res.stopped.length} background app(s) (+${res.freed_mb} MB RAM freed)`
          : 'No additional safe-close apps running'
      );
      await scanStationReadiness(confirmJob, false);
    } catch (err) {
      toast.error(err.message || 'Failed auto-stopping background apps');
    } finally {
      setCleaningRam(false);
    }
  };

  const closeChecklistModal = useCallback(() => {
    setConfirmJob(null);
    setConfirmPassword('');
    setPreflightResult(null);
    setReadinessReport(null);
    setChecklistViolation(null);
    setConfirmPaperTray(false);
    setConfirmTonerLevel(false);
    setConfirmMultiMonitor(false);
    enteredFullscreenRef.current = false;
  }, []);

  const openPrepareAndPrintModal = async (job) => {
    setConfirmPassword('');
    setPreflightResult(null);
    setReadinessReport(null);
    setChecklistViolation(null);
    setConfirmPaperTray(false);
    setConfirmTonerLevel(false);
    setConfirmMultiMonitor(false);
    enteredFullscreenRef.current = false;
    setConfirmJob(job);
    try {
      if (document.documentElement?.requestFullscreen && !document.fullscreenElement) {
        await document.documentElement.requestFullscreen();
        enteredFullscreenRef.current = true;
      } else if (document.fullscreenElement) {
        enteredFullscreenRef.current = true;
      }
    } catch {
      // Browser may block fullscreen if gesture/policy restricts it
    }
    fetchPrinters();
    scanStationReadiness(job, true);
  };

  // Strict Anti-Tab-Switching, Anti-Overlay & Virtual-Desktop Switch Guard while Checklist Modal is open
  useEffect(() => {
    if (!confirmJob) return undefined;
    const targetJobId = confirmJob.job_id;

    const triggerViolation = (violationType, detail) => {
      if (printingJobId) return;
      setChecklistViolation(prev => prev || { type: violationType, detail });
      api.logOperatorSecurityViolation(violationType, targetJobId, detail).catch(() => {});
    };

    const onVisibilityChange = () => {
      if (document.hidden) {
        triggerViolation('TAB_OR_DESKTOP_SWITCH', 'Browser tab hidden, minimized, or virtual desktop switched while print checklist is active.');
      }
    };
    const onWindowBlur = () => {
      triggerViolation('WINDOW_FOCUS_LOST', 'Window focus left SecureStamp (Alt+Tab, Win+Tab, Virtual Desktop switch, or external overlay clicked).');
    };
    const onFullscreenChange = () => {
      if (!document.fullscreenElement && enteredFullscreenRef.current) {
        triggerViolation('FULLSCREEN_EXIT', 'Operator exited fullscreen lockdown before print dispatch.');
      }
    };
    const onKeyDown = (e) => {
      const k = String(e.key || '').toLowerCase();
      const blockedCombo =
        (e.altKey && k === 'tab')
        || (e.ctrlKey && (k === 'tab' || k === 'w' || k === 'n' || k === 't'))
        || k === 'printscreen'
        || k === 'f12'
        || e.key === 'Meta';
      if (blockedCombo) {
        e.preventDefault();
        e.stopPropagation();
        triggerViolation('BLOCKED_SHORTCUT', `Blocked workstation shortcut pressed (${e.key}).`);
      }
    };

    document.addEventListener('visibilitychange', onVisibilityChange);
    window.addEventListener('blur', onWindowBlur);
    document.addEventListener('fullscreenchange', onFullscreenChange);
    window.addEventListener('keydown', onKeyDown, true);
    return () => {
      document.removeEventListener('visibilitychange', onVisibilityChange);
      window.removeEventListener('blur', onWindowBlur);
      document.removeEventListener('fullscreenchange', onFullscreenChange);
      window.removeEventListener('keydown', onKeyDown, true);
    };
  }, [confirmJob, printingJobId]);

  const handleResumeAfterViolation = async () => {
    try {
      if (document.documentElement?.requestFullscreen && !document.fullscreenElement) {
        await document.documentElement.requestFullscreen();
        enteredFullscreenRef.current = true;
      }
    } catch {
      // Ignore fullscreen denial in restricted environments
    }
    setChecklistViolation(null);
    await scanStationReadiness(confirmJob, true);
  };

  const executePrintOrPreview = async (usePreviewOnly) => {
    if (!confirmJob || !confirmPassword || checklistViolation) return;
    const targetJob = confirmJob;
    const pwd = confirmPassword;
    const targetPrinter = usePreviewOnly ? null : (selectedPrinter || null);
    const attestation = readinessReport ? {
      overall_ready: Boolean(readinessReport.overall_ready),
      ram_available_mb: readinessReport.ram?.available_mb,
      virtual_desktop_count: readinessReport.workspace?.virtual_desktop_count,
      monitor_count: readinessReport.workspace?.monitor_count,
      manual_confirm_paper_tray: Boolean(confirmPaperTray),
      manual_confirm_toner_level: Boolean(confirmTonerLevel),
      manual_confirm_single_display: Boolean(confirmMultiMonitor),
      checks_summary: (readinessReport.checks || []).map(c => ({ id: c.id, status: c.status })),
    } : null;
    setConfirmPassword('');
    setPrintingJobId(targetJob.job_id);
    setErrorMsg('');
    try {
      const res = await api.executeOperatorPrint(
        targetJob.job_id,
        pwd,
        targetPrinter,
        null,
        Boolean(printerCaps?.experimental_text_watermark_enabled ?? true),
        Boolean(usePreviewOnly),
        attestation
      );
      const sentCopies = res.copies ?? targetJob.copies;
      const batchNote = res.batch_id ? ` · Batch ${String(res.batch_id).slice(0, 8)}...` : '';
      const layerNote = res.text_watermark_enabled ? ' · Layer 1+2+3' : ' · Layer 1+2';
      const msg = usePreviewOnly
        ? `Generated preview for ${sentCopies} ${sentCopies === 1 ? 'copy' : 'copies'}${batchNote}${layerNote}`
        : `Sent ${sentCopies} copies directly to printer${targetPrinter ? ` (${targetPrinter})` : ''}${batchNote}${layerNote} — Job Locked`;
      setLastPrintBanner(`${targetJob.job_id}: ${msg}`);
      toast.success(msg);
      closeChecklistModal();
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

  const handlePreflightJob = async () => {
    if (!confirmJob || !confirmPassword) return;
    setPreflightingJobId(confirmJob.job_id);
    setErrorMsg('');
    try {
      const res = await api.preflightOperatorJob(confirmJob.job_id, confirmPassword);
      setPreflightResult(res);
      toast.success(`Preflight: ${res.pages_per_copy} page(s)/copy · ${res.total_sheets_duplex} duplex sheet(s)`);
      await scanStationReadiness(confirmJob, false, selectedPrinter || null);
    } catch (err) {
      const errText = err.message || 'Page estimation preflight failed';
      setErrorMsg(errText);
      toast.error(errText);
    } finally {
      setPreflightingJobId('');
    }
  };

  const handleConfirmPrint = async (e) => {
    e.preventDefault();
    const usePreview = Boolean(printerCaps.test_preview_enabled && (selectedIsPdfDownload || printers.length === 0));
    await executePrintOrPreview(usePreview);
  };

  const isFramed = typeof window !== 'undefined' && window.self !== window.top;
  if (isFramed) {
    return (
      <div style={{ padding: 28, background: '#FEF2F2', border: '2px solid #EF4444', borderRadius: 16, color: '#991B1B', fontWeight: 800 }}>
        ⛔ Security Violation: Print Operator Portal cannot run inside an embedded frame/iframe.
      </div>
    );
  }

  const chkList = readinessReport?.checks || [];
  const chkPaper = chkList.find(c => c.id === 'paper_tray');
  const chkToner = chkList.find(c => c.id === 'toner_cartridge');
  const chkWorkspace = chkList.find(c => c.id === 'workspace');
  const needsPaperConfirm = chkPaper && chkPaper.mode === 'HYBRID_CONFIRM' && chkPaper.status !== 'BLOCK';
  const needsTonerConfirm = chkToner && chkToner.mode === 'HYBRID_CONFIRM' && chkToner.status !== 'BLOCK';
  const needsMonitorConfirm = chkWorkspace && chkWorkspace.status === 'WARN';
  const nonPrinterBlocked = chkList
    .filter(c => c.id === 'ram' || c.id === 'background_apps' || c.id === 'workspace')
    .some(c => c.status === 'BLOCK');
  const consumablesConfirmed =
    (!needsPaperConfirm || confirmPaperTray)
    && (!needsTonerConfirm || confirmTonerLevel)
    && (!needsMonitorConfirm || confirmMultiMonitor);
  const canSubmitPhysicalPrint =
    Boolean(readinessReport?.overall_ready)
    && consumablesConfirmed
    && !checklistViolation
    && !readinessLoading
    && Boolean(confirmPassword)
    && !selectedIsPdfDownload
    && printers.length > 0;
  const canSubmitPreview =
    Boolean(readinessReport)
    && !nonPrinterBlocked
    && !checklistViolation
    && !readinessLoading
    && Boolean(confirmPassword);

  if (consoleJob) {
    const freshJob = jobs.find(j => j.job_id === consoleJob.job_id) || consoleJob;
    return (
      <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
        <TestPaperPreviewModal
          jobId={opPreviewJobId}
          pdfUrl={opPreviewPdfUrl}
          onClose={closeOperatorPreview}
        />
        <LivePrintConsole
          job={freshJob}
          printers={printers}
          printerCaps={printerCaps}
          onFetchPrinters={fetchPrinters}
          onBack={() => {
            setConsoleJob(null);
            fetchJobs();
          }}
          onJobUpdated={fetchJobs}
          onOperatorDisabled={() => {
            setConsoleJob(null);
            toast.error('Operator ID disabled after exceeding 3 workspace security violations. Contact COE to reactivate.');
            onLogout?.();
          }}
          onOpenPreviewModal={(jid, url) => {
            if (opPreviewUrlRef.current) {
              try { URL.revokeObjectURL(opPreviewUrlRef.current); } catch {}
            }
            opPreviewUrlRef.current = url;
            setOpPreviewPdfUrl(url);
            setOpPreviewJobId(jid);
          }}
        />
      </div>
    );
  }

  return (
    <div
      onContextMenu={e => e.preventDefault()}
      onDragStart={e => e.preventDefault()}
      style={{ display: 'flex', flexDirection: 'column', gap: 20, userSelect: 'none' }}
    >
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
            if (!printingJobId && !preflightingJobId) {
              closeChecklistModal();
            }
          }}
        >
          <div
            className="modal"
            onClick={e => e.stopPropagation()}
            style={{
              maxWidth: 620,
              maxHeight: '92vh',
              overflowY: 'auto',
              background: '#FFFFFF',
              borderRadius: 16,
              border: '1px solid #E2E8F0',
              padding: 22,
              boxShadow: '0 20px 40px -10px rgba(15, 23, 42, 0.25)'
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 12, marginBottom: 12 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
                <div style={{ width: 42, height: 42, borderRadius: 12, background: '#DBEAFE', color: '#1D4ED8', display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: 20 }}>
                  🛡️
                </div>
                <div>
                  <div style={{ fontSize: 16, fontWeight: 800, color: '#0F172A' }}>Pre-Print Readiness &amp; Security Checklist</div>
                  <div style={{ fontSize: 12, color: '#64748B' }}>{confirmJob.job_id} · {confirmJob.copies} {confirmJob.copies === 1 ? 'Copy' : 'Copies'}</div>
                </div>
              </div>
              <button
                type="button"
                className="btn btn-ghost"
                disabled={readinessLoading || Boolean(printingJobId)}
                onClick={() => scanStationReadiness(confirmJob, false)}
                style={{ fontSize: 11, fontWeight: 700, padding: '5px 10px', borderRadius: 8, border: '1px solid #CBD5E1' }}
              >
                {readinessLoading ? '↻ Scanning...' : '↻ Re-Scan'}
              </button>
            </div>

            {checklistViolation && (
              <div style={{
                background: '#FEF2F2',
                border: '2px solid #EF4444',
                borderRadius: 12,
                padding: '12px 14px',
                marginBottom: 12,
                color: '#991B1B',
                display: 'flex',
                flexDirection: 'column',
                gap: 8,
              }}>
                <div style={{ fontSize: 13, fontWeight: 900 }}>
                  🚨 Workspace Focus / Desktop Switch Violation ({checklistViolation.type})
                </div>
                <div style={{ fontSize: 12, fontWeight: 600 }}>
                  {checklistViolation.detail}
                </div>
                <div>
                  <button
                    type="button"
                    onClick={handleResumeAfterViolation}
                    style={{
                      background: '#DC2626',
                      color: '#FFFFFF',
                      border: 'none',
                      borderRadius: 8,
                      padding: '6px 12px',
                      fontSize: 12,
                      fontWeight: 800,
                      cursor: 'pointer',
                    }}
                  >
                    🔒 Return to Fullscreen &amp; Re-Scan Hardware &amp; Resume
                  </button>
                </div>
              </div>
            )}

            {/* 6-Item Readiness Checklist */}
            <div style={{ background: '#F8FAFC', border: '1px solid #E2E8F0', borderRadius: 12, padding: '12px 14px', marginBottom: 14, display: 'flex', flexDirection: 'column', gap: 8 }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <span style={{ fontSize: 11.5, fontWeight: 800, color: '#334155', textTransform: 'uppercase', letterSpacing: '0.04em' }}>
                  Station &amp; Hardware Readiness (6 Checks)
                </span>
                <button
                  type="button"
                  disabled={cleaningRam || readinessLoading || Boolean(printingJobId)}
                  onClick={handleAutoStopBackgroundApps}
                  style={{
                    fontSize: 11,
                    fontWeight: 800,
                    padding: '4px 10px',
                    borderRadius: 7,
                    border: '1px solid #3B82F6',
                    background: '#EFF6FF',
                    color: '#1D4ED8',
                    cursor: 'pointer',
                  }}
                >
                  {cleaningRam ? 'Cleaning...' : '🧹 Auto-Stop Background Apps'}
                </button>
              </div>

              {readinessLoading && !readinessReport ? (
                <div style={{ fontSize: 12, color: '#475569', padding: '8px 0' }}>
                  Scanning RAM, processes, Virtual Desktops, overlays, and Windows Spooler...
                </div>
              ) : (
                chkList.map(chk => {
                  const badgeStyle =
                    chk.status === 'PASS'
                      ? { bg: '#DCFCE7', fg: '#166534', label: 'AUTO-PASSED' }
                      : chk.status === 'BLOCK'
                      ? { bg: '#FEE2E2', fg: '#991B1B', label: 'BLOCKED' }
                      : chk.status === 'WARN'
                      ? { bg: '#FEF3C7', fg: '#92400E', label: 'WARN' }
                      : { bg: '#DBEAFE', fg: '#1E40AF', label: 'CONFIRM NEEDED' };
                  return (
                    <div key={chk.id} style={{ background: '#FFFFFF', border: '1px solid #E2E8F0', borderRadius: 8, padding: '8px 10px', fontSize: 12 }}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
                        <span style={{ fontWeight: 800, color: '#0F172A' }}>{chk.label}</span>
                        <span style={{ background: badgeStyle.bg, color: badgeStyle.fg, padding: '2px 8px', borderRadius: 4, fontSize: 10, fontWeight: 800 }}>
                          {badgeStyle.label}
                        </span>
                      </div>
                      <div style={{ fontSize: 11.5, color: '#475569', marginTop: 3 }}>{chk.summary}</div>
                      {READINESS_HELP[chk.id] && (
                        <div style={{ fontSize: 10.5, color: '#64748B', marginTop: 2 }}>{READINESS_HELP[chk.id]}</div>
                      )}
                      {chk.status === 'BLOCK' && chk.remediation && (
                        <div style={{ fontSize: 11, fontWeight: 700, color: '#991B1B', background: '#FEF2F2', borderRadius: 6, padding: '4px 8px', marginTop: 4 }}>
                          Fix: {chk.remediation}
                        </div>
                      )}

                      {chk.id === 'paper_tray' && needsPaperConfirm && (
                        <label style={{ display: 'flex', alignItems: 'center', gap: 6, marginTop: 6, fontSize: 11.5, fontWeight: 700, color: '#1E40AF', cursor: 'pointer' }}>
                          <input type="checkbox" checked={confirmPaperTray} onChange={e => setConfirmPaperTray(e.target.checked)} />
                          Confirm required A4 sheets are loaded in the printer tray
                        </label>
                      )}
                      {chk.id === 'toner_cartridge' && needsTonerConfirm && (
                        <label style={{ display: 'flex', alignItems: 'center', gap: 6, marginTop: 6, fontSize: 11.5, fontWeight: 700, color: '#1E40AF', cursor: 'pointer' }}>
                          <input type="checkbox" checked={confirmTonerLevel} onChange={e => setConfirmTonerLevel(e.target.checked)} />
                          Confirm black toner / ink cartridge level is sufficient
                        </label>
                      )}
                      {chk.id === 'workspace' && needsMonitorConfirm && (
                        <label style={{ display: 'flex', alignItems: 'center', gap: 6, marginTop: 6, fontSize: 11.5, fontWeight: 700, color: '#92400E', cursor: 'pointer' }}>
                          <input type="checkbox" checked={confirmMultiMonitor} onChange={e => setConfirmMultiMonitor(e.target.checked)} />
                          Confirm secondary/mirrored monitor is off or disconnected
                        </label>
                      )}
                    </div>
                  );
                })
              )}

              {readinessReport?.background_apps?.stopped?.length > 0 && (
                <div style={{ background: '#ECFDF5', border: '1px solid #A7F3D0', borderRadius: 8, padding: '7px 10px', fontSize: 11, color: '#065F46' }}>
                  <strong>Auto-Closed ({readinessReport.background_apps.stopped.length}):</strong>{' '}
                  {readinessReport.background_apps.stopped.map(p => `${p.name} (${p.memory_mb} MB)`).join(', ')}
                </div>
              )}

              {readinessReport?.background_apps?.manual_required?.length > 0 && (
                <div style={{ background: '#FFFBEB', border: '1.5px solid #F59E0B', borderRadius: 8, padding: '8px 10px', fontSize: 11.5, color: '#92400E' }}>
                  <div style={{ fontWeight: 800, marginBottom: 4 }}>
                    ⚠️ Manual Task Manager Action (Ctrl + Shift + Esc) — Protected/Browsers/Elevated Processes:
                  </div>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 3 }}>
                    {readinessReport.background_apps.manual_required.slice(0, 6).map((p, idx) => (
                      <div key={`${p.pid}-${idx}`} style={{ fontSize: 11, display: 'flex', justifyContent: 'space-between', gap: 8 }}>
                        <span><strong>PID {p.pid}</strong> · {p.name} — {p.reason}</span>
                        <span style={{ fontWeight: 800, whiteSpace: 'nowrap' }}>{p.memory_mb} MB</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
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
                  onChange={e => {
                    const nextPrn = e.target.value;
                    setSelectedPrinter(nextPrn);
                    scanStationReadiness(confirmJob, false, nextPrn);
                  }}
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

              {preflightResult && preflightResult.job_id === confirmJob.job_id && (
                <div style={{
                  background: '#F0F9FF',
                  border: '1.5px solid #7DD3FC',
                  borderRadius: 10,
                  padding: '10px 12px',
                  fontSize: 12,
                  color: '#0C4A6E',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 6
                }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', fontWeight: 800 }}>
                    <span>📏 Exact A4 Preflight Estimate ({preflightResult.paper_size})</span>
                    <span style={{ color: '#0369A1' }}>{preflightResult.pages_per_copy} {preflightResult.pages_per_copy === 1 ? 'Page' : 'Pages'}/Copy</span>
                  </div>
                  <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 6, textAlign: 'center', fontSize: 11.5 }}>
                    <div style={{ background: '#FFFFFF', borderRadius: 6, padding: '4px 6px', border: '1px solid #BAE6FD', fontWeight: 700 }}>
                      Copies: {preflightResult.copies}
                    </div>
                    <div style={{ background: '#FFFFFF', borderRadius: 6, padding: '4px 6px', border: '1px solid #BAE6FD', fontWeight: 700 }}>
                      Single-Sided: {preflightResult.total_pages_single_sided} pgs
                    </div>
                    <div style={{ background: '#FFFFFF', borderRadius: 6, padding: '4px 6px', border: '1px solid #BAE6FD', fontWeight: 700 }}>
                      Duplex Sheets: {preflightResult.total_sheets_duplex}
                    </div>
                  </div>
                  {preflightResult.has_odd_page_warning && (
                    <div style={{
                      background: '#FEF3C7',
                      color: '#92400E',
                      border: '1px solid #FCD34D',
                      borderRadius: 6,
                      padding: '5px 8px',
                      fontSize: 11,
                      fontWeight: 700
                    }}>
                      ⚠️ Odd page count per copy — final reverse side will remain blank when duplex printing.
                    </div>
                  )}
                </div>
              )}

              <div style={{ display: 'flex', justifyContent: 'flex-end', flexWrap: 'wrap', gap: 8 }}>
                <button
                  type="button"
                  className="btn btn-ghost"
                  disabled={Boolean(printingJobId) || Boolean(preflightingJobId)}
                  onClick={closeChecklistModal}
                >
                  Cancel
                </button>
                <button
                  type="button"
                  className="btn btn-ghost"
                  disabled={Boolean(printingJobId) || Boolean(preflightingJobId) || !confirmPassword}
                  onClick={handlePreflightJob}
                  style={{
                    fontSize: 12,
                    fontWeight: 800,
                    padding: '9px 12px',
                    borderRadius: 10,
                    border: '1px solid #7DD3FC',
                    color: '#0369A1',
                    background: '#F0F9FF',
                  }}
                >
                  {preflightingJobId ? '📏 Estimating...' : '📏 Estimate Pages'}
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
                    disabled={Boolean(printingJobId) || !canSubmitPreview}
                    onClick={() => executePrintOrPreview(true)}
                    style={{
                      background: !canSubmitPreview ? '#94A3B8' : 'linear-gradient(135deg, #D97706, #B45309)',
                      color: '#FFFFFF',
                      fontWeight: 800,
                      padding: '9px 16px',
                      borderRadius: 10,
                      cursor: !canSubmitPreview ? 'not-allowed' : 'pointer',
                    }}
                  >
                    {printingJobId ? '👁️ Generating Preview...' : '👁️ Preview Paper'}
                  </button>
                )}
                <button
                  type="submit"
                  className="btn btn-primary"
                  disabled={Boolean(printingJobId) || !canSubmitPhysicalPrint}
                  title={checklistViolation ? 'Workspace focus violation active — re-scan to resume' : (selectedIsPdfDownload ? 'Disabled for PDF download printers' : '')}
                  style={{
                    background: !canSubmitPhysicalPrint ? '#94A3B8' : 'linear-gradient(135deg, #2563EB, #1D4ED8)',
                    color: '#FFFFFF',
                    fontWeight: 800,
                    padding: '9px 16px',
                    borderRadius: 10,
                    cursor: !canSubmitPhysicalPrint ? 'not-allowed' : 'pointer'
                  }}
                >
                  {printingJobId ? '🖨️ Working...' : `🖨️ Confirm & Start Printing (${confirmJob.copies} ${confirmJob.copies === 1 ? 'Copy' : 'Copies'})`}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
      {/* Top Operator Bar */}
      <div style={{
        background: '#172554',
        color: '#FFFFFF',
        borderRadius: 6,
        borderBottom: '3px double #FFFFFF',
        padding: '16px 22px',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
        flexWrap: 'wrap',
        gap: 14,
      }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 14 }}>
          <div style={{
            width: 44,
            height: 44,
            borderRadius: 4,
            background: '#273256',
            border: '1px solid #6B7391',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            color: '#FFFFFF',
          }}>
            <Printer size={22} strokeWidth={1.75} aria-hidden="true" />
          </div>
          <div>
            <div className="docket-mono" style={{ fontSize: 10, letterSpacing: '0.08em', color: '#C9CDDA', textTransform: 'uppercase' }}>
              Air-Gapped Print Room Desk · Silent GDI Only
            </div>
            <div style={{ fontSize: 20, fontWeight: 700, fontFamily: 'var(--font-display)', letterSpacing: '0.01em' }}>
              SecureStamp Print Operator Station
            </div>
            <div style={{ fontSize: 12, color: '#E2E8F0', marginTop: 2 }}>
              Operator: <strong style={{ color: '#FFFFFF' }}>{user?.name || user?.username}</strong> (<span className="docket-mono">@{user?.username || user?.id}</span>) · Isolated Print Queue (No Vault Access)
            </div>
          </div>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
          <button
            type="button"
            className="btn btn-ghost"
            onClick={() => setOperatorTab('station_setup')}
            style={{
              background: stationLocalInfo?.unlocked ? '#166534' : '#92400E',
              color: '#FFFFFF',
              border: '1px solid #FFFFFF',
              padding: '6px 11px',
              borderRadius: 4,
              fontSize: 11.5,
              fontWeight: 700,
            }}
          >
            {stationLocalInfo?.unlocked ? <Unlock size={13} strokeWidth={1.75} aria-hidden="true" /> : <Lock size={13} strokeWidth={1.75} aria-hidden="true" />}
            <span>
              {stationLocalInfo?.unlocked
                ? `${stationLocalInfo.station_id} Unlocked`
                : stationLocalInfo?.station_configured
                ? `${stationLocalInfo.station_id} Locked`
                : 'Set Up Station'}
            </span>
          </button>
          {stationLocalInfo?.unlocked && (
            <button
              type="button"
              className="btn btn-ghost"
              onClick={handleQuickLockStation}
              style={{ background: '#A8201A', color: '#FFFFFF', border: '1px solid #FECACA', padding: '6px 10px', borderRadius: 4, fontSize: 11.5, fontWeight: 700 }}
            >
              <Lock size={13} strokeWidth={1.75} aria-hidden="true" />
              <span>Lock</span>
            </button>
          )}
          <span className={`badge ${serverOnline ? 'badge-online' : 'badge-offline'}`}>
            <span className="pulse-dot" />
            {serverOnline ? 'QUEUE ONLINE' : 'OFFLINE'}
          </span>
          <button
            type="button"
            className="btn btn-ghost"
            style={{ background: '#273256', color: '#FFFFFF', border: '1px solid #6B7391', padding: '7px 12px', borderRadius: 4, fontSize: 12, fontWeight: 700 }}
            onClick={fetchJobs}
            disabled={loading || !serverOnline}
          >
            <RefreshCw size={13} strokeWidth={1.75} className={loading ? 'animate-spin' : ''} aria-hidden="true" />
            <span>{loading ? 'Refreshing...' : 'Refresh Queue'}</span>
          </button>
          <button
            type="button"
            className="btn btn-ghost"
            style={{ background: '#A8201A', color: '#FFFFFF', border: '1px solid #FECACA', padding: '7px 12px', borderRadius: 4, fontSize: 12, fontWeight: 700 }}
            onClick={onLogout}
          >
            Sign Out
          </button>
        </div>
      </div>

      {/* Operator Sub-Navigation Tabs */}
      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
        {[
          { id: 'jobs', label: `Assigned Print Jobs (${jobs.length})`, Icon: ClipboardList },
          { id: 'station_setup', label: 'Set Up & Unlock This Station', Icon: KeyRound },
          { id: 'printer_helper', label: 'Printer Setup Helper', Icon: Printer },
        ].map(tab => {
          const TabIcon = tab.Icon;
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => {
                setOperatorTab(tab.id);
                if (tab.id === 'printer_helper') fetchPrinters();
                if (tab.id === 'station_setup') fetchLocalStationStatus();
              }}
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                gap: 6,
                padding: '7px 14px',
                borderRadius: 4,
                fontSize: 12.5,
                fontWeight: 700,
                cursor: 'pointer',
                border: operatorTab === tab.id ? '1.5px solid #172554' : '1px solid #B9BED0',
                borderBottom: operatorTab === tab.id ? '3px solid #A8201A' : '1px solid #B9BED0',
                background: operatorTab === tab.id ? '#FFFFFF' : '#FAF9F5',
                color: operatorTab === tab.id ? '#172554' : '#4B5575',
              }}
            >
              <TabIcon size={15} strokeWidth={1.75} aria-hidden="true" />
              <span>{tab.label}</span>
            </button>
          );
        })}
      </div>

      {operatorTab === 'station_setup' && (
        <StationSetupWizard
          user={user}
          serverOnline={serverOnline}
          onStationStateChange={setStationLocalInfo}
        />
      )}

      {operatorTab === 'printer_helper' && (
        <PrinterSetupHelper
          printers={printers}
          loading={printersLoading}
          onRefresh={fetchPrinters}
        />
      )}

      {operatorTab === 'jobs' && (() => {
        const pendingCount = jobs.filter(j => j.status !== 'completed').length;
        const completedCount = jobs.filter(j => j.status === 'completed').length;
        const visibleJobs = jobs.filter(j => {
          if (jobFilter === 'pending') return j.status !== 'completed';
          if (jobFilter === 'completed') return j.status === 'completed';
          return true;
        });
        return (
        <>

      {/* Zero-Trust Notice & Interactive Filter Strip */}
      <div style={{
        background: '#FAF9F5',
        border: '1px solid #B9BED0',
        borderRadius: 6,
        padding: '10px 14px',
        fontSize: 12,
        color: '#172554',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
        flexWrap: 'wrap',
        gap: 10
      }}>
        <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
          <Lock size={14} strokeWidth={1.75} style={{ color: '#1D4E89', flexShrink: 0 }} aria-hidden="true" />
          <span><strong>Zero-Trust Print Isolation:</strong> Operators see only assigned signed print jobs. Exam questions and vault controls remain inaccessible.</span>
        </span>
        <div className="docket-mono" style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
          {[
            { id: 'all', label: `ASSIGNED JOBS (${jobs.length})` },
            { id: 'pending', label: `PENDING (${pendingCount})` },
            { id: 'completed', label: `COMPLETED (${completedCount})` },
          ].map(f => (
            <button
              key={f.id}
              type="button"
              onClick={() => setJobFilter(f.id)}
              style={{
                padding: '4px 9px',
                borderRadius: 4,
                fontSize: 10.5,
                fontWeight: 500,
                cursor: 'pointer',
                border: jobFilter === f.id ? '1.5px solid #172554' : '1px solid #B9BED0',
                background: jobFilter === f.id ? '#172554' : '#FFFFFF',
                color: jobFilter === f.id ? '#FFFFFF' : '#4B5575',
              }}
            >
              {f.label}
            </button>
          ))}
        </div>
      </div>

      {lastPrintBanner && (
        <div style={{ background: '#ECFDF5', border: '1.5px solid #166534', color: '#166534', borderRadius: 4, padding: '10px 14px', fontSize: 13, fontWeight: 700, display: 'flex', alignItems: 'center', gap: 8 }}>
          <CheckCircle2 size={16} strokeWidth={1.75} aria-hidden="true" />
          <span>{lastPrintBanner}</span>
        </div>
      )}

      {errorMsg && (
        <div style={{ background: '#FDF2F2', border: '1px solid #A8201A', color: '#A8201A', borderRadius: 4, padding: '10px 14px', fontSize: 13, fontWeight: 700, display: 'flex', alignItems: 'center', gap: 8 }}>
          <AlertTriangle size={16} strokeWidth={1.75} aria-hidden="true" />
          <span>{errorMsg}</span>
        </div>
      )}

      {loading && jobs.length === 0 ? (
        <div style={{ background: '#FFFFFF', borderRadius: 6, border: '1px solid #B9BED0', padding: 36, textAlign: 'center', color: '#4B5575', fontSize: 14 }}>
          Loading assigned print jobs...
        </div>
      ) : visibleJobs.length === 0 ? (
        <div style={{ background: '#FFFFFF', borderRadius: 6, border: '1px dashed #6B7391', padding: 40, textAlign: 'center', color: '#4B5575' }}>
          <Inbox size={32} strokeWidth={1.75} style={{ marginBottom: 8 }} aria-hidden="true" />
          <div style={{ fontSize: 17, fontWeight: 700, fontFamily: 'var(--font-display)', color: '#172554' }}>
            {jobs.length === 0 ? 'No Print Jobs Assigned Yet' : `No ${jobFilter} Print Jobs`}
          </div>
          <div style={{ fontSize: 13, marginTop: 4 }}>
            {jobs.length === 0 ? (
              <>Jobs queued by the Controller of Examinations for <strong className="docket-mono">@{user?.username || user?.id}</strong> will appear here.</>
            ) : 'Switch the filter above to inspect all assigned jobs.'}
          </div>
        </div>
      ) : (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(340px, 1fr))', gap: 16 }}>
          {visibleJobs.map(job => {
            const quota = job.difficulty_quota || { easy: 0, medium: 0, hard: 0 };
            const isCompleted = job.status === 'completed';
            return (
              <div
                key={job.job_id}
                style={{
                  background: '#FFFFFF',
                  borderRadius: 6,
                  border: `1.5px solid ${job.signature_valid === false ? '#A8201A' : '#172554'}`,
                  padding: '18px 20px',
                  boxShadow: '4px 4px 0 rgba(23, 37, 84, 0.08)',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 12
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 10 }}>
                  <div>
                    <div className="docket-mono" style={{ fontSize: 11, fontWeight: 500, color: '#1D4E89', letterSpacing: '0.04em' }}>
                      {job.job_id}
                    </div>
                    <h3 style={{ margin: '3px 0 0', fontSize: 17, fontWeight: 700, fontFamily: 'var(--font-display)', color: '#172554', lineHeight: 1.25 }}>
                      {job.exam_title}
                    </h3>
                  </div>

                  <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'flex-end', gap: 5, flexShrink: 0 }}>
                    <span className="docket-mono" style={{
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: 4,
                      background: isCompleted ? '#ECFDF5' : '#FAF9F5',
                      color: isCompleted ? '#166534' : '#172554',
                      border: `1px solid ${isCompleted ? '#166534' : '#172554'}`,
                      padding: '3px 9px',
                      borderRadius: 4,
                      fontSize: 11,
                      fontWeight: 500
                    }}>
                      <Printer size={12} strokeWidth={1.75} aria-hidden="true" />
                      <span>{job.copies} {job.copies === 1 ? 'Copy' : 'Copies'}</span>
                    </span>
                    <span className="docket-mono" style={{
                      background: isCompleted ? '#ECFDF5' : '#FEF3C7',
                      color: isCompleted ? '#166534' : '#92400E',
                      border: `1px solid ${isCompleted ? '#166534' : '#92400E'}`,
                      padding: '2px 7px',
                      borderRadius: 4,
                      fontSize: 10,
                      fontWeight: 500,
                      textTransform: 'uppercase'
                    }}>
                      {job.status}
                    </span>
                  </div>
                </div>

                {/* Highlighted Operator Note Banner */}
                {job.operator_note && (
                  <div style={{
                    background: '#FEF3C7',
                    border: '1px solid #92400E',
                    borderRadius: 4,
                    padding: '9px 12px',
                    fontSize: 12,
                    color: '#92400E',
                    fontWeight: 700,
                    display: 'flex',
                    alignItems: 'flex-start',
                    gap: 8
                  }}>
                    <AlertTriangle size={14} strokeWidth={1.75} style={{ flexShrink: 0, marginTop: 2 }} aria-hidden="true" />
                    <div>
                      <div className="docket-mono" style={{ fontSize: 10, textTransform: 'uppercase', letterSpacing: '0.05em', marginBottom: 2 }}>
                        COE Operator Instructions
                      </div>
                      <div style={{ fontWeight: 400, color: '#172554' }}>{job.operator_note}</div>
                    </div>
                  </div>
                )}

                {/* Topics */}
                <div>
                  <div className="docket-mono" style={{ fontSize: 10, fontWeight: 500, color: '#4B5575', marginBottom: 5 }}>EXAM TOPICS</div>
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                    {(job.topics || []).map((t, i) => (
                      <span key={i} style={{ background: '#FAF9F5', border: '1px solid #B9BED0', color: '#172554', padding: '3px 8px', borderRadius: 4, fontSize: 11.5, fontWeight: 700, display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                        <BookOpen size={12} strokeWidth={1.75} aria-hidden="true" />
                        <span>{t}</span>
                      </span>
                    ))}
                  </div>
                </div>

                {/* Difficulty Quota */}
                <div style={{ background: '#FAF9F5', borderRadius: 4, padding: '10px 12px', border: '1px solid #B9BED0' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 6 }}>
                    <span className="docket-mono" style={{ fontSize: 10, fontWeight: 500, color: '#4B5575' }}>DIFFICULTY QUOTA</span>
                    <span className="docket-mono" style={{ fontSize: 11, fontWeight: 500, color: '#172554' }}>{job.total_questions} Questions</span>
                  </div>
                  <div className="docket-mono" style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 8, textAlign: 'center', fontSize: 11 }}>
                    <div style={{ background: '#ECFDF5', color: '#166534', border: '1px solid #166534', padding: '4px 6px', borderRadius: 4 }}>
                      Easy: {quota.easy ?? 0}
                    </div>
                    <div style={{ background: '#FEF3C7', color: '#92400E', border: '1px solid #92400E', padding: '4px 6px', borderRadius: 4 }}>
                      Medium: {quota.medium ?? 0}
                    </div>
                    <div style={{ background: '#FDF2F2', color: '#A8201A', border: '1px solid #A8201A', padding: '4px 6px', borderRadius: 4 }}>
                      Hard: {quota.hard ?? 0}
                    </div>
                  </div>
                </div>

                {/* Footer */}
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', paddingTop: 8, borderTop: '1px solid #B9BED0', gap: 10 }}>
                  <span className="docket-mono" style={{
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: 4,
                    fontSize: 10.5,
                    fontWeight: 500,
                    color: job.signature_valid === false ? '#A8201A' : '#166534'
                  }}>
                    {job.signature_valid === false ? <ShieldAlert size={13} strokeWidth={1.75} aria-hidden="true" /> : <ShieldCheck size={13} strokeWidth={1.75} aria-hidden="true" />}
                    <span>{job.signature_valid === false ? 'HMAC TAMPER DETECTED' : 'HMAC-SHA256 Signed'}</span>
                  </span>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                    <button
                      type="button"
                      disabled={job.signature_valid === false || Boolean(printingJobId)}
                      onClick={() => {
                        fetchPrinters();
                        setConsoleJob(job);
                      }}
                      style={{
                        display: 'inline-flex',
                        alignItems: 'center',
                        gap: 6,
                        padding: '8px 14px',
                        borderRadius: 4,
                        fontSize: 12,
                        fontWeight: 700,
                        border: 'none',
                        background: isCompleted
                          ? '#6B7391'
                          : job.status === 'PRINTING_IN_PROGRESS'
                          ? '#92400E'
                          : 'var(--release-gradient)',
                        color: '#FFFFFF',
                        cursor: (job.signature_valid === false || Boolean(printingJobId)) ? 'not-allowed' : 'pointer'
                      }}
                    >
                      <Monitor size={14} strokeWidth={1.75} aria-hidden="true" />
                      <span>
                        {job.status === 'PRINTING_IN_PROGRESS'
                          ? 'Open Print Console (Resume)'
                          : isCompleted
                          ? 'Open Print Console (Printed)'
                          : 'Open Print Console'}
                      </span>
                    </button>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      )}
        </>
        );
      })()}
    </div>
  );
}
