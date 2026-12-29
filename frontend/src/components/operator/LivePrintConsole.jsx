import React, { useState, useEffect, useCallback, useRef } from 'react';
import toast from 'react-hot-toast';
import { api } from '../../shared/api';

const normalizePaperSize = (raw) => {
  const s = String(raw || 'A4').trim().toLowerCase();
  if (s.includes('letter')) return 'Letter';
  if (s.includes('legal')) return 'Legal';
  return 'A4';
};

const normalizeDuplexMode = (raw) => {
  const s = String(raw || 'simplex').trim().toLowerCase();
  if (s.includes('long') || s === 'vertical') return 'long';
  if (s.includes('short') || s === 'horizontal') return 'short';
  return 'simplex';
};

const formatDuplexLabel = (mode) => {
  if (mode === 'long') return 'Double-Sided (Long Edge)';
  if (mode === 'short') return 'Double-Sided (Short Edge)';
  return 'Single-Sided (Simplex)';
};

export default function LivePrintConsole({
  job,
  printers = [],
  printerCaps = {},
  onFetchPrinters,
  onBack,
  onJobUpdated,
  onOpenPreviewModal,
  onOperatorDisabled,
}) {
  const coePaperSize = normalizePaperSize(
    job?.paper_size
    || job?.pattern_blueprint?.exam_metadata?.paper_layout_standard
    || job?.blueprint?.exam_metadata?.paper_layout_standard
  );
  const coeDuplexMode = normalizeDuplexMode(
    job?.coe_duplex_mode
    || job?.pattern_blueprint?.exam_metadata?.duplex_mode
    || job?.blueprint?.exam_metadata?.duplex_mode
    || 'simplex'
  );

  const [selectedPrinter, setSelectedPrinter] = useState(() => {
    const def = printers.find(p => p.default && p.online !== false) || printers.find(p => p.online !== false) || printers[0];
    return def?.name || '';
  });
  const [colorMode, setColorMode] = useState('mono');

  const [password, setPassword] = useState('');
  const [preflightResult, setPreflightResult] = useState(null);
  const [preflighting, setPreflighting] = useState(false);

  const [readinessReport, setReadinessReport] = useState(null);
  const [readinessLoading, setReadinessLoading] = useState(false);
  const [cleaningRam, setCleaningRam] = useState(false);

  const [confirmPaperTray, setConfirmPaperTray] = useState(false);
  const [confirmTonerLevel, setConfirmTonerLevel] = useState(false);
  const [confirmMultiMonitor, setConfirmMultiMonitor] = useState(false);

  const [progressData, setProgressData] = useState(null);
  const [printingActive, setPrintingActive] = useState(job?.status === 'PRINTING_IN_PROGRESS');
  const [aborting, setAborting] = useState(false);
  const [reprinting, setReprinting] = useState(false);
  const [flushingDram, setFlushingDram] = useState(false);
  const [copiesAlreadyPrinted, setCopiesAlreadyPrinted] = useState(
    Math.max(0, Number(job?.copies_confirmed || 0))
  );

  const [violation, setViolation] = useState(null);
  const [violationStats, setViolationStats] = useState({ count: 0, maxAllowed: 3, remaining: 3, disabled: false });
  const enteredFullscreenRef = useRef(false);
  const lastViolationTsRef = useRef(0);

  useEffect(() => {
    if (!selectedPrinter && printers.length > 0) {
      const def = printers.find(p => p.default && p.online !== false) || printers.find(p => p.online !== false) || printers[0];
      if (def?.name) setSelectedPrinter(def.name);
    }
  }, [printers, selectedPrinter]);

  const selectedPrinterObj = printers.find(p => p.name === selectedPrinter) || null;
  const colorCapable = selectedPrinterObj ? (selectedPrinterObj.color_capable !== false) : true;
  const duplexCapable = selectedPrinterObj ? (selectedPrinterObj.duplex_capable !== false) : true;
  const printerHardwareOnline = selectedPrinterObj ? (selectedPrinterObj.online !== false) : true;
  const duplexHardwareMismatch = coeDuplexMode !== 'simplex' && !duplexCapable;

  useEffect(() => {
    if (!colorCapable && colorMode === 'color') setColorMode('mono');
  }, [colorCapable, colorMode]);

  const pagesPerCopyEst = Number(
    progressData?.pages_per_copy
    || preflightResult?.pages_per_copy
    || job?.estimated_pages_per_copy
    || 1
  );
  const totalCopies = Math.max(1, Number(job?.copies || 1));
  const calculatedSheetsNeeded = coeDuplexMode === 'simplex'
    ? pagesPerCopyEst * totalCopies
    : Math.ceil(pagesPerCopyEst / 2) * totalCopies;
  const hasDuplexOddWarning = coeDuplexMode !== 'simplex' && (pagesPerCopyEst % 2 === 1);

  const scanStationReadiness = useCallback(async (autoClean = false, printerOverride = null) => {
    if (!job?.job_id) return null;
    const prn = printerOverride !== null ? printerOverride : (selectedPrinter || null);
    setReadinessLoading(true);
    try {
      const res = await api.getOperatorReadiness(
        prn,
        Math.max(1, calculatedSheetsNeeded),
        coePaperSize,
        autoClean
      );
      setReadinessReport(res);
      if (res?.background_apps?.stopped?.length > 0) {
        toast.success(`Auto-stopped ${res.background_apps.stopped.length} app(s) (+${res.background_apps.freed_mb} MB RAM)`);
      }
      return res;
    } catch (err) {
      toast.error(err.message || 'Station readiness scan failed');
      return null;
    } finally {
      setReadinessLoading(false);
    }
  }, [job?.job_id, selectedPrinter, calculatedSheetsNeeded, coePaperSize]);

  const pollProgress = useCallback(async () => {
    if (!job?.job_id) return null;
    try {
      const res = await api.getOperatorJobProgress(job.job_id);
      setProgressData(res);
      const isPausedRam = res.status === 'WAITING_FOR_RAM' || Boolean(res?.ram_watchdog?.paused);
      const isRamTimeout = Boolean(res?.ram_watchdog?.timed_out) && !isPausedRam;
      const active = (res.status === 'PRINTING_IN_PROGRESS' && !isRamTimeout) || isPausedRam;
      setPrintingActive(active);
      if (
        typeof res.copies_completed === 'number'
        && (res.status === 'ABORTED' || res.status === 'PRINTING_IN_PROGRESS' || res.status === 'WAITING_FOR_RAM')
      ) {
        setCopiesAlreadyPrinted(prev => Math.max(prev, Number(res.copies_completed || 0)));
      }
      if (res.status === 'PRINTED' || res.status === 'completed') {
        onJobUpdated?.();
      }
      return res;
    } catch {
      return null;
    }
  }, [job?.job_id, onJobUpdated]);

  // Initial fullscreen request, readiness scan, and progress sync on console mount
  useEffect(() => {
    let mounted = true;
    const init = async () => {
      try {
        if (document.documentElement?.requestFullscreen && !document.fullscreenElement) {
          await document.documentElement.requestFullscreen();
          if (mounted) enteredFullscreenRef.current = true;
        } else if (document.fullscreenElement) {
          enteredFullscreenRef.current = true;
        }
      } catch {
        // Ignore if browser policy denies fullscreen
      }
      await scanStationReadiness(true);
      await pollProgress();
    };
    init();
    return () => { mounted = false; };
  }, []);

  // Poll live GDI telemetry every 450ms while printing
  useEffect(() => {
    if (!printingActive) return undefined;
    const timer = setInterval(() => {
      pollProgress();
    }, 450);
    return () => clearInterval(timer);
  }, [printingActive, pollProgress]);

  const recordSecurityViolation = useCallback(async (violationType, detail) => {
    if (!job?.job_id) return;
    const now = Date.now();
    // Debounce simultaneous blur+visibility events within 900ms into a single strike
    if (now - lastViolationTsRef.current < 900) return;
    lastViolationTsRef.current = now;
    setViolation({ type: violationType, detail });
    try {
      const res = await api.logOperatorSecurityViolation(violationType, job.job_id, detail);
      const count = Number(res?.violations || 1);
      const maxAllowed = Number(res?.max_allowed || 3);
      const remaining = Number(res?.remaining_warnings ?? Math.max(0, maxAllowed - count));
      const disabled = Boolean(res?.account_disabled);
      setViolationStats({ count, maxAllowed, remaining, disabled });
      if (disabled) {
        setPrintingActive(false);
        toast.error('OPERATOR ID DISABLED: Exceeded 3 security violations!');
        onOperatorDisabled?.(res);
      } else {
        toast.error(`Security Strike ${count}/${maxAllowed} — ${remaining} warning(s) remaining before ID lockout!`);
      }
    } catch (err) {
      if (String(err?.message || '').toLowerCase().includes('deactivated')) {
        setViolationStats(prev => ({ ...prev, disabled: true }));
        onOperatorDisabled?.({ account_disabled: true });
      }
    }
  }, [job?.job_id, onOperatorDisabled]);

  // Continuous background/capture watchdog every 2.5s while Live Print Console is mounted
  useEffect(() => {
    if (!job?.job_id || violationStats.disabled) return undefined;
    const bgTimer = setInterval(async () => {
      try {
        const res = await api.getOperatorReadiness(
          selectedPrinter || null,
          Math.max(1, calculatedSheetsNeeded),
          coePaperSize,
          true
        );
        setReadinessReport(res);
        const killedCaps = res?.background_apps?.capture_overlays_killed || [];
        if (killedCaps.length > 0) {
          recordSecurityViolation(
            'SCREEN_CAPTURE_APP_LAUNCHED',
            `Screen-capture tool (${killedCaps.map(k => k.name).join(', ')}) launched & terminated during console session.`
          );
        }
      } catch {
        // ignore transient poll failures
      }
    }, 2500);
    return () => clearInterval(bgTimer);
  }, [job?.job_id, selectedPrinter, calculatedSheetsNeeded, coePaperSize, violationStats.disabled, recordSecurityViolation]);

  // Continuous Anti-Tab-Switching, Anti-Overlay & Virtual-Desktop Switch Lockdown Guard
  useEffect(() => {
    if (!job?.job_id) return undefined;

    const triggerViolation = (violationType, detail) => {
      recordSecurityViolation(violationType, detail);
    };

    const onVisibilityChange = () => {
      if (document.hidden) {
        triggerViolation('TAB_OR_DESKTOP_SWITCH', 'Tab hidden or Windows Virtual Desktop switched while Live Print Console is open.');
      }
    };
    const onWindowBlur = () => {
      triggerViolation('WINDOW_FOCUS_LOST', 'Window focus left Print Console (Alt+Tab, Win+Tab, Virtual Desktop switch, or external overlay clicked).');
    };
    const onFullscreenChange = () => {
      if (!document.fullscreenElement && enteredFullscreenRef.current) {
        triggerViolation('FULLSCREEN_EXIT', 'Exited fullscreen workspace lockdown before completing console session.');
      }
    };
    const onKeyDown = (e) => {
      const k = String(e.key || '').toLowerCase();
      const blocked =
        (e.altKey && k === 'tab')
        || (e.ctrlKey && (k === 'tab' || k === 'w' || k === 'n' || k === 't'))
        || k === 'printscreen'
        || k === 'f12'
        || e.key === 'Meta';
      if (blocked) {
        e.preventDefault();
        e.stopPropagation();
        triggerViolation('BLOCKED_SHORTCUT', `Blocked shortcut intercepted (${e.key}).`);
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
  }, [job?.job_id, recordSecurityViolation]);

  // Frame-busting check
  if (typeof window !== 'undefined' && window.self !== window.top) {
    return (
      <div style={{ padding: 28, background: '#FEF2F2', border: '2px solid #EF4444', borderRadius: 16, color: '#991B1B', fontWeight: 800 }}>
        ⛔ Security Violation: Live Print Console cannot render inside an embedded iframe.
      </div>
    );
  }

  const handleResumeAfterViolation = async () => {
    try {
      if (document.documentElement?.requestFullscreen && !document.fullscreenElement) {
        await document.documentElement.requestFullscreen();
        enteredFullscreenRef.current = true;
      }
    } catch {
      // Ignore fullscreen denial
    }
    setViolation(null);
    await scanStationReadiness(true);
  };

  const handleAutoStopBackgroundApps = async () => {
    setCleaningRam(true);
    try {
      const res = await api.freeOperatorRam();
      toast.success(
        res.stopped?.length
          ? `Stopped ${res.stopped.length} app(s) (+${res.freed_mb} MB RAM freed)`
          : 'No additional safe-close apps found'
      );
      await scanStationReadiness(false);
    } catch (err) {
      toast.error(err.message || 'Auto-stop failed');
    } finally {
      setCleaningRam(false);
    }
  };

  const handlePreflightEstimate = async () => {
    if (!password) {
      toast.error('Enter your Print Operator password first to unlock dry-run page estimator');
      return;
    }
    setPreflighting(true);
    try {
      const res = await api.preflightOperatorJob(job.job_id, password);
      setPreflightResult(res);
      toast.success(`Preflight: ${res.pages_per_copy} pg/copy · ${coePaperSize}`);
      await scanStationReadiness(false);
    } catch (err) {
      toast.error(err.message || 'Preflight estimation failed');
    } finally {
      setPreflighting(false);
    }
  };

  const chkList = readinessReport?.checks || [];
  const chkPaper = chkList.find(c => c.id === 'paper_tray');
  const chkToner = chkList.find(c => c.id === 'toner_cartridge');
  const chkWorkspace = chkList.find(c => c.id === 'workspace');
  const chkSpooler = chkList.find(c => c.id === 'printer_spooler');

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

  const ramWatchdog = progressData?.ram_watchdog || null;
  const isWaitingForRam =
    progressData?.status === 'WAITING_FOR_RAM' || Boolean(ramWatchdog?.paused);
  const isCompleted =
    progressData?.status === 'PRINTED'
    || progressData?.db_status === 'completed'
    || job?.status === 'completed'
    || job?.status === 'PRINTED';
  const isInterrupted =
    !isCompleted
    && !isWaitingForRam
    && (
      job?.status === 'PRINTING_IN_PROGRESS'
      || progressData?.status === 'ABORTED'
      || Boolean(ramWatchdog?.timed_out)
      || (progressData?.status === 'ERROR' && progressData?.has_locked_qids)
    );

  const canStartLivePrint =
    !printingActive
    && !isCompleted
    && !isInterrupted
    && Boolean(readinessReport?.overall_ready)
    && printerHardwareOnline
    && !duplexHardwareMismatch
    && consumablesConfirmed
    && !violation
    && !violationStats.disabled
    && !readinessLoading
    && Boolean(password)
    && Boolean(selectedPrinter);

  const canPreviewPaper =
    printerCaps?.test_preview_enabled
    && !printingActive
    && !isCompleted
    && Boolean(readinessReport)
    && !nonPrinterBlocked
    && !violation
    && !violationStats.disabled
    && Boolean(password);

  const buildAttestation = () => (
    readinessReport
      ? {
          overall_ready: Boolean(readinessReport.overall_ready),
          ram_available_mb: readinessReport.ram?.available_mb,
          virtual_desktop_count: readinessReport.workspace?.virtual_desktop_count,
          monitor_count: readinessReport.workspace?.monitor_count,
          manual_confirm_paper_tray: Boolean(confirmPaperTray),
          manual_confirm_toner_level: Boolean(confirmTonerLevel),
          manual_confirm_single_display: Boolean(confirmMultiMonitor),
          checks_summary: chkList.map(c => ({ id: c.id, status: c.status })),
        }
      : null
  );

  const handleStartLivePrint = async () => {
    if (!canStartLivePrint) return;
    setPrintingActive(true);
    try {
      const res = await api.executeOperatorPrint(
        job.job_id,
        password,
        selectedPrinter,
        null,
        true,
        false,
        buildAttestation(),
        {
          printer_name: selectedPrinter,
          color_mode: colorMode,
          duplex_mode: coeDuplexMode,
          send_flush_page_after: true,
        },
        true
      );
      toast.success(`Live print streaming started (${res.copies} copies · Batch ${String(res.batch_id || '').slice(0, 8)}...)`);
      await pollProgress();
      onJobUpdated?.();
    } catch (err) {
      setPrintingActive(false);
      toast.error(err.message || 'Live print failed to start');
    }
  };

  const handlePreviewOnly = async () => {
    if (!canPreviewPaper) return;
    setPrintingActive(true);
    try {
      const res = await api.executeOperatorPrint(
        job.job_id,
        password,
        null,
        null,
        true,
        true,
        buildAttestation()
      );
      toast.success(`Testing preview ready (0 physical copies printed — job remains pending)`);
      if (res.preview_ready) {
        const blob = await api.fetchOperatorTestPaperPdfBlob(job.job_id, null, true);
        const url = URL.createObjectURL(blob);
        onOpenPreviewModal?.(job.job_id, url);
      }
      await pollProgress();
      onJobUpdated?.();
    } catch (err) {
      toast.error(err.message || 'Preview generation failed');
    } finally {
      setPrintingActive(false);
    }
  };

  const handleEmergencyAbort = async () => {
    setAborting(true);
    try {
      const res = await api.abortOperatorPrintJob(job.job_id);
      setPrintingActive(false);
      setCopiesAlreadyPrinted(Number(res.copies_completed || 0));
      toast.error(`Emergency abort complete — Spooler purged (${res.copies_completed} copies completed)`);
      await pollProgress();
      onJobUpdated?.();
    } catch (err) {
      toast.error(err.message || 'Emergency abort failed');
    } finally {
      setAborting(false);
    }
  };

  const handleResumeRemaining = async () => {
    if (!password || violation) return;
    if (copiesAlreadyPrinted < 0 || copiesAlreadyPrinted >= totalCopies) {
      toast.error(`Verified copies must be between 0 and ${totalCopies - 1}`);
      return;
    }
    setPrintingActive(true);
    try {
      const res = await api.resumeOperatorPrintJob(job.job_id, {
        password,
        copies_already_printed: copiesAlreadyPrinted,
        printer_name: selectedPrinter,
        print_settings: {
          printer_name: selectedPrinter,
          color_mode: colorMode,
          duplex_mode: coeDuplexMode,
          send_flush_page_after: true,
        },
        async_stream: true,
      });
      toast.success(`Resuming ${res.remaining_copies} remaining copies (Attempt #${res.attempt_number}, exact locked QIDs)`);
      await pollProgress();
      onJobUpdated?.();
    } catch (err) {
      setPrintingActive(false);
      toast.error(err.message || 'Resume failed');
    }
  };

  const handleReprintJammed = async () => {
    if (!password || violation || violationStats.disabled) {
      toast.error('Enter your Print Operator password to replace a jammed copy within the COE copy limit');
      return;
    }
    const intactBeforeJam = Math.max(0, Math.min(totalCopies - 1, Number(copiesCompleted) - 1));
    setReprinting(true);
    try {
      const res = await api.reprintJammedCopy(job.job_id, {
        password,
        count: 1,
        copies_intact: intactBeforeJam,
        printer_name: selectedPrinter,
        print_settings: {
          printer_name: selectedPrinter,
          color_mode: colorMode,
          duplex_mode: coeDuplexMode,
        },
      });
      toast.success(`Replaced 1 jammed sheet cleanly (${res.copies_completed} / ${totalCopies} intact • Attempt #${res.attempt_number})`);
      await pollProgress();
      onJobUpdated?.();
    } catch (err) {
      toast.error(err.message || 'Jammed-copy replacement failed');
    } finally {
      setReprinting(false);
    }
  };

  const handleFlushPrinterDram = async () => {
    setFlushingDram(true);
    try {
      const res = await api.flushPrinterDram(selectedPrinter || null);
      toast.success(`Sent 1 blank flush page to ${res.printer || 'printer'} DRAM`);
    } catch (err) {
      toast.error(err.message || 'DRAM flush failed');
    } finally {
      setFlushingDram(false);
    }
  };

  const copiesCompleted = Number(progressData?.copies_completed ?? job?.copies_confirmed ?? 0);
  const copiesRemaining = Math.max(0, totalCopies - copiesCompleted);
  const pctCopies = Math.min(100, Math.round((copiesCompleted / totalCopies) * 100));
  const spoolerZeroRetentionOk = chkSpooler?.details?.keep_printed_jobs_disabled !== false;
  const spoolerQueueCount = Number(
    progressData?.spooler_jobs_in_os_queue ?? chkSpooler?.details?.spooler_queue_count ?? 0
  );

  return (
    <div
      onContextMenu={e => e.preventDefault()}
      onDragStart={e => e.preventDefault()}
      style={{ display: 'flex', flexDirection: 'column', gap: 16, userSelect: 'none' }}
    >
      {/* Top Console Navigation Header */}
      <div style={{
        background: '#FFFFFF',
        border: '1.5px solid #E2E8F0',
        borderRadius: 16,
        padding: '14px 20px',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
        flexWrap: 'wrap',
        gap: 12,
      }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
          <button
            type="button"
            className="btn btn-ghost"
            disabled={printingActive}
            onClick={onBack}
            style={{ fontSize: 12, fontWeight: 700, padding: '7px 12px', borderRadius: 4, border: '1px solid var(--field-border)' }}
          >
            ← Back to Print Queue
          </button>
          <div>
            <div className="docket-mono" style={{ fontSize: 11, fontWeight: 500, color: 'var(--rosette)' }}>{job.job_id}</div>
            <div style={{ fontSize: 17, fontWeight: 700, fontFamily: 'var(--font-display)', color: 'var(--ink)' }}>{job.exam_title}</div>
          </div>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
          <span className="docket-mono" style={{
            background: 'var(--paper-elevated)',
            color: 'var(--ink)',
            border: '1px solid var(--rule)',
            padding: '4px 10px',
            borderRadius: 4,
            fontSize: 10.5,
            fontWeight: 500,
          }}>
            {coePaperSize} · {formatDuplexLabel(coeDuplexMode)} (COE Locked · 100% · 300 DPI)
          </span>
          <button
            type="button"
            disabled={readinessLoading || printingActive}
            onClick={() => scanStationReadiness(false)}
            style={{
              background: 'var(--paper-elevated)',
              color: 'var(--ink)',
              border: '1px solid var(--field-border)',
              borderRadius: 4,
              padding: '6px 12px',
              fontSize: 12,
              fontWeight: 700,
              cursor: 'pointer',
            }}
          >
            {readinessLoading ? 'Scanning...' : 'Re-Scan Hardware'}
          </button>
        </div>
      </div>

      {/* 5-Stage Horizontal Chain of Custody Pipeline */}
      {(() => {
        const isDonePrint = progressData?.status === 'PRINTED' || progressData?.status === 'completed' || job?.status === 'completed';
        const isReadinessReady = Boolean(readinessReport?.all_passed || readinessReport?.ready) || printingActive || isDonePrint;
        const stages = [
          { code: '01 · ENCRYPTED', label: 'Sealed Envelope', state: 'done', note: 'Done' },
          { code: '02 · ASSIGNED', label: 'Operator Assigned', state: 'done', note: 'Done' },
          { code: '03 · READINESS', label: 'Station Preflight', state: isReadinessReady ? 'done' : 'active', note: isReadinessReady ? 'Verified' : 'Waiting for you' },
          { code: '04 · SILENT PRINT', label: 'Direct GDI Output', state: isDonePrint ? 'done' : printingActive ? 'active' : 'future', note: isDonePrint ? 'Done' : printingActive ? 'Printing' : 'Not started' },
          { code: '05 · RAM SCRUB', label: 'Zeroization Proof', state: isDonePrint ? 'done' : 'future', note: isDonePrint ? 'Wiped' : 'Pending' },
        ];
        return (
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(140px, 1fr))', gap: 10 }}>
            {stages.map(st => {
              const borderColor = st.state === 'done' ? '#172554' : st.state === 'active' ? '#A8201A' : '#C9CDDA';
              const textColor = st.state === 'done' ? '#172554' : st.state === 'active' ? '#A8201A' : '#4B5575';
              return (
                <div
                  key={st.code}
                  style={{
                    background: '#FFFFFF',
                    border: '1px solid #B9BED0',
                    borderTop: `4px solid ${borderColor}`,
                    borderRadius: 4,
                    padding: '9px 11px',
                  }}
                >
                  <div className="docket-mono" style={{ fontSize: 9.5, fontWeight: 500, color: textColor, letterSpacing: '0.05em' }}>
                    {st.code}
                  </div>
                  <div style={{ fontSize: 12.5, fontWeight: 700, fontFamily: 'var(--font-display)', color: '#172554', marginTop: 2 }}>
                    {st.label}
                  </div>
                  <div style={{ fontSize: 10.5, color: st.state === 'active' ? '#A8201A' : '#4B5575', marginTop: 1 }}>
                    {st.note}
                  </div>
                </div>
              );
            })}
          </div>
        );
      })()}

      {/* Account Disabled Lockout Banner (> 3 Security Violations) */}
      {violationStats.disabled && (
        <div style={{
          background: '#A8201A',
          border: '2px solid #172554',
          borderRadius: 6,
          padding: '16px 20px',
          color: '#FFFFFF',
        }}>
          <div style={{ fontSize: 16, fontWeight: 700, fontFamily: 'var(--font-display)' }}>
            OPERATOR ID AUTOMATICALLY DISABLED ({violationStats.count} Violations Logged)
          </div>
          <div style={{ fontSize: 13, marginTop: 4, opacity: 0.95 }}>
            Your Print Operator account exceeded the maximum 3 workspace security violations. Active printing has been aborted and OS spooler purged. Contact the COE to review audit logs and reactivate your ID.
          </div>
        </div>
      )}

      {/* Continuous Violation Lockdown Alert */}
      {violation && !violationStats.disabled && (
        <div style={{
          background: '#FDF2F2',
          border: '2px solid #A8201A',
          borderRadius: 6,
          padding: '14px 18px',
          color: '#A8201A',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          flexWrap: 'wrap',
          gap: 12,
        }}>
          <div>
            <div style={{ fontSize: 14, fontWeight: 700, fontFamily: 'var(--font-display)' }}>
              Workspace Security Strike {violationStats.count} / {violationStats.maxAllowed} ({violation.type})
            </div>
            <div style={{ fontSize: 12.5, fontWeight: 600, marginTop: 2 }}>
              {violation.detail}
            </div>
            <div style={{ fontSize: 11.5, fontWeight: 700, color: '#A8201A', marginTop: 4 }}>
              Warning: Exceeding {violationStats.maxAllowed} violations ({violationStats.remaining} warning(s) remaining) will automatically DISABLE your Print Operator ID! (Note: Browser sandboxing detects Alt+Tab / PrintScreen violations and auto-stops capture apps, though OS keys cannot be blocked at kernel level.)
            </div>
          </div>
          <button
            type="button"
            onClick={handleResumeAfterViolation}
            style={{
              background: '#DC2626',
              color: '#FFFFFF',
              border: 'none',
              borderRadius: 9,
              padding: '8px 14px',
              fontSize: 12.5,
              fontWeight: 800,
              cursor: 'pointer',
            }}
          >
            🔒 Re-Scan Hardware &amp; Resume
          </button>
        </div>
      )}

      {/* Two-Column Station Layout */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(430px, 1fr))', gap: 18, alignItems: 'start' }}>
        {/* ══ LEFT PANEL: STATION SETTINGS & 6-POINT CHECKLIST ═════════════ */}
        <div style={{
          background: '#FFFFFF',
          border: '1.5px solid #E2E8F0',
          borderRadius: 16,
          padding: '18px 20px',
          display: 'flex',
          flexDirection: 'column',
          gap: 14,
        }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', borderBottom: '1px solid #F1F5F9', paddingBottom: 10 }}>
            <div>
              <h3 style={{ margin: 0, fontSize: 15, fontWeight: 900, color: '#0F172A' }}>
                Station Controls &amp; Pre-Print Checklist
              </h3>
              <div style={{ fontSize: 11.5, color: '#64748B' }}>
                Settings lock once physical GDI streaming starts
              </div>
            </div>
            <button
              type="button"
              onClick={onFetchPrinters}
              disabled={printingActive}
              style={{ fontSize: 11.5, fontWeight: 700, padding: '4px 10px', borderRadius: 7, border: '1px solid #CBD5E1', background: '#F8FAFC', cursor: 'pointer' }}
            >
              ↻ Refresh Printers
            </button>
          </div>

          {/* Printer Selector + Zero-Retention Badge */}
          <div>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 4 }}>
              <label className="input-label" style={{ fontSize: 11.5, fontWeight: 800, color: '#334155', margin: 0 }}>
                Target Windows Printer
              </label>
              <span style={{
                fontSize: 10.5,
                fontWeight: 800,
                padding: '2px 8px',
                borderRadius: 4,
                background: spoolerZeroRetentionOk ? '#DCFCE7' : '#FEE2E2',
                color: spoolerZeroRetentionOk ? '#166534' : '#991B1B',
              }}>
                {spoolerZeroRetentionOk
                  ? `🛡️ Zero-Retention Verified (${spoolerQueueCount} OS Queue)`
                  : '⛔ Keep Printed Documents Enabled (BLOCKED)'}
              </span>
            </div>
            <select
              className="inp"
              disabled={printingActive}
              value={selectedPrinter}
              onChange={e => {
                const nextPrn = e.target.value;
                setSelectedPrinter(nextPrn);
                scanStationReadiness(false, nextPrn);
              }}
              style={{ width: '100%', padding: '9px 12px', borderRadius: 9, border: '1.5px solid #93C5FD', background: '#F8FAFC', fontWeight: 700, fontSize: 13 }}
            >
              {printers.length === 0 ? (
                <option value="">No Physical Printer Detected</option>
              ) : (
                printers.map(p => (
                  <option key={p.name} value={p.name}>
                    🖨️ {p.name}{p.default ? ' (Default)' : ''}{p.port ? ` [${p.port}]` : ''}{p.online === false ? ' — OFFLINE / UNPLUGGED' : ' — ONLINE'}
                  </option>
                ))
              )}
            </select>
          </div>

          {/* Color & Duplex Controls (locked once printing starts) */}
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
            <div>
              <label className="input-label" style={{ fontSize: 11.5, fontWeight: 800, color: '#334155' }}>Color Mode</label>
              <select
                className="inp"
                disabled={printingActive}
                value={colorMode}
                onChange={e => setColorMode(e.target.value)}
                style={{ width: '100%', padding: '7px 10px', borderRadius: 8, border: '1px solid #CBD5E1', fontWeight: 700, fontSize: 12.5 }}
              >
                <option value="mono">Black &amp; White (Mono)</option>
                <option value="color" disabled={!colorCapable}>
                  Color {!colorCapable ? '(Unsupported)' : ''}
                </option>
              </select>
            </div>
            <div>
              <label className="input-label" style={{ fontSize: 11.5, fontWeight: 800, color: '#334155' }}>Sides / Duplex (COE Locked)</label>
              <div style={{
                width: '100%',
                padding: '8px 10px',
                borderRadius: 8,
                border: duplexHardwareMismatch ? '1.5px solid #EF4444' : '1px solid #BFDBFE',
                background: duplexHardwareMismatch ? '#FEF2F2' : '#EFF6FF',
                color: duplexHardwareMismatch ? '#991B1B' : '#1E3A8A',
                fontWeight: 800,
                fontSize: 12,
              }}>
                🔒 {formatDuplexLabel(coeDuplexMode)}
                {duplexHardwareMismatch ? ' (Printer lacks duplex hardware!)' : ' (Locked by COE)'}
              </div>
            </div>
          </div>

          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8, background: '#F8FAFC', border: '1px solid #E2E8F0', borderRadius: 10, padding: '8px 12px', fontSize: 12 }}>
            <span style={{ fontWeight: 700, color: '#0F172A' }}>
              📄 Sheet Plan: {pagesPerCopyEst} pg/copy × {totalCopies} = <strong>{calculatedSheetsNeeded} physical sheet(s)</strong>
            </span>
            <span style={{
              fontSize: 11,
              fontWeight: 800,
              color: '#047857',
              background: '#ECFDF5',
              border: '1px solid #A7F3D0',
              padding: '3px 9px',
              borderRadius: 4,
            }}>
              🛡️ Auto Printer DRAM Flush Enforced After Print
            </span>
          </div>
          {hasDuplexOddWarning && (
            <div style={{ background: '#FEF3C7', border: '1px solid #FCD34D', borderRadius: 8, padding: '6px 10px', fontSize: 11.5, color: '#92400E', fontWeight: 700 }}>
              ⚠️ Odd page count per copy ({pagesPerCopyEst} pages) — final reverse side will stay blank in duplex mode.
            </div>
          )}

          {/* 6-Point Automated Readiness Checklist */}
          <div style={{ background: '#F8FAFC', border: '1px solid #E2E8F0', borderRadius: 12, padding: '12px', display: 'flex', flexDirection: 'column', gap: 8 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <span style={{ fontSize: 11.5, fontWeight: 800, color: '#334155', textTransform: 'uppercase' }}>
                6-Point Hardware &amp; Workspace Checklist
              </span>
              <button
                type="button"
                disabled={cleaningRam || readinessLoading || printingActive}
                onClick={handleAutoStopBackgroundApps}
                style={{ fontSize: 11, fontWeight: 800, padding: '4px 9px', borderRadius: 7, border: '1px solid #3B82F6', background: '#EFF6FF', color: '#1D4ED8', cursor: 'pointer' }}
              >
                {cleaningRam ? 'Cleaning...' : '🧹 Auto-Stop Background Apps'}
              </button>
            </div>

            {readinessLoading && !readinessReport ? (
              <div style={{ fontSize: 12, color: '#475569' }}>Running station checks...</div>
            ) : (
              chkList.map(chk => {
                const st = chk.status === 'PASS'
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
                      <span style={{ background: st.bg, color: st.fg, padding: '2px 8px', borderRadius: 4, fontSize: 10, fontWeight: 800 }}>
                        {st.label}
                      </span>
                    </div>
                    <div style={{ fontSize: 11.5, color: '#475569', marginTop: 2 }}>{chk.summary}</div>

                    {chk.id === 'paper_tray' && needsPaperConfirm && (
                      <label style={{ display: 'flex', alignItems: 'center', gap: 6, marginTop: 5, fontSize: 11.5, fontWeight: 700, color: '#1E40AF', cursor: 'pointer' }}>
                        <input type="checkbox" disabled={printingActive} checked={confirmPaperTray} onChange={e => setConfirmPaperTray(e.target.checked)} />
                        Confirm at least {calculatedSheetsNeeded} {coePaperSize} sheets loaded
                      </label>
                    )}
                    {chk.id === 'toner_cartridge' && needsTonerConfirm && (
                      <label style={{ display: 'flex', alignItems: 'center', gap: 6, marginTop: 5, fontSize: 11.5, fontWeight: 700, color: '#1E40AF', cursor: 'pointer' }}>
                        <input type="checkbox" disabled={printingActive} checked={confirmTonerLevel} onChange={e => setConfirmTonerLevel(e.target.checked)} />
                        Confirm black toner / ink cartridge level is sufficient
                      </label>
                    )}
                    {chk.id === 'workspace' && needsMonitorConfirm && (
                      <label style={{ display: 'flex', alignItems: 'center', gap: 6, marginTop: 5, fontSize: 11.5, fontWeight: 700, color: '#92400E', cursor: 'pointer' }}>
                        <input type="checkbox" disabled={printingActive} checked={confirmMultiMonitor} onChange={e => setConfirmMultiMonitor(e.target.checked)} />
                        Confirm secondary / mirrored monitor is turned off
                      </label>
                    )}
                  </div>
                );
              })
            )}

            {readinessReport?.background_apps?.manual_required?.length > 0 && (
              <div style={{ background: '#FFFBEB', border: '1.5px solid #F59E0B', borderRadius: 8, padding: '8px 10px', fontSize: 11.5, color: '#92400E' }}>
                <div style={{ fontWeight: 800, marginBottom: 4 }}>
                  ⚠️ Manual Task Manager (Ctrl + Shift + Esc) Closure List:
                </div>
                {readinessReport.background_apps.manual_required.slice(0, 6).map((p, i) => (
                  <div key={`${p.pid}-${i}`} style={{ fontSize: 11, display: 'flex', justifyContent: 'space-between', gap: 8 }}>
                    <span><strong>PID {p.pid}</strong> · {p.name}</span>
                    <span style={{ fontWeight: 800 }}>{p.memory_mb} MB</span>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Password + Estimate + Start Print Controls */}
          <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            <div style={{ display: 'flex', gap: 8, alignItems: 'flex-end' }}>
              <div style={{ flex: 1 }}>
                <label className="input-label" style={{ fontSize: 11.5, fontWeight: 800, color: '#334155' }}>
                  Operator Password Confirmation
                </label>
                <input
                  type="password"
                  className="inp"
                  disabled={printingActive}
                  value={password}
                  onChange={e => setPassword(e.target.value)}
                  placeholder="Enter operator password to unlock ML-KEM SK"
                  style={{ width: '100%', padding: '9px 12px', borderRadius: 8, border: '1px solid #CBD5E1' }}
                />
              </div>
              <button
                type="button"
                disabled={!password || preflighting || printingActive}
                onClick={handlePreflightEstimate}
                style={{
                  padding: '9px 13px',
                  borderRadius: 8,
                  border: '1px solid #7DD3FC',
                  background: '#F0F9FF',
                  color: '#0369A1',
                  fontSize: 12,
                  fontWeight: 800,
                  cursor: 'pointer',
                  whiteSpace: 'nowrap',
                }}
              >
                {preflighting ? 'Estimating...' : '📏 Estimate Pages'}
              </button>
            </div>

            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
              <button
                type="button"
                disabled={!canStartLivePrint}
                onClick={handleStartLivePrint}
                style={{
                  flex: 1,
                  padding: '11px 16px',
                  borderRadius: 10,
                  border: 'none',
                  background: canStartLivePrint ? 'linear-gradient(135deg, #2563EB, #1D4ED8)' : '#94A3B8',
                  color: '#FFFFFF',
                  fontSize: 13.5,
                  fontWeight: 900,
                  cursor: canStartLivePrint ? 'pointer' : 'not-allowed',
                }}
              >
                {printingActive ? '🖨️ Streaming Copies in RAM...' : isCompleted ? '✅ Job Printed & Locked' : `🖨️ Start Live Print (${totalCopies} Copies)`}
              </button>

              {printerCaps?.test_preview_enabled && (
                <button
                  type="button"
                  disabled={!canPreviewPaper}
                  onClick={handlePreviewOnly}
                  style={{
                    padding: '11px 14px',
                    borderRadius: 10,
                    border: 'none',
                    background: canPreviewPaper ? 'linear-gradient(135deg, #D97706, #B45309)' : '#CBD5E1',
                    color: '#FFFFFF',
                    fontSize: 12.5,
                    fontWeight: 800,
                    cursor: canPreviewPaper ? 'pointer' : 'not-allowed',
                  }}
                >
                  👁️ Preview Paper
                </button>
              )}
            </div>
          </div>
        </div>

        {/* ══ RIGHT PANEL: LIVE STATION TELEMETRY & POWER-CUT RECOVERY ═════════ */}
        <div style={{
          background: '#FFFFFF',
          border: '1.5px solid #E2E8F0',
          borderRadius: 16,
          padding: '18px 20px',
          display: 'flex',
          flexDirection: 'column',
          gap: 16,
        }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', borderBottom: '1px solid #F1F5F9', paddingBottom: 10, flexWrap: 'wrap', gap: 8 }}>
            <div>
              <h3 style={{ margin: 0, fontSize: 15, fontWeight: 900, color: '#0F172A' }}>
                Live Print Station Telemetry
              </h3>
              <div style={{ fontSize: 11.5, color: '#64748B' }}>
                Printer: <strong>{progressData?.printer_name || selectedPrinter || 'Not Selected'}</strong>
                {progressData?.batch_id ? ` · Batch ${progressData.batch_id.slice(0, 10)}... (Attempt #${progressData.attempt_number || 1})` : ''}
              </div>
            </div>
            <span style={{
              background: isCompleted ? '#DCFCE7' : isWaitingForRam ? '#FEF3C7' : progressData?.status === 'PREVIEW_READY' ? '#FEF3C7' : printingActive ? '#DBEAFE' : isInterrupted ? '#FEF3C7' : '#F1F5F9',
              color: isCompleted ? '#166534' : isWaitingForRam ? '#B45309' : progressData?.status === 'PREVIEW_READY' ? '#92400E' : printingActive ? '#1D4ED8' : isInterrupted ? '#92400E' : '#475569',
              padding: '4px 10px',
              borderRadius: 4,
              fontSize: 11,
              fontWeight: 900,
              textTransform: 'uppercase',
            }}>
              {isCompleted
                ? 'PRINTED'
                : isWaitingForRam
                ? 'WAITING FOR RAM'
                : progressData?.status === 'PREVIEW_READY'
                ? 'PREVIEW ONLY (NOT PRINTED)'
                : (progressData?.status || job.status)}
            </span>
          </div>

          {/* Copy Progress Counters */}
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 10, textAlign: 'center' }}>
            <div style={{ background: '#ECFDF5', border: '1px solid #A7F3D0', borderRadius: 12, padding: '12px 8px' }}>
              <div style={{ fontSize: 11, fontWeight: 800, color: '#047857' }}>COPIES COMPLETED</div>
              <div style={{ fontSize: 28, fontWeight: 900, color: '#065F46', lineHeight: 1.1 }}>{copiesCompleted}</div>
            </div>
            <div style={{ background: '#EFF6FF', border: '1px solid #BFDBFE', borderRadius: 12, padding: '12px 8px' }}>
              <div style={{ fontSize: 11, fontWeight: 800, color: '#1D4ED8' }}>COPIES REMAINING</div>
              <div style={{ fontSize: 28, fontWeight: 900, color: '#1E3A8A', lineHeight: 1.1 }}>{copiesRemaining}</div>
            </div>
            <div style={{ background: '#F8FAFC', border: '1px solid #CBD5E1', borderRadius: 12, padding: '12px 8px' }}>
              <div style={{ fontSize: 11, fontWeight: 800, color: '#475569' }}>TOTAL COPIES</div>
              <div style={{ fontSize: 28, fontWeight: 900, color: '#0F172A', lineHeight: 1.1 }}>{totalCopies}</div>
            </div>
          </div>

          {/* Active Page Stream Progress Bar */}
          <div style={{ background: '#F8FAFC', border: '1px solid #E2E8F0', borderRadius: 12, padding: '12px 14px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', fontSize: 12, fontWeight: 800, color: '#0F172A', marginBottom: 8 }}>
              <span>
                {isWaitingForRam
                  ? `Paused after Copy ${copiesCompleted} of ${totalCopies} • Waiting for RAM >= ${ramWatchdog?.resume_threshold_mb || 1024} MB`
                  : printingActive
                  ? `Streaming Copy ${progressData?.current_copy || 1} of ${totalCopies} • Page ${progressData?.current_page || 1} of ${pagesPerCopyEst}`
                  : isCompleted
                  ? `Batch Completed (${totalCopies} / ${totalCopies} Copies Delivered)`
                  : progressData?.status === 'PREVIEW_READY'
                  ? `Testing Preview Generated (0 / ${totalCopies} Physical Copies Printed — Job Pending)`
                  : `Ready to stream ${totalCopies} collated copy batch (${pagesPerCopyEst} pg/copy)`}
              </span>
              <span>{pctCopies}%</span>
            </div>
            <div style={{ height: 10, background: '#E2E8F0', borderRadius: 4, overflow: 'hidden' }}>
              <div style={{
                width: `${pctCopies}%`,
                height: '100%',
                background: isCompleted ? '#10B981' : 'linear-gradient(90deg, #2563EB, #3B82F6)',
                transition: 'width 0.3s ease',
              }} />
            </div>
          </div>

          {/* Spooler Shield & RAM Live Telemetry */}
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10, fontSize: 12 }}>
            <div style={{ background: '#F0FDF4', border: '1px solid #BBF7D0', borderRadius: 10, padding: '10px 12px' }}>
              <div style={{ fontSize: 10.5, fontWeight: 800, color: '#15803D' }}>SPOOLER SHIELD</div>
              <div style={{ fontWeight: 800, color: '#166534', marginTop: 2 }}>
                Zero-Retention / {spoolerQueueCount} OS Queue Files
              </div>
            </div>
            <div style={{ background: '#F0F9FF', border: '1px solid #BAE6FD', borderRadius: 10, padding: '10px 12px' }}>
              <div style={{ fontSize: 10.5, fontWeight: 800, color: '#0369A1' }}>LIVE RAM MONITOR</div>
              <div style={{ fontWeight: 800, color: '#0C4A6E', marginTop: 2 }}>
                Free: {Number(progressData?.available_ram_mb ?? readinessReport?.ram?.available_mb ?? 0).toFixed(0)} MB · Peak RSS: {Number(progressData?.peak_ram_mb ?? 0).toFixed(0)} MB
              </div>
            </div>
          </div>

          {/* Between-Copy RAM Pause Watchdog Banner */}
          {isWaitingForRam && ramWatchdog && (
            <div style={{
              background: '#FFFBEB',
              border: '2px solid #F59E0B',
              borderRadius: 12,
              padding: '14px',
              display: 'flex',
              flexDirection: 'column',
              gap: 8,
            }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8 }}>
                <span style={{ fontSize: 13.5, fontWeight: 900, color: '#92400E' }}>
                  ⏳ Between-Copy RAM Pause Watchdog Active (Pause #{ramWatchdog.pause_count || 1})
                </span>
                <span style={{ fontSize: 11.5, fontWeight: 800, background: '#FEF3C7', color: '#B45309', padding: '2px 8px', borderRadius: 4, border: '1px solid #F59E0B' }}>
                  {Math.round(Number(ramWatchdog.wait_elapsed_sec || 0))}s / {Math.round(Number(ramWatchdog.wait_timeout_sec || 120))}s
                </span>
              </div>
              <div style={{ fontSize: 12, color: '#78350F', lineHeight: 1.45 }}>
                Physical spooler is idle after Copy #{copiesCompleted}. Free RAM dropped to{' '}
                <strong>{Number(ramWatchdog.available_ram_mb ?? progressData?.available_ram_mb ?? 0).toFixed(0)} MB</strong>{' '}
                (&lt; {ramWatchdog.pause_threshold_mb || 768} MB). Printing will automatically resume on the exact locked paper once free RAM reaches{' '}
                <strong>{ramWatchdog.resume_threshold_mb || 1024} MB</strong>.
              </div>
              {Array.isArray(ramWatchdog.auto_stopped) && ramWatchdog.auto_stopped.length > 0 && (
                <div style={{ fontSize: 11.5, color: '#065F46', background: '#ECFDF5', border: '1px solid #A7F3D0', borderRadius: 8, padding: '6px 10px' }}>
                  ✓ Auto-stopped {ramWatchdog.auto_stopped.length} background app(s):{' '}
                  {ramWatchdog.auto_stopped.map(p => `${p.name} (${p.memory_mb} MB)`).join(', ')}
                </div>
              )}
              {Array.isArray(ramWatchdog.manual_required) && ramWatchdog.manual_required.length > 0 && (
                <div style={{ fontSize: 11.5, color: '#991B1B', background: '#FEF2F2', border: '1px solid #FECACA', borderRadius: 8, padding: '8px 10px' }}>
                  <div style={{ fontWeight: 800, marginBottom: 4 }}>
                    ⚠️ Close High-RAM Apps Manually (Task Manager: Ctrl + Shift + Esc):
                  </div>
                  {ramWatchdog.manual_required.slice(0, 5).map((p, idx) => (
                    <div key={`${p.pid}-${idx}`} style={{ fontFamily: 'monospace', fontSize: 11 }}>
                      • {p.name} (PID {p.pid}) — {p.memory_mb} MB ({p.reason || 'High RAM'})
                    </div>
                  ))}
                </div>
              )}
              <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
                <button
                  type="button"
                  disabled={cleaningRam}
                  onClick={handleAutoStopBackgroundApps}
                  style={{
                    padding: '6px 12px',
                    borderRadius: 8,
                    border: '1px solid #F59E0B',
                    background: '#FFFFFF',
                    color: '#92400E',
                    fontSize: 11.5,
                    fontWeight: 800,
                    cursor: 'pointer',
                  }}
                >
                  {cleaningRam ? 'Reclaiming RAM...' : '🧹 Re-Run Safe RAM Cleanup'}
                </button>
              </div>
            </div>
          )}

          {/* Emergency Abort while printing */}
          {printingActive && (
            <button
              type="button"
              disabled={aborting}
              onClick={handleEmergencyAbort}
              style={{
                padding: '10px 14px',
                borderRadius: 10,
                border: 'none',
                background: '#DC2626',
                color: '#FFFFFF',
                fontSize: 13,
                fontWeight: 900,
                cursor: 'pointer',
              }}
            >
              {aborting ? '🛑 Aborting & Purging Spooler...' : '🛑 Emergency Abort & Purge Spooler'}
            </button>
          )}

          {/* Power-Cut / Paper Jam Continuation Recovery */}
          {isInterrupted && (
            <div style={{
              background: '#FFFBEB',
              border: '2px solid #F59E0B',
              borderRadius: 12,
              padding: '14px',
              display: 'flex',
              flexDirection: 'column',
              gap: 10,
            }}>
              <div style={{ fontSize: 13.5, fontWeight: 900, color: '#92400E' }}>
                ⚡ Paper Jam / Interrupted Batch Recovery (Strict {totalCopies}-Copy Cap)
              </div>
              <div style={{ fontSize: 12, color: '#78350F' }}>
                {progressData?.error_detail
                  ? `Fault recorded: ${progressData.error_detail}. `
                  : ''}
                Count intact copies already in the output tray (0–{Math.max(0, totalCopies - 1)}). Printing continues strictly from Copy #{copiesAlreadyPrinted + 1} up to Copy #{totalCopies} — never exceeding {totalCopies} total copies.
              </div>
              <div style={{ display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap' }}>
                <label style={{ fontSize: 12, fontWeight: 800, color: '#78350F' }}>
                  Verified Intact Tray Copies:
                  <input
                    type="number"
                    min={0}
                    max={Math.max(0, totalCopies - 1)}
                    value={copiesAlreadyPrinted}
                    onChange={e => setCopiesAlreadyPrinted(Math.min(Math.max(0, totalCopies - 1), Math.max(0, parseInt(e.target.value, 10) || 0)))}
                    style={{ width: 72, marginLeft: 8, padding: '5px 8px', borderRadius: 6, border: '1px solid #F59E0B', fontWeight: 800 }}
                  />
                </label>
                <button
                  type="button"
                  disabled={printingActive || !password || Boolean(violation) || violationStats.disabled || !readinessReport?.overall_ready}
                  onClick={handleResumeRemaining}
                  style={{
                    flex: 1,
                    padding: '9px 14px',
                    borderRadius: 9,
                    border: 'none',
                    background: (!password || violation || violationStats.disabled || !readinessReport?.overall_ready) ? '#94A3B8' : '#D97706',
                    color: '#FFFFFF',
                    fontSize: 12.5,
                    fontWeight: 900,
                    cursor: (!password || violation || violationStats.disabled || !readinessReport?.overall_ready) ? 'not-allowed' : 'pointer',
                  }}
                >
                  ⚡ Continue From Copy #{copiesAlreadyPrinted + 1} ({Math.max(0, totalCopies - copiesAlreadyPrinted)} Remaining of {totalCopies})
                </button>
              </div>
            </div>
          )}

          {/* Post-Print & Jam Replacement Tools (Bounded within COE Copy Cap) */}
          <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', paddingTop: 6, borderTop: '1px solid #F1F5F9' }}>
            {isCompleted && (
              <button
                type="button"
                disabled={reprinting || printingActive || !password || Boolean(violation) || violationStats.disabled || !readinessReport?.overall_ready}
                onClick={handleReprintJammed}
                title={`Replaces 1 crumpled/jammed copy without exceeding ${totalCopies} total intact copies`}
                style={{
                  flex: 1,
                  padding: '9px 12px',
                  borderRadius: 9,
                  border: '1px solid #CBD5E1',
                  background: '#F8FAFC',
                  color: '#0F172A',
                  fontSize: 12,
                  fontWeight: 800,
                  cursor: (reprinting || printingActive || !password || Boolean(violation) || violationStats.disabled || !readinessReport?.overall_ready) ? 'not-allowed' : 'pointer',
                }}
              >
                {reprinting ? 'Replacing...' : `♻️ Replace 1 Damaged Sheet (Cap: ${totalCopies})`}
              </button>
            )}
            <button
              type="button"
              disabled={flushingDram || printingActive}
              onClick={handleFlushPrinterDram}
              style={{
                flex: 1,
                padding: '9px 12px',
                borderRadius: 9,
                border: '1px solid #CBD5E1',
                background: '#F8FAFC',
                color: '#0F172A',
                fontSize: 12,
                fontWeight: 800,
                cursor: 'pointer',
              }}
            >
              {flushingDram ? 'Flushing...' : '🧹 Flush Printer DRAM'}
            </button>
          </div>
          <div style={{ fontSize: 11, color: '#64748B', fontStyle: 'italic' }}>
            Auto Printer DRAM Flush runs automatically after every batch; power-cycle the physical printer at the end of your exam shift for hardware assurance.
          </div>
        </div>
      </div>
    </div>
  );
}
