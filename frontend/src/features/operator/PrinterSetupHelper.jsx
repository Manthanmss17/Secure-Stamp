import React from 'react';
import { Printer, RefreshCw } from 'lucide-react';
import { StatusPill } from '../../shared/ui/FeedbackUi';

export default function PrinterSetupHelper({ printers = [], loading = false, onRefresh }) {
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <div style={{
        background: '#FFFFFF',
        border: '1px solid var(--rule)',
        borderRadius: 6,
        padding: '18px 20px',
        display: 'flex',
        flexDirection: 'column',
        gap: 12,
      }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 10 }}>
          <div>
            <h3 style={{ margin: 0, fontSize: 16, fontWeight: 700, fontFamily: 'var(--font-display)', color: 'var(--ink)', display: 'inline-flex', alignItems: 'center', gap: 7 }}>
              <Printer size={17} strokeWidth={1.75} aria-hidden="true" />
              <span>Windows Printer &amp; Spooler Security Helper</span>
            </h3>
            <div style={{ fontSize: 12, color: 'var(--muted)', marginTop: 2 }}>
              Inspects local Windows queues returned by <code className="docket-mono">station_agent</code> and explains exact steps to satisfy <code className="docket-mono">docs/PRINTER_SECURITY.md</code>.
            </div>
          </div>
          <button
            type="button"
            className="btn btn-ghost"
            onClick={onRefresh}
            disabled={loading}
            style={{ fontSize: 12, fontWeight: 700, padding: '7px 12px', border: '1px solid var(--field-border)', borderRadius: 4 }}
          >
            <RefreshCw size={13} strokeWidth={1.75} className={loading ? 'animate-spin' : ''} aria-hidden="true" />
            <span>{loading ? 'Scanning Windows Queues (up to 90s)...' : 'Scan Windows Printers'}</span>
          </button>
        </div>

        <div style={{ background: 'var(--paper-elevated)', border: '1px solid var(--rule)', borderRadius: 4, padding: '12px 14px', fontSize: 12, color: 'var(--ink)', lineHeight: 1.55 }}>
          <strong>Mandatory Exam-Cell Windows Queue Settings:</strong>
          <ol style={{ margin: '6px 0 0 18px', padding: 0 }}>
            <li>Open <strong>Bluetooth &amp; devices → Printers &amp; scanners → Printer properties → Ports</strong>: bind to Direct <code>USB001</code> or a static <strong>Standard TCP/IP Port</strong> (never <code>WSD</code> or a shared <code>\\server\printer</code> UNC queue).</li>
            <li>Open the <strong>Advanced</strong> tab: select <strong>Print directly to the printer</strong> and ensure <strong>Keep printed documents</strong> is <strong>UNCHECKED</strong>.</li>
            <li>Open the <strong>Sharing</strong> tab: leave <strong>Share this printer</strong> UNCHECKED (<code>Shared = False</code>).</li>
            <li>Disable front-panel Walk-Up USB printing, Job Retention, and FTP/Telnet/SMBv1 in the printer EWS, and confirm BitLocker TPM protection on Windows.</li>
          </ol>
        </div>

        {printers.length === 0 ? (
          <div style={{ fontSize: 12.5, color: '#64748B', padding: '10px 4px' }}>
            {loading ? 'Querying local Windows print spooler...' : 'No physical non-PDF printers detected yet. Click "Scan Windows Printers" above.'}
          </div>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            {printers.map((p) => {
              const port = String(p.port || p.port_name || 'Unknown');
              const isWsd = port.toUpperCase().startsWith('WSD');
              const isUnc = port.startsWith('\\\\') || Boolean(p.shared);
              const keepPrinted = Boolean(p.keep_printed_documents);
              const notDirect = p.direct_print === false;
              const issues = [];
              if (isWsd) issues.push('Uses WSD dynamic port — switch to Standard TCP/IP Port');
              if (isUnc) issues.push('Shared / UNC queue — disable sharing and map directly');
              if (keepPrinted) issues.push('Keep printed documents is ON — uncheck in Printer Properties -> Advanced');
              if (notDirect) issues.push('Spooler not set to Print directly to the printer');
              if (!p.online) issues.push('Printer reports OFFLINE or unreachable');

              return (
                <div
                  key={p.name}
                  style={{
                    border: `1.5px solid ${issues.length > 0 ? 'var(--warning)' : 'var(--success)'}`,
                    background: issues.length > 0 ? 'var(--warning-tint)' : 'var(--success-tint)',
                    borderRadius: 4,
                    padding: '12px 14px',
                    display: 'flex',
                    flexDirection: 'column',
                    gap: 6,
                  }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8 }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                      <strong style={{ fontSize: 13.5, color: '#0F172A' }}>{p.name}</strong>
                      <StatusPill
                        tone={issues.length === 0 ? 'success' : 'warning'}
                        label={issues.length === 0 ? 'HARDENING OK' : `${issues.length} FIX NEEDED`}
                      />
                    </div>
                    <span className="mono" style={{ fontSize: 11.5, color: '#475569' }}>
                      Port: {port} · {p.transport || 'Local'}
                    </span>
                  </div>
                  {issues.length > 0 ? (
                    <ul style={{ margin: '2px 0 0 18px', padding: 0, fontSize: 12, color: '#92400E' }}>
                      {issues.map((msg, i) => <li key={i}>{msg}</li>)}
                    </ul>
                  ) : (
                    <div style={{ fontSize: 12, color: '#065F46' }}>
                      Direct/TCP port verified, Keep Printed Documents disabled, non-shared queue.
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
