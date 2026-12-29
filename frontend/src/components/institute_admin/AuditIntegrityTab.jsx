import React, { useState, useEffect, useCallback } from 'react';
import { Download, FileCheck2, RefreshCw, ScrollText, ShieldAlert, ShieldCheck } from 'lucide-react';
import toast from 'react-hot-toast';
import { api } from '../../shared/api';

export default function AuditIntegrityTab({ serverOnline }) {
  const [logs, setLogs] = useState([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(false);
  const [verifyRes, setVerifyRes] = useState(null);
  const [verifying, setVerifying] = useState(false);
  const [filters, setFilters] = useState({
    role: '',
    actor: '',
    event_type: '',
    job_id: '',
    q: '',
    page: 1,
    page_size: 25,
  });

  const loadLogs = useCallback(async () => {
    if (!serverOnline) return;
    setLoading(true);
    try {
      const res = await api.getInstituteAuditLogs(filters);
      setLogs(res.logs || []);
      setTotal(Number(res.total || 0));
    } catch (err) {
      toast.error(err.message || 'Failed loading audit logs');
    } finally {
      setLoading(false);
    }
  }, [serverOnline, filters]);

  useEffect(() => {
    loadLogs();
  }, [loadLogs]);

  const handleVerifyChain = async () => {
    setVerifying(true);
    try {
      const res = await api.verifyInstituteAuditChain();
      setVerifyRes(res);
      if (res.valid) toast.success(res.detail);
      else toast.error(`TAMPER DETECTED at line ${res.broken_index}: ${res.detail}`);
    } catch (err) {
      toast.error(err.message || 'Hash-chain verification failed');
    } finally {
      setVerifying(false);
    }
  };

  const handleExportCsv = async () => {
    try {
      const blob = await api.exportInstituteAuditCsvBlob(filters);
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'securestamp_audit_compliance.csv';
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      toast.success('Exported CSV compliance report');
    } catch (err) {
      toast.error(err.message || 'Export failed');
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      {/* Verification & Export Bar */}
      <div style={{ background: '#FFFFFF', borderRadius: 6, border: '1px solid var(--rule)', padding: '16px 20px', display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 12 }}>
        <div>
          <h3 style={{ margin: 0, fontSize: 16, fontWeight: 700, fontFamily: 'var(--font-display)', color: 'var(--ink)', display: 'inline-flex', alignItems: 'center', gap: 7 }}>
            <ScrollText size={16} strokeWidth={1.75} aria-hidden="true" />
            <span>Cryptographic Audit Trail &amp; Tamper-Evident Integrity Explorer</span>
          </h3>
          <div style={{ fontSize: 12, color: 'var(--muted)', marginTop: 2 }}>
            Verify SHA-256 hash-chaining across stored audit events and export filtered compliance reports.
          </div>
        </div>
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
          <button
            type="button"
            className="btn btn-primary"
            disabled={verifying}
            onClick={handleVerifyChain}
            style={{ background: 'var(--release-gradient)', color: '#FFFFFF', fontSize: 12.5, fontWeight: 700, padding: '8px 14px', borderRadius: 4 }}
          >
            {verifying ? <RefreshCw size={14} strokeWidth={1.75} className="animate-spin" aria-hidden="true" /> : <ShieldCheck size={14} strokeWidth={1.75} aria-hidden="true" />}
            <span>{verifying ? 'Verifying...' : 'Verify Cryptographic Hash Chain'}</span>
          </button>
          <button
            type="button"
            className="btn btn-ghost"
            onClick={handleExportCsv}
            style={{ fontSize: 12.5, fontWeight: 700, border: '1px solid var(--field-border)', background: 'var(--paper-elevated)', color: 'var(--ink)', padding: '8px 14px', borderRadius: 4 }}
          >
            <Download size={14} strokeWidth={1.75} aria-hidden="true" />
            <span>Export CSV Compliance Report</span>
          </button>
        </div>
      </div>

      {verifyRes && (
        <div style={{
          padding: '12px 16px',
          borderRadius: 4,
          border: `1.5px solid ${verifyRes.valid ? 'var(--success)' : 'var(--stamp)'}`,
          background: verifyRes.valid ? 'var(--success-tint)' : 'var(--stamp-tint)',
          color: verifyRes.valid ? 'var(--success)' : 'var(--stamp)',
          fontSize: 13,
          fontWeight: 700,
          display: 'flex',
          alignItems: 'center',
          gap: 8,
        }}>
          {verifyRes.valid ? <FileCheck2 size={16} strokeWidth={1.75} aria-hidden="true" /> : <ShieldAlert size={16} strokeWidth={1.75} aria-hidden="true" />}
          <span>
            {verifyRes.valid
              ? verifyRes.detail
              : `TAMPER ALERT (Line / Index #${verifyRes.broken_index}): ${verifyRes.detail}`}
          </span>
        </div>
      )}

      {/* Filters */}
      <div style={{ background: '#FFFFFF', borderRadius: 6, border: '1px solid var(--rule)', padding: '14px 18px', display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))', gap: 10 }}>
        <select className="inp" value={filters.role} onChange={e => setFilters({ ...filters, role: e.target.value, page: 1 })}>
          <option value="">All Roles</option>
          <option value="INSTITUTE_ADMIN">INSTITUTE_ADMIN</option>
          <option value="COE">COE</option>
          <option value="TEACHER">TEACHER</option>
          <option value="PRINT_OPERATOR">PRINT_OPERATOR</option>
        </select>
        <input className="inp" placeholder="Filter Actor..." value={filters.actor} onChange={e => setFilters({ ...filters, actor: e.target.value, page: 1 })} />
        <input className="inp" placeholder="Event Type..." value={filters.event_type} onChange={e => setFilters({ ...filters, event_type: e.target.value, page: 1 })} />
        <input className="inp" placeholder="Job ID..." value={filters.job_id} onChange={e => setFilters({ ...filters, job_id: e.target.value, page: 1 })} />
        <input className="inp" placeholder="Search JSON..." value={filters.q} onChange={e => setFilters({ ...filters, q: e.target.value, page: 1 })} />
      </div>

      {/* Table */}
      <div style={{ background: '#FFFFFF', borderRadius: 6, border: '1px solid var(--rule)', padding: '14px 18px', overflowX: 'auto' }}>
        <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 12 }}>
          <thead>
            <tr style={{ background: 'var(--paper-elevated)', borderBottom: '2px solid var(--ink)', textAlign: 'left', color: 'var(--ink)', fontSize: 10.5 }}>
              <th style={{ padding: '8px' }}>TIMESTAMP</th>
              <th style={{ padding: '8px' }}>EVENT TYPE</th>
              <th style={{ padding: '8px' }}>ROLE / ACTOR</th>
              <th style={{ padding: '8px' }}>JOB ID</th>
              <th style={{ padding: '8px' }}>HASH</th>
            </tr>
          </thead>
          <tbody>
            {logs.map((l, idx) => (
              <tr key={`${l.entry_hash}-${idx}`} style={{ borderBottom: '1px solid var(--rule)' }}>
                <td className="docket-mono" style={{ padding: '8px', color: 'var(--muted)', fontSize: 11 }}>{String(l.timestamp || '').slice(0, 19)}</td>
                <td style={{ padding: '8px', fontWeight: 700, color: 'var(--ink)' }}>{l.event_type}</td>
                <td style={{ padding: '8px' }}>
                  <span className="docket-mono" style={{ background: 'var(--paper-elevated)', border: '1px solid var(--rule)', padding: '1px 6px', borderRadius: 4, fontSize: 10, fontWeight: 500, marginRight: 6 }}>{l.role}</span>
                  <span style={{ fontWeight: 600 }}>{l.actor}</span>
                </td>
                <td className="docket-mono" style={{ padding: '8px', color: 'var(--rosette)' }}>{l.job_id || '—'}</td>
                <td className="docket-mono" style={{ padding: '8px', fontSize: 11, color: 'var(--success)' }} title={l.entry_hash}>
                  {l.entry_hash ? `${l.entry_hash.slice(0, 14)}...` : '—'}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: 12, fontSize: 12, color: '#64748B' }}>
          <span>Showing {logs.length} of {total} entries (Page {filters.page}){loading ? ' · Loading...' : ''}</span>
          <div style={{ display: 'flex', gap: 8 }}>
            <button type="button" className="btn btn-ghost" disabled={filters.page <= 1} onClick={() => setFilters(f => ({ ...f, page: Math.max(1, f.page - 1) }))}>
              ← Prev
            </button>
            <button type="button" className="btn btn-ghost" disabled={filters.page * filters.page_size >= total} onClick={() => setFilters(f => ({ ...f, page: f.page + 1 }))}>
              Next →
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
