import React, { useState, useEffect, useCallback } from 'react';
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
      <div style={{ background: '#FFFFFF', borderRadius: 16, border: '1px solid #E2E8F0', padding: '16px 20px', display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 12 }}>
        <div>
          <h3 style={{ margin: 0, fontSize: 15, fontWeight: 800, color: '#0F172A' }}>
            📜 Cryptographic Audit Trail &amp; Tamper-Evident Integrity Explorer
          </h3>
          <div style={{ fontSize: 12, color: '#64748B', marginTop: 2 }}>
            Verify SHA-256 hash-chaining across stored audit events and export filtered compliance reports.
          </div>
        </div>
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
          <button
            type="button"
            className="btn btn-primary"
            disabled={verifying}
            onClick={handleVerifyChain}
            style={{ background: 'linear-gradient(135deg, #059669, #0D9488)', color: '#FFFFFF', fontSize: 12.5, fontWeight: 800, padding: '8px 16px', borderRadius: 9 }}
          >
            {verifying ? '↻ Verifying...' : '🔍 Verify Cryptographic Hash Chain'}
          </button>
          <button
            type="button"
            className="btn btn-ghost"
            onClick={handleExportCsv}
            style={{ fontSize: 12.5, fontWeight: 800, border: '1px solid #93C5FD', background: '#EFF6FF', color: '#1D4ED8', padding: '8px 14px', borderRadius: 9 }}
          >
            ⬇ Export CSV Compliance Report
          </button>
        </div>
      </div>

      {verifyRes && (
        <div style={{
          padding: '12px 16px',
          borderRadius: 12,
          border: `1.5px solid ${verifyRes.valid ? '#10B981' : '#EF4444'}`,
          background: verifyRes.valid ? '#ECFDF5' : '#FEF2F2',
          color: verifyRes.valid ? '#065F46' : '#991B1B',
          fontSize: 13,
          fontWeight: 800,
        }}>
          {verifyRes.valid
            ? `✅ ${verifyRes.detail}`
            : `🚨 TAMPER ALERT (Line / Index #${verifyRes.broken_index}): ${verifyRes.detail}`}
        </div>
      )}

      {/* Filters */}
      <div style={{ background: '#FFFFFF', borderRadius: 16, border: '1px solid #E2E8F0', padding: '14px 18px', display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))', gap: 10 }}>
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
      <div style={{ background: '#FFFFFF', borderRadius: 16, border: '1px solid #E2E8F0', padding: '14px 18px', overflowX: 'auto' }}>
        <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 12 }}>
          <thead>
            <tr style={{ background: '#F8FAFC', borderBottom: '1px solid #E2E8F0', textAlign: 'left', color: '#475569', fontSize: 11 }}>
              <th style={{ padding: '8px' }}>TIMESTAMP</th>
              <th style={{ padding: '8px' }}>EVENT TYPE</th>
              <th style={{ padding: '8px' }}>ROLE / ACTOR</th>
              <th style={{ padding: '8px' }}>JOB ID</th>
              <th style={{ padding: '8px' }}>HASH</th>
            </tr>
          </thead>
          <tbody>
            {logs.map((l, idx) => (
              <tr key={`${l.entry_hash}-${idx}`} style={{ borderBottom: '1px solid #F1F5F9' }}>
                <td style={{ padding: '8px', fontFamily: 'monospace', color: '#64748B', fontSize: 11 }}>{String(l.timestamp || '').slice(0, 19)}</td>
                <td style={{ padding: '8px', fontWeight: 800, color: '#0F172A' }}>{l.event_type}</td>
                <td style={{ padding: '8px' }}>
                  <span style={{ background: '#F1F5F9', padding: '2px 6px', borderRadius: 5, fontSize: 10.5, fontWeight: 800, marginRight: 6 }}>{l.role}</span>
                  <span style={{ fontWeight: 600 }}>{l.actor}</span>
                </td>
                <td style={{ padding: '8px', fontFamily: 'monospace', color: '#2563EB' }}>{l.job_id || '—'}</td>
                <td style={{ padding: '8px', fontFamily: 'monospace', fontSize: 11, color: '#059669' }} title={l.entry_hash}>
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
