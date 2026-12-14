import React, { useState, useEffect, useCallback } from 'react';
import toast from 'react-hot-toast';
import { api } from '../../shared/api';

export default function WatchtowerTab({ serverOnline, onNavigateTab }) {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [freezeModal, setFreezeModal] = useState(null); // { nextEnabled: boolean }
  const [freezePwd, setFreezePwd] = useState('');
  const [freezeReason, setFreezeReason] = useState('');
  const [submittingFreeze, setSubmittingFreeze] = useState(false);

  const loadWatchtower = useCallback(async () => {
    if (!serverOnline) return;
    setLoading(true);
    try {
      const res = await api.getInstituteWatchtower();
      setData(res);
    } catch (err) {
      toast.error(err.message || 'Failed to load System Watchtower');
    } finally {
      setLoading(false);
    }
  }, [serverOnline]);

  useEffect(() => {
    loadWatchtower();
    const timer = setInterval(loadWatchtower, 15000);
    return () => clearInterval(timer);
  }, [loadWatchtower]);

  const handleConfirmFreeze = async (e) => {
    e.preventDefault();
    if (!freezePwd || freezeReason.trim().length < 3) {
      toast.error('Enter your Institute Admin password and a reason (min 3 chars).');
      return;
    }
    setSubmittingFreeze(true);
    try {
      const res = await api.toggleEmergencyPrintFreeze(
        Boolean(freezeModal?.nextEnabled),
        freezePwd,
        freezeReason.trim()
      );
      toast.success(
        res?.emergency_print_freeze?.enabled
          ? 'EMERGENCY PRINT FREEZE ACTIVATED — All physical printing halted!'
          : 'Emergency Print Freeze lifted — Print Stations restored.'
      );
      setFreezeModal(null);
      setFreezePwd('');
      setFreezeReason('');
      await loadWatchtower();
    } catch (err) {
      toast.error(err.message || 'Emergency freeze toggle failed');
    } finally {
      setSubmittingFreeze(false);
    }
  };

  const freezeEnabled = Boolean(data?.emergency_print_freeze?.enabled);
  const lockedOps = data?.locked_operators || [];
  const roleCounts = data?.role_counts || {};
  const jobCounts = data?.job_counts || {};
  const vaultSubjects = data?.vault_stock?.subjects || [];
  const totalVaultQ = data?.vault_stock?.total_questions || 0;
  const recentViolations = data?.recent_violations || [];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      {freezeModal && (
        <div className="modal-overlay" onClick={() => setFreezeModal(null)}>
          <div
            className="modal"
            onClick={e => e.stopPropagation()}
            style={{
              maxWidth: 480,
              background: '#FFFFFF',
              borderRadius: 16,
              padding: 22,
              border: '2px solid #DC2626',
              boxShadow: '0 24px 48px rgba(15, 23, 42, 0.25)',
            }}
          >
            <h3 style={{ margin: '0 0 6px', fontSize: 16, fontWeight: 900, color: freezeModal.nextEnabled ? '#B91C1C' : '#047857' }}>
              {freezeModal.nextEnabled ? '🚨 Activate Emergency Institute Print Freeze?' : '✅ Lift Emergency Institute Print Freeze?'}
            </h3>
            <p style={{ margin: '0 0 14px', fontSize: 12.5, color: '#475569', lineHeight: 1.5 }}>
              {freezeModal.nextEnabled
                ? 'This immediately blocks all /print, /resume, and /reprint-jammed calls (HTTP 423 Locked), signals active workers to abort, and purges OS spoolers.'
                : 'This re-enables printing on authorized Print Stations and records the change in the tamper-evident audit log.'}
            </p>
            <form onSubmit={handleConfirmFreeze} style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              <div>
                <label className="input-label" style={{ fontSize: 11.5, fontWeight: 800 }}>Institute Admin Password *</label>
                <input
                  type="password"
                  className="inp"
                  style={{ width: '100%' }}
                  value={freezePwd}
                  onChange={e => setFreezePwd(e.target.value)}
                  placeholder="Verify your governance password"
                  required
                />
              </div>
              <div>
                <label className="input-label" style={{ fontSize: 11.5, fontWeight: 800 }}>Audit Reason *</label>
                <input
                  type="text"
                  className="inp"
                  style={{ width: '100%' }}
                  value={freezeReason}
                  onChange={e => setFreezeReason(e.target.value)}
                  placeholder={freezeModal.nextEnabled ? 'e.g. Suspected print room incident in Hall B' : 'e.g. Incident resolved and verified'}
                  required
                />
              </div>
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8, marginTop: 4 }}>
                <button type="button" className="btn btn-ghost" onClick={() => setFreezeModal(null)}>
                  Cancel
                </button>
                <button
                  type="submit"
                  className="btn btn-primary"
                  disabled={submittingFreeze}
                  style={{
                    background: freezeModal.nextEnabled ? '#DC2626' : '#059669',
                    color: '#FFFFFF',
                    fontWeight: 800,
                    padding: '8px 16px',
                    borderRadius: 9,
                  }}
                >
                  {submittingFreeze ? 'Applying...' : freezeModal.nextEnabled ? 'Confirm Freeze' : 'Lift Freeze'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Top Emergency Control & Cloud Sync Bar */}
      <div style={{
        background: freezeEnabled ? 'linear-gradient(135deg, #7F1D1D, #B91C1C)' : 'linear-gradient(135deg, #0F172A, #1E3A8A)',
        color: '#FFFFFF',
        borderRadius: 16,
        padding: '18px 22px',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
        flexWrap: 'wrap',
        gap: 14,
      }}>
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
            <span style={{ fontSize: 18, fontWeight: 900 }}>
              {freezeEnabled ? '🚨 EMERGENCY PRINT FREEZE ACTIVE' : '🛡️ System Watchtower — Normal Governance State'}
            </span>
            <span style={{
              fontSize: 11,
              fontWeight: 800,
              padding: '3px 10px',
              borderRadius: 999,
              background: data?.storage_backend === 'supabase' ? 'rgba(16,185,129,0.2)' : 'rgba(245,158,11,0.2)',
              border: `1px solid ${data?.storage_backend === 'supabase' ? '#34D399' : '#FBBF24'}`,
              color: data?.storage_backend === 'supabase' ? '#6EE7B7' : '#FDE68A',
            }}>
              {data?.storage_backend === 'supabase' ? '☁️ Supabase Cloud Synced' : '⚠️ Local SQLite Mode'}
            </span>
          </div>
          <div style={{ fontSize: 12.5, color: '#E2E8F0', marginTop: 4 }}>
            Cryptographically Blind Oversight · Zero access to vault plaintexts, exam PDFs, or decryption keys.
            {data?.emergency_print_freeze?.updated_at && (
              <span> · Freeze updated by <strong>{data.emergency_print_freeze.updated_by}</strong></span>
            )}
          </div>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <button
            type="button"
            className="btn"
            onClick={loadWatchtower}
            disabled={loading}
            style={{ background: 'rgba(255,255,255,0.14)', color: '#FFFFFF', border: '1px solid rgba(255,255,255,0.28)', borderRadius: 10, padding: '8px 14px', fontSize: 12, fontWeight: 800 }}
          >
            {loading ? '↻ Refreshing...' : '↻ Refresh'}
          </button>
          <button
            type="button"
            className="btn"
            onClick={() => setFreezeModal({ nextEnabled: !freezeEnabled })}
            style={{
              background: freezeEnabled ? '#10B981' : '#EF4444',
              color: '#FFFFFF',
              border: 'none',
              borderRadius: 10,
              padding: '9px 16px',
              fontSize: 12.5,
              fontWeight: 900,
              cursor: 'pointer',
              boxShadow: '0 4px 12px rgba(0,0,0,0.25)',
            }}
          >
            {freezeEnabled ? '✅ Lift Emergency Print Freeze' : '🛑 Emergency Institute Print Freeze'}
          </button>
        </div>
      </div>

      {/* Real-Time Security Alert Strip for Locked Operators & Workspace Violations */}
      {(lockedOps.length > 0 || recentViolations.some(v => v.event_type === 'OPERATOR_WORKSPACE_VIOLATION')) && (
        <div style={{
          background: '#FEF2F2',
          border: '1.5px solid #FCA5A5',
          borderRadius: 14,
          padding: '14px 18px',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          flexWrap: 'wrap',
          gap: 12,
        }}>
          <div>
            <div style={{ fontSize: 13.5, fontWeight: 900, color: '#991B1B' }}>
              ⚠️ Security Alert: {lockedOps.length} Locked / Suspended Print Operator(s) · {recentViolations.filter(v => v.event_type === 'OPERATOR_WORKSPACE_VIOLATION').length} Recent Violation(s)
            </div>
            <div style={{ fontSize: 12, color: '#B91C1C', marginTop: 2 }}>
              {lockedOps.length > 0
                ? `Locked operators: ${lockedOps.map(o => `@${o.username} (${o.security_violations} strikes)`).join(', ')}. Only the Institute Admin may reactivate them.`
                : 'Workspace focus/capture security events recorded in audit_logs.'}
            </div>
          </div>
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => onNavigateTab?.('people')}
            style={{ background: '#DC2626', color: '#FFFFFF', fontSize: 12, fontWeight: 800, borderRadius: 9, padding: '8px 14px' }}
          >
            Review &amp; Reactivate in People &amp; Access →
          </button>
        </div>
      )}

      {/* KPI Cards */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(190px, 1fr))', gap: 12 }}>
        <div style={{ background: '#FFFFFF', borderRadius: 14, border: '1px solid #E2E8F0', padding: 16 }}>
          <div style={{ fontSize: 11, fontWeight: 800, color: '#64748B', textTransform: 'uppercase' }}>COE Accounts</div>
          <div style={{ fontSize: 26, fontWeight: 900, color: '#1E3A8A', marginTop: 4 }}>{roleCounts.COE?.active || 0} <span style={{ fontSize: 12, color: '#64748B', fontWeight: 700 }}>active</span></div>
          <div style={{ fontSize: 11.5, color: '#94A3B8' }}>{roleCounts.COE?.inactive || 0} inactive</div>
        </div>
        <div style={{ background: '#FFFFFF', borderRadius: 14, border: '1px solid #E2E8F0', padding: 16 }}>
          <div style={{ fontSize: 11, fontWeight: 800, color: '#64748B', textTransform: 'uppercase' }}>Faculty / Teachers</div>
          <div style={{ fontSize: 26, fontWeight: 900, color: '#059669', marginTop: 4 }}>{roleCounts.TEACHER?.active || 0} <span style={{ fontSize: 12, color: '#64748B', fontWeight: 700 }}>active</span></div>
          <div style={{ fontSize: 11.5, color: '#94A3B8' }}>{roleCounts.TEACHER?.inactive || 0} inactive</div>
        </div>
        <div style={{ background: '#FFFFFF', borderRadius: 14, border: '1px solid #E2E8F0', padding: 16 }}>
          <div style={{ fontSize: 11, fontWeight: 800, color: '#64748B', textTransform: 'uppercase' }}>Print Operators</div>
          <div style={{ fontSize: 26, fontWeight: 900, color: '#0F172A', marginTop: 4 }}>{roleCounts.PRINT_OPERATOR?.active || 0} <span style={{ fontSize: 12, color: '#64748B', fontWeight: 700 }}>active</span></div>
          <div style={{ fontSize: 11.5, color: lockedOps.length > 0 ? '#DC2626' : '#94A3B8', fontWeight: lockedOps.length > 0 ? 800 : 500 }}>
            {lockedOps.length} locked / suspended
          </div>
        </div>
        <div style={{ background: '#FFFFFF', borderRadius: 14, border: '1px solid #E2E8F0', padding: 16 }}>
          <div style={{ fontSize: 11, fontWeight: 800, color: '#64748B', textTransform: 'uppercase' }}>Active Print Queue</div>
          <div style={{ fontSize: 26, fontWeight: 900, color: '#D97706', marginTop: 4 }}>
            {(jobCounts.pending || 0) + (jobCounts.printing || 0) + (jobCounts.waiting_for_ram || 0)}
          </div>
          <div style={{ fontSize: 11.5, color: '#64748B' }}>
            {jobCounts.printing || 0} printing · {jobCounts.waiting_for_ram || 0} RAM paused · {jobCounts.completed || 0} done
          </div>
        </div>
        <div style={{ background: '#FFFFFF', borderRadius: 14, border: '1px solid #E2E8F0', padding: 16 }}>
          <div style={{ fontSize: 11, fontWeight: 800, color: '#64748B', textTransform: 'uppercase' }}>Blind Vault Stock</div>
          <div style={{ fontSize: 26, fontWeight: 900, color: '#7C3AED', marginTop: 4 }}>{totalVaultQ}</div>
          <div style={{ fontSize: 11.5, color: '#64748B' }}>
            Across {vaultSubjects.length} subject(s) · Counts only
          </div>
        </div>
      </div>

      {/* Two-Column Breakdown: Blind Subject Counts + Recent Security Events */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(340px, 1fr))', gap: 16 }}>
        <div style={{ background: '#FFFFFF', borderRadius: 16, border: '1px solid #E2E8F0', padding: 18 }}>
          <h3 style={{ margin: '0 0 10px', fontSize: 14.5, fontWeight: 800, color: '#0F172A' }}>
            🔐 Blind Vault Inventory by Subject / Branch (Counts Only)
          </h3>
          {vaultSubjects.length === 0 ? (
            <div style={{ fontSize: 12.5, color: '#64748B', fontStyle: 'italic' }}>No encrypted question records found yet.</div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 8, maxHeight: 280, overflowY: 'auto' }}>
              {vaultSubjects.map(s => (
                <div key={s.subject} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '8px 12px', background: '#F8FAFC', border: '1px solid #E2E8F0', borderRadius: 10 }}>
                  <div>
                    <div style={{ fontSize: 13, fontWeight: 800, color: '#0F172A' }}>{s.subject}</div>
                    {s.department && <div style={{ fontSize: 11, color: '#64748B' }}>{s.department}</div>}
                  </div>
                  <div style={{ display: 'flex', gap: 6, fontSize: 11, fontWeight: 800 }}>
                    <span style={{ background: '#DCFCE7', color: '#166534', padding: '2px 7px', borderRadius: 6 }}>E:{s.easy || 0}</span>
                    <span style={{ background: '#FEF3C7', color: '#92400E', padding: '2px 7px', borderRadius: 6 }}>M:{s.medium || 0}</span>
                    <span style={{ background: '#FEE2E2', color: '#991B1B', padding: '2px 7px', borderRadius: 6 }}>H:{s.hard || 0}</span>
                    <span style={{ background: '#EDE9FE', color: '#6D28D9', padding: '2px 7px', borderRadius: 6 }}>Σ {s.total}</span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        <div style={{ background: '#FFFFFF', borderRadius: 16, border: '1px solid #E2E8F0', padding: 18 }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10 }}>
            <h3 style={{ margin: 0, fontSize: 14.5, fontWeight: 800, color: '#0F172A' }}>
              🚨 Recent Governance &amp; Violation Events
            </h3>
            <button
              type="button"
              className="btn btn-ghost"
              style={{ fontSize: 11.5, fontWeight: 700, padding: '4px 10px' }}
              onClick={() => onNavigateTab?.('audit')}
            >
              Full Audit Trail →
            </button>
          </div>
          {recentViolations.length === 0 ? (
            <div style={{ fontSize: 12.5, color: '#64748B', fontStyle: 'italic' }}>Zero security violations or emergency freeze events recorded.</div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 8, maxHeight: 280, overflowY: 'auto' }}>
              {recentViolations.map((ev, i) => (
                <div key={`${ev.entry_hash}-${i}`} style={{ padding: '8px 12px', background: '#FFFBEB', border: '1px solid #FDE68A', borderRadius: 10, fontSize: 12 }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', fontWeight: 800, color: '#92400E' }}>
                    <span>{ev.event_type}</span>
                    <span style={{ fontSize: 10.5, fontFamily: 'monospace' }}>{ev.actor}</span>
                  </div>
                  <div style={{ fontSize: 11, color: '#78350F', marginTop: 2 }}>
                    {ev.details?.reason || ev.details?.detail || ev.details?.violation_type || ev.timestamp}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
