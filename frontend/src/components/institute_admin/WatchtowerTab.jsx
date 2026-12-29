import React, { useState, useEffect, useCallback } from 'react';
import { AlertTriangle, CheckCircle2, Lock, OctagonX, RefreshCw, ShieldAlert, ShieldCheck } from 'lucide-react';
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
              borderRadius: 6,
              padding: 22,
              border: '2px solid #A8201A',
              boxShadow: '6px 6px 0 #172554',
            }}
          >
            <h3 style={{ margin: '0 0 6px', fontSize: 17, fontWeight: 700, fontFamily: 'var(--font-display)', color: freezeModal.nextEnabled ? 'var(--stamp)' : 'var(--success)', display: 'inline-flex', alignItems: 'center', gap: 7 }}>
              {freezeModal.nextEnabled ? <OctagonX size={18} strokeWidth={1.75} aria-hidden="true" /> : <CheckCircle2 size={18} strokeWidth={1.75} aria-hidden="true" />}
              <span>{freezeModal.nextEnabled ? 'Activate Emergency Institute Print Freeze?' : 'Lift Emergency Institute Print Freeze?'}</span>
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
                    background: freezeModal.nextEnabled ? '#A8201A' : '#166534',
                    color: '#FFFFFF',
                    fontWeight: 700,
                    padding: '8px 16px',
                    borderRadius: 4,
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
        background: freezeEnabled ? '#A8201A' : '#172554',
        color: '#FFFFFF',
        borderRadius: 6,
        borderBottom: '3px double #FFFFFF',
        padding: '16px 20px',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
        flexWrap: 'wrap',
        gap: 14,
      }}>
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
            <span style={{ fontSize: 18, fontWeight: 700, fontFamily: 'var(--font-display)', display: 'inline-flex', alignItems: 'center', gap: 7 }}>
              {freezeEnabled ? <ShieldAlert size={18} strokeWidth={1.75} aria-hidden="true" /> : <ShieldCheck size={18} strokeWidth={1.75} aria-hidden="true" />}
              <span>{freezeEnabled ? 'EMERGENCY PRINT FREEZE ACTIVE' : 'System Watchtower — Normal Governance State'}</span>
            </span>
            <span className="docket-mono" style={{
              fontSize: 10.5,
              fontWeight: 500,
              padding: '2px 8px',
              borderRadius: 4,
              background: data?.storage_backend === 'supabase' ? '#ECFDF5' : '#FEF3C7',
              border: `1px solid ${data?.storage_backend === 'supabase' ? '#166534' : '#92400E'}`,
              color: data?.storage_backend === 'supabase' ? '#166534' : '#92400E',
            }}>
              {data?.storage_backend === 'supabase' ? 'Supabase Cloud Synced' : 'Local SQLite Mode'}
            </span>
          </div>
          <div style={{ fontSize: 12.5, color: '#E2E8F0', marginTop: 4 }}>
            Cryptographically Blind Oversight · Zero access to vault plaintexts, exam PDFs, or decryption keys.
            {data?.emergency_print_freeze?.updated_at && (
              <span> · Freeze updated by <strong>{data.emergency_print_freeze.updated_by}</strong></span>
            )}
          </div>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <button
            type="button"
            className="btn"
            onClick={loadWatchtower}
            disabled={loading}
            style={{ background: '#273256', color: '#FFFFFF', border: '1px solid #6B7391', borderRadius: 4, padding: '8px 12px', fontSize: 12, fontWeight: 700 }}
          >
            <RefreshCw size={13} strokeWidth={1.75} className={loading ? 'animate-spin' : ''} aria-hidden="true" />
            <span>{loading ? 'Refreshing...' : 'Refresh'}</span>
          </button>
          <button
            type="button"
            className="btn"
            onClick={() => setFreezeModal({ nextEnabled: !freezeEnabled })}
            style={{
              background: freezeEnabled ? '#166534' : '#A8201A',
              color: '#FFFFFF',
              border: '1px solid #FFFFFF',
              borderRadius: 4,
              padding: '8px 14px',
              fontSize: 12.5,
              fontWeight: 700,
              cursor: 'pointer',
            }}
          >
            {freezeEnabled ? <CheckCircle2 size={15} strokeWidth={1.75} aria-hidden="true" /> : <OctagonX size={15} strokeWidth={1.75} aria-hidden="true" />}
            <span>{freezeEnabled ? 'Lift Emergency Print Freeze' : 'Emergency Institute Print Freeze'}</span>
          </button>
        </div>
      </div>

      {/* Real-Time Security Alert Strip for Locked Operators & Workspace Violations */}
      {(lockedOps.length > 0 || recentViolations.some(v => v.event_type === 'OPERATOR_WORKSPACE_VIOLATION')) && (
        <div style={{
          background: 'var(--stamp-tint)',
          border: '1.5px solid var(--stamp)',
          borderRadius: 6,
          padding: '12px 16px',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          flexWrap: 'wrap',
          gap: 12,
        }}>
          <div>
            <div style={{ fontSize: 13.5, fontWeight: 700, color: 'var(--stamp)', display: 'inline-flex', alignItems: 'center', gap: 6 }}>
              <AlertTriangle size={15} strokeWidth={1.75} aria-hidden="true" />
              <span>Security Alert: {lockedOps.length} Locked / Suspended Print Operator(s) · {recentViolations.filter(v => v.event_type === 'OPERATOR_WORKSPACE_VIOLATION').length} Recent Violation(s)</span>
            </div>
            <div style={{ fontSize: 12, color: 'var(--stamp)', marginTop: 2 }}>
              {lockedOps.length > 0
                ? `Locked operators: ${lockedOps.map(o => `@${o.username} (${o.security_violations} strikes)`).join(', ')}. Only the Institute Admin may reactivate them.`
                : 'Workspace focus/capture security events recorded in audit_logs.'}
            </div>
          </div>
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => onNavigateTab?.('people')}
            style={{ background: 'var(--stamp)', color: '#FFFFFF', fontSize: 12, fontWeight: 700, borderRadius: 4, padding: '8px 14px' }}
          >
            Review &amp; Reactivate →
          </button>
        </div>
      )}

      {/* KPI Cards */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: 12 }}>
        <div style={{ background: '#FFFFFF', borderRadius: 6, border: '1px solid var(--rule)', padding: 14 }}>
          <div style={{ fontSize: 10.5, fontWeight: 700, color: 'var(--muted)', textTransform: 'uppercase' }}>COE Accounts</div>
          <div className="docket-mono" style={{ fontSize: 24, fontWeight: 500, color: 'var(--ink)', marginTop: 4 }}>{roleCounts.COE?.active || 0} <span style={{ fontSize: 11.5, color: 'var(--muted)' }}>active</span></div>
          <div style={{ fontSize: 11, color: 'var(--muted)' }}>{roleCounts.COE?.inactive || 0} inactive</div>
        </div>
        <div style={{ background: '#FFFFFF', borderRadius: 6, border: '1px solid var(--rule)', padding: 14 }}>
          <div style={{ fontSize: 10.5, fontWeight: 700, color: 'var(--muted)', textTransform: 'uppercase' }}>Faculty / Teachers</div>
          <div className="docket-mono" style={{ fontSize: 24, fontWeight: 500, color: 'var(--success)', marginTop: 4 }}>{roleCounts.TEACHER?.active || 0} <span style={{ fontSize: 11.5, color: 'var(--muted)' }}>active</span></div>
          <div style={{ fontSize: 11, color: 'var(--muted)' }}>{roleCounts.TEACHER?.inactive || 0} inactive</div>
        </div>
        <div style={{ background: '#FFFFFF', borderRadius: 6, border: '1px solid var(--rule)', padding: 14 }}>
          <div style={{ fontSize: 10.5, fontWeight: 700, color: 'var(--muted)', textTransform: 'uppercase' }}>Print Operators</div>
          <div className="docket-mono" style={{ fontSize: 24, fontWeight: 500, color: 'var(--ink)', marginTop: 4 }}>{roleCounts.PRINT_OPERATOR?.active || 0} <span style={{ fontSize: 11.5, color: 'var(--muted)' }}>active</span></div>
          <div style={{ fontSize: 11, color: lockedOps.length > 0 ? 'var(--stamp)' : 'var(--muted)', fontWeight: lockedOps.length > 0 ? 700 : 400 }}>
            {lockedOps.length} locked / suspended
          </div>
        </div>
        <div style={{ background: '#FFFFFF', borderRadius: 6, border: '1px solid var(--rule)', padding: 14 }}>
          <div style={{ fontSize: 10.5, fontWeight: 700, color: 'var(--muted)', textTransform: 'uppercase' }}>Active Print Queue</div>
          <div className="docket-mono" style={{ fontSize: 24, fontWeight: 500, color: 'var(--warning)', marginTop: 4 }}>
            {(jobCounts.pending || 0) + (jobCounts.printing || 0) + (jobCounts.waiting_for_ram || 0)}
          </div>
          <div style={{ fontSize: 11, color: 'var(--muted)' }}>
            {jobCounts.printing || 0} printing · {jobCounts.waiting_for_ram || 0} RAM paused · {jobCounts.completed || 0} done
          </div>
        </div>
        <div style={{ background: '#FFFFFF', borderRadius: 6, border: '1px solid var(--rule)', padding: 14 }}>
          <div style={{ fontSize: 10.5, fontWeight: 700, color: 'var(--muted)', textTransform: 'uppercase' }}>Blind Vault Stock</div>
          <div className="docket-mono" style={{ fontSize: 24, fontWeight: 500, color: 'var(--rosette)', marginTop: 4 }}>{totalVaultQ}</div>
          <div style={{ fontSize: 11, color: 'var(--muted)' }}>
            Across {vaultSubjects.length} subject(s) · Counts only
          </div>
        </div>
      </div>

      {/* Two-Column Breakdown: Blind Subject Counts + Recent Security Events */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(340px, 1fr))', gap: 16 }}>
        <div style={{ background: '#FFFFFF', borderRadius: 6, border: '1px solid var(--rule)', padding: 16 }}>
          <h3 style={{ margin: '0 0 10px', fontSize: 15, fontWeight: 700, fontFamily: 'var(--font-display)', color: 'var(--ink)', display: 'inline-flex', alignItems: 'center', gap: 6 }}>
            <Lock size={15} strokeWidth={1.75} aria-hidden="true" />
            <span>Blind Vault Inventory by Subject (Counts Only)</span>
          </h3>
          {vaultSubjects.length === 0 ? (
            <div style={{ fontSize: 12.5, color: 'var(--muted)', fontStyle: 'italic' }}>No encrypted question records found yet.</div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 8, maxHeight: 280, overflowY: 'auto' }}>
              {vaultSubjects.map(s => (
                <div key={s.subject} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '8px 12px', background: 'var(--paper-elevated)', border: '1px solid var(--rule)', borderRadius: 4 }}>
                  <div>
                    <div style={{ fontSize: 13, fontWeight: 700, color: 'var(--ink)' }}>{s.subject}</div>
                    {s.department && <div style={{ fontSize: 11, color: 'var(--muted)' }}>{s.department}</div>}
                  </div>
                  <div className="docket-mono" style={{ display: 'flex', gap: 5, fontSize: 10.5, fontWeight: 500 }}>
                    <span style={{ background: 'var(--success-tint)', color: 'var(--success)', border: '1px solid var(--success)', padding: '1px 6px', borderRadius: 4 }}>E:{s.easy || 0}</span>
                    <span style={{ background: 'var(--warning-tint)', color: 'var(--warning)', border: '1px solid var(--warning)', padding: '1px 6px', borderRadius: 4 }}>M:{s.medium || 0}</span>
                    <span style={{ background: 'var(--stamp-tint)', color: 'var(--stamp)', border: '1px solid var(--stamp)', padding: '1px 6px', borderRadius: 4 }}>H:{s.hard || 0}</span>
                    <span style={{ background: 'var(--bento-lavender)', color: 'var(--ink)', border: '1px solid var(--rule)', padding: '1px 6px', borderRadius: 4 }}>Σ {s.total}</span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        <div style={{ background: '#FFFFFF', borderRadius: 6, border: '1px solid var(--rule)', padding: 16 }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10 }}>
            <h3 style={{ margin: 0, fontSize: 15, fontWeight: 700, fontFamily: 'var(--font-display)', color: 'var(--ink)', display: 'inline-flex', alignItems: 'center', gap: 6 }}>
              <ShieldAlert size={15} strokeWidth={1.75} style={{ color: 'var(--stamp)' }} aria-hidden="true" />
              <span>Recent Governance &amp; Violation Events</span>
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
            <div style={{ fontSize: 12.5, color: 'var(--muted)', fontStyle: 'italic' }}>Zero security violations or emergency freeze events recorded.</div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 8, maxHeight: 280, overflowY: 'auto' }}>
              {recentViolations.map((ev, i) => (
                <div key={`${ev.entry_hash}-${i}`} style={{ padding: '8px 12px', background: 'var(--warning-tint)', border: '1px solid var(--warning)', borderRadius: 4, fontSize: 12 }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', fontWeight: 700, color: 'var(--warning)' }}>
                    <span>{ev.event_type}</span>
                    <span className="docket-mono" style={{ fontSize: 10.5 }}>{ev.actor}</span>
                  </div>
                  <div style={{ fontSize: 11, color: 'var(--ink)', marginTop: 2 }}>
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
