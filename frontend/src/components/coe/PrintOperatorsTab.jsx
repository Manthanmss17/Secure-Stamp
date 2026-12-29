import React, { useState, useEffect, useCallback } from 'react';
import toast from 'react-hot-toast';
import { api } from '../../shared/api';

export default function PrintOperatorsTab({
  serverOnline,
  addLog,
  adminPassword = '',
  onAdminPasswordChange = null,
  onOperatorsLoaded = null,
  onAssignOperatorToEdge = null,
  selectedOperator = '',
}) {
  const [operators, setOperators] = useState([]);
  const [opsLoading, setOpsLoading] = useState(false);
  const [opCloudSync, setOpCloudSync] = useState({ storage_backend: 'local_sqlite', sync_error: null });
  const [syncingCloud, setSyncingCloud] = useState(false);
  const [localAdminPwd, setLocalAdminPwd] = useState(adminPassword);

  const [newOpUsername, setNewOpUsername] = useState('');
  const [newOpFullName, setNewOpFullName] = useState('');
  const [newOpPassword, setNewOpPassword] = useState('');
  const [creatingOp, setCreatingOp] = useState(false);

  const effectiveAdminPwd = onAdminPasswordChange ? adminPassword : localAdminPwd;
  const updateAdminPwd = (val) => {
    if (onAdminPasswordChange) onAdminPasswordChange(val);
    else setLocalAdminPwd(val);
  };

  const loadOperators = useCallback(async () => {
    if (!serverOnline) return;
    setOpsLoading(true);
    try {
      const res = await api.listOperators(effectiveAdminPwd);
      const list = res.operators || [];
      setOperators(list);
      onOperatorsLoaded?.(list);
      if (res.storage_backend) {
        setOpCloudSync({ storage_backend: res.storage_backend, sync_error: res.sync_error || null });
      }
    } catch {
      // Ignore until valid admin password
    } finally {
      setOpsLoading(false);
    }
  }, [serverOnline, effectiveAdminPwd, onOperatorsLoaded]);

  useEffect(() => {
    loadOperators();
  }, [loadOperators]);

  const handleSyncCloud = async () => {
    setSyncingCloud(true);
    try {
      const res = await api.syncCloud(effectiveAdminPwd);
      setOpCloudSync({
        storage_backend: res.storage_backend || 'local_sqlite',
        sync_error: res.sync_error || null,
      });
      if (res.storage_backend === 'supabase') {
        toast.success(`Synced ${res.synced_operators || 0} operator(s) and ${res.synced_jobs || 0} job(s) to Supabase Cloud!`);
        addLog?.('SYSTEM', `Cloud sync complete: ${res.synced_operators || 0} operators, ${res.synced_jobs || 0} print jobs pushed to Supabase.`);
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
        effectiveAdminPwd
      );
      toast.success(`Print Operator '${res.operator.username}' created!`);
      addLog?.('RBAC', `Created Print Operator '@${res.operator.username}' with wrapped ML-KEM-768 key.`);
      setNewOpUsername('');
      setNewOpFullName('');
      setNewOpPassword('');
      await loadOperators();
    } catch (err) {
      toast.error(err.message || 'Failed to create operator');
    } finally {
      setCreatingOp(false);
    }
  };

  const handleDeactivateOperator = async (uname) => {
    try {
      await api.deactivateOperator(uname, effectiveAdminPwd);
      toast.success(`Operator '${uname}' deactivated`);
      addLog?.('RBAC', `Deactivated Print Operator '@${uname}'.`);
      await loadOperators();
    } catch (err) {
      toast.error(err.message || 'Failed to deactivate operator');
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      <div style={{
        background: '#FFFFFF',
        borderRadius: 6,
        border: '1px solid var(--rule)',
        padding: '20px 22px',
        display: 'flex',
        flexDirection: 'column',
        gap: 16,
      }}>
        {/* Header + Cloud Controls */}
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 12 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <span className="docket-mono" style={{ background: 'var(--success-tint)', color: 'var(--success)', border: '1px solid var(--success)', fontWeight: 500, fontSize: 11, padding: '3px 9px', borderRadius: 4 }}>
              RBAC QUEUE
            </span>
            <div>
              <h3 style={{ margin: 0, fontSize: 17, fontWeight: 700, fontFamily: 'var(--font-display)', color: 'var(--ink)' }}>
                Print Operators (Isolated Print Room Logins)
              </h3>
              <p style={{ margin: '2px 0 0', fontSize: 12, color: 'var(--muted)' }}>
                Generate Print Operator IDs with password-wrapped ML-KEM-768 keys and zero access to vault questions or COE blueprint controls.
              </p>
            </div>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            <span
              className="docket-mono"
              title={opCloudSync.sync_error || 'Synced with Supabase Cloud'}
              style={{
                padding: '3px 9px',
                borderRadius: 4,
                fontSize: 10.5,
                fontWeight: 500,
                background: opCloudSync.storage_backend === 'supabase' ? 'var(--success-tint)' : 'var(--warning-tint)',
                color: opCloudSync.storage_backend === 'supabase' ? 'var(--success)' : 'var(--warning)',
                border: `1px solid ${opCloudSync.storage_backend === 'supabase' ? 'var(--success)' : 'var(--warning)'}`,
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

        {/* Operator Creation Form */}
        <form
          onSubmit={handleCreateOperator}
          style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(170px, 1fr))',
            gap: 10,
            alignItems: 'end',
            background: '#F8FAFC',
            padding: 14,
            borderRadius: 12,
            border: '1px solid #E2E8F0',
          }}
        >
          <div>
            <label className="input-label" style={{ fontSize: 11, fontWeight: 700, color: '#334155', textTransform: 'uppercase' }}>
              Operator Username
            </label>
            <input
              className="inp"
              style={{ width: '100%', fontSize: 12.5, background: '#FFFFFF', border: '1px solid #CBD5E1', borderRadius: 8, padding: '7px 10px' }}
              value={newOpUsername}
              onChange={e => setNewOpUsername(e.target.value)}
              placeholder="e.g. printer_room_1"
            />
          </div>
          <div>
            <label className="input-label" style={{ fontSize: 11, fontWeight: 700, color: '#334155', textTransform: 'uppercase' }}>
              Full Name
            </label>
            <input
              className="inp"
              style={{ width: '100%', fontSize: 12.5, background: '#FFFFFF', border: '1px solid #CBD5E1', borderRadius: 8, padding: '7px 10px' }}
              value={newOpFullName}
              onChange={e => setNewOpFullName(e.target.value)}
              placeholder="e.g. Print Station A"
            />
          </div>
          <div>
            <label className="input-label" style={{ fontSize: 11, fontWeight: 700, color: '#334155', textTransform: 'uppercase' }}>
              Password
            </label>
            <input
              type="password"
              className="inp"
              style={{ width: '100%', fontSize: 12.5, background: '#FFFFFF', border: '1px solid #CBD5E1', borderRadius: 8, padding: '7px 10px' }}
              value={newOpPassword}
              onChange={e => setNewOpPassword(e.target.value)}
              placeholder="Min 4 chars"
            />
          </div>
          <div>
            <label className="input-label" style={{ fontSize: 11, fontWeight: 700, color: '#334155', textTransform: 'uppercase' }}>
              COE Admin Key
            </label>
            <input
              type="password"
              className="inp"
              style={{ width: '100%', fontSize: 12.5, background: '#FFFFFF', border: '1px solid #CBD5E1', borderRadius: 8, padding: '7px 10px' }}
              value={effectiveAdminPwd}
              onChange={e => updateAdminPwd(e.target.value)}
              placeholder="Session authenticated"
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

        {/* Operator Cards Grid */}
        {operators.length > 0 ? (
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))', gap: 12 }}>
            {operators.map(op => {
              const isSelected = op.active && selectedOperator === op.username;
              return (
                <div
                  key={op.username}
                  style={{
                    padding: '12px 14px',
                    borderRadius: 12,
                    border: isSelected ? '2px solid #059669' : `1px solid ${op.active ? '#BBF7D0' : '#E2E8F0'}`,
                    background: isSelected ? '#DCFCE7' : (op.active ? '#F0FDF4' : '#F8FAFC'),
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    gap: 10,
                  }}
                >
                  <div style={{ minWidth: 0 }}>
                    <div style={{ fontSize: 13.5, fontWeight: 800, color: '#0F172A' }}>
                      @{op.username} {isSelected && <span style={{ fontSize: 10.5, color: '#047857' }}>(Pre-Selected ✓)</span>}
                    </div>
                    <div style={{ fontSize: 11.5, color: '#475569' }}>{op.full_name || op.username}</div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 6, marginTop: 3, flexWrap: 'wrap' }}>
                      <span style={{ fontSize: 10, fontWeight: 800, color: op.active ? '#15803D' : '#DC2626', textTransform: 'uppercase' }}>
                        {op.active ? '● Active' : '⛔ Disabled / Deactivated'}
                      </span>
                      {Number(op.security_violations || 0) > 0 && (
                        <span style={{
                          fontSize: 10,
                          fontWeight: 800,
                          padding: '1px 6px',
                          borderRadius: 4,
                          background: Number(op.security_violations) > 3 ? '#FEE2E2' : '#FEF3C7',
                          color: Number(op.security_violations) > 3 ? '#991B1B' : '#92400E',
                        }}>
                          Strikes: {op.security_violations}/3
                        </span>
                      )}
                    </div>
                  </div>

                  <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexShrink: 0, flexWrap: 'wrap', justifyContent: 'flex-end' }}>
                    {op.active && onAssignOperatorToEdge && (
                      <button
                        type="button"
                        className="btn btn-ghost"
                        style={{
                          fontSize: 11,
                          fontWeight: 800,
                          color: '#047857',
                          background: '#FFFFFF',
                          padding: '5px 9px',
                          border: '1px solid #86EFAC',
                          borderRadius: 7,
                          cursor: 'pointer',
                        }}
                        onClick={() => onAssignOperatorToEdge(op.username)}
                      >
                        Assign Job →
                      </button>
                    )}
                    {op.active ? (
                      <button
                        type="button"
                        className="btn btn-ghost"
                        style={{ fontSize: 11, color: '#DC2626', padding: '5px 9px', border: '1px solid #FECACA', borderRadius: 7, background: '#FFFFFF', cursor: 'pointer' }}
                        onClick={() => handleDeactivateOperator(op.username)}
                      >
                        Deactivate
                      </button>
                    ) : (
                      <span
                        title="Exclusive Governance Rule: Only the Institute Admin may reactivate locked-out or deactivated Print Operators."
                        style={{
                          fontSize: 10.5,
                          fontWeight: 800,
                          color: '#991B1B',
                          background: '#FEE2E2',
                          border: '1px solid #FECACA',
                          padding: '5px 9px',
                          borderRadius: 7,
                        }}
                      >
                        🔒 Locked — Institute Admin Required to Reactivate
                      </span>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        ) : (
          <div style={{ fontSize: 12.5, color: '#64748B', fontStyle: 'italic' }}>
            No Print Operators registered yet. Create an operator login above, then assign jobs on the Edge Print Node tab.
          </div>
        )}
      </div>
    </div>
  );
}
