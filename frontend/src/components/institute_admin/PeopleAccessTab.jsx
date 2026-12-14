import React, { useState, useEffect, useCallback } from 'react';
import toast from 'react-hot-toast';
import { api } from '../../shared/api';

export default function PeopleAccessTab({ serverOnline, currentUsername }) {
  const [users, setUsers] = useState([]);
  const [departments, setDepartments] = useState([]);
  const [loading, setLoading] = useState(true);
  const [roleFilter, setRoleFilter] = useState('ALL');
  const [provisionOpen, setProvisionOpen] = useState(false);
  const [reactivateModal, setReactivateModal] = useState(null); // { username, security_violations }
  const [reactivateReason, setReactivateReason] = useState('');
  const [busyUser, setBusyUser] = useState('');

  const [form, setForm] = useState({
    username: '',
    full_name: '',
    role: 'TEACHER',
    department_code: 'IT',
    password: '',
    access_valid_from: '',
    access_valid_until: '',
  });

  const loadData = useCallback(async () => {
    if (!serverOnline) return;
    setLoading(true);
    try {
      const [uRes, dRes] = await Promise.all([
        api.listInstituteUsers(),
        api.listInstituteDepartments(),
      ]);
      setUsers(uRes.users || []);
      setDepartments(dRes.departments || []);
    } catch (err) {
      toast.error(err.message || 'Failed to load user directory');
    } finally {
      setLoading(false);
    }
  }, [serverOnline]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const handleProvision = async (e) => {
    e.preventDefault();
    try {
      await api.provisionInstituteUser({
        ...form,
        access_valid_from: form.access_valid_from ? new Date(form.access_valid_from).toISOString() : null,
        access_valid_until: form.access_valid_until ? new Date(form.access_valid_until).toISOString() : null,
      });
      toast.success(`Provisioned ${form.role} account '@${form.username.trim().toLowerCase()}'!`);
      setProvisionOpen(false);
      setForm({ username: '', full_name: '', role: 'TEACHER', department_code: 'IT', password: '', access_valid_from: '', access_valid_until: '' });
      await loadData();
    } catch (err) {
      toast.error(err.message || 'User provisioning failed');
    }
  };

  const handleDeactivate = async (uname) => {
    setBusyUser(uname);
    try {
      await api.updateInstituteUser(uname, { is_active: false });
      toast.success(`Deactivated @${uname}`);
      await loadData();
    } catch (err) {
      toast.error(err.message || 'Deactivation failed');
    } finally {
      setBusyUser('');
    }
  };

  const handleForceLogout = async (uname) => {
    setBusyUser(uname);
    try {
      const res = await api.forceLogoutInstituteUser(uname);
      toast.success(`Force-logged out @${uname} (token_version -> ${res.token_version})`);
      await loadData();
    } catch (err) {
      toast.error(err.message || 'Force logout failed');
    } finally {
      setBusyUser('');
    }
  };

  const handleConfirmReactivate = async (e) => {
    e.preventDefault();
    if (!reactivateModal?.username) return;
    if (reactivateReason.trim().length < 5) {
      toast.error('Audit reason must be at least 5 characters.');
      return;
    }
    setBusyUser(reactivateModal.username);
    try {
      await api.instituteReactivateOperator(reactivateModal.username, reactivateReason.trim());
      toast.success(`Reactivated @${reactivateModal.username} & reset security strikes to 0.`);
      setReactivateModal(null);
      setReactivateReason('');
      await loadData();
    } catch (err) {
      toast.error(err.message || 'Reactivation failed');
    } finally {
      setBusyUser('');
    }
  };

  const lockedOperators = users.filter(
    u => u.role === 'PRINT_OPERATOR' && (!u.is_active || Number(u.security_violations || 0) >= 3)
  );
  const filteredUsers = users.filter(u => roleFilter === 'ALL' || u.role === roleFilter);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      {/* Reactivate Modal */}
      {reactivateModal && (
        <div className="modal-overlay" onClick={() => setReactivateModal(null)}>
          <div className="modal" onClick={e => e.stopPropagation()} style={{ maxWidth: 460, background: '#FFFFFF', borderRadius: 16, padding: 22, border: '1.5px solid #2563EB' }}>
            <h3 style={{ margin: '0 0 6px', fontSize: 16, fontWeight: 900, color: '#0F172A' }}>
              🔓 Reactivate Print Operator @{reactivateModal.username}
            </h3>
            <p style={{ margin: '0 0 12px', fontSize: 12.5, color: '#475569' }}>
              Current strikes: <strong>{reactivateModal.security_violations || 0}</strong>. Only the Institute Admin may reactivate locked-out Print Operators and reset strikes to 0.
            </p>
            <form onSubmit={handleConfirmReactivate} style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              <div>
                <label className="input-label" style={{ fontSize: 11.5, fontWeight: 800 }}>Mandatory Audit Reason (min 5 chars) *</label>
                <input
                  className="inp"
                  style={{ width: '100%' }}
                  value={reactivateReason}
                  onChange={e => setReactivateReason(e.target.value)}
                  placeholder="e.g. Verified Print Room supervisor clearance after OS update"
                  required
                />
              </div>
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
                <button type="button" className="btn btn-ghost" onClick={() => setReactivateModal(null)}>Cancel</button>
                <button
                  type="submit"
                  className="btn btn-primary"
                  disabled={Boolean(busyUser)}
                  style={{ background: '#2563EB', color: '#FFFFFF', fontWeight: 800, padding: '8px 16px', borderRadius: 9 }}
                >
                  {busyUser ? 'Reactivating...' : 'Reactivate & Reset Strikes'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Provision User Modal */}
      {provisionOpen && (
        <div className="modal-overlay" onClick={() => setProvisionOpen(false)}>
          <div className="modal" onClick={e => e.stopPropagation()} style={{ maxWidth: 520, background: '#FFFFFF', borderRadius: 16, padding: 22, border: '1px solid #CBD5E1' }}>
            <h3 style={{ margin: '0 0 12px', fontSize: 16, fontWeight: 900, color: '#0F172A' }}>+ Provision Role Account (SoD Enforced)</h3>
            <form onSubmit={handleProvision} style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12 }}>
              <div>
                <label className="input-label" style={{ fontSize: 11, fontWeight: 800 }}>Username *</label>
                <input className="inp" style={{ width: '100%' }} value={form.username} onChange={e => setForm({ ...form, username: e.target.value })} placeholder="e.g. prof_sharma" required />
              </div>
              <div>
                <label className="input-label" style={{ fontSize: 11, fontWeight: 800 }}>Full Name *</label>
                <input className="inp" style={{ width: '100%' }} value={form.full_name} onChange={e => setForm({ ...form, full_name: e.target.value })} placeholder="e.g. Prof. R. Sharma" required />
              </div>
              <div>
                <label className="input-label" style={{ fontSize: 11, fontWeight: 800 }}>Role *</label>
                <select className="inp" style={{ width: '100%' }} value={form.role} onChange={e => setForm({ ...form, role: e.target.value })}>
                  <option value="TEACHER">TEACHER (Subject Setter)</option>
                  <option value="COE">COE (Exam Controller)</option>
                  <option value="PRINT_OPERATOR">PRINT_OPERATOR (Print Station)</option>
                </select>
              </div>
              <div>
                <label className="input-label" style={{ fontSize: 11, fontWeight: 800 }}>Department</label>
                <select className="inp" style={{ width: '100%' }} value={form.department_code} onChange={e => setForm({ ...form, department_code: e.target.value })}>
                  {departments.map(d => <option key={d.dept_code} value={d.dept_code}>{d.dept_code} — {d.dept_name}</option>)}
                  <option value="PRINT_ROOM">PRINT_ROOM</option>
                  <option value="EXAM_CELL">EXAM_CELL</option>
                </select>
              </div>
              <div style={{ gridColumn: '1 / -1' }}>
                <label className="input-label" style={{ fontSize: 11, fontWeight: 800 }}>Initial Password *</label>
                <input type="password" className="inp" style={{ width: '100%' }} value={form.password} onChange={e => setForm({ ...form, password: e.target.value })} placeholder="Min 4 characters" required />
              </div>
              <div>
                <label className="input-label" style={{ fontSize: 11, fontWeight: 800 }}>Access Valid From (Optional)</label>
                <input type="datetime-local" className="inp" style={{ width: '100%' }} value={form.access_valid_from} onChange={e => setForm({ ...form, access_valid_from: e.target.value })} />
              </div>
              <div>
                <label className="input-label" style={{ fontSize: 11, fontWeight: 800 }}>Access Valid Until (Optional)</label>
                <input type="datetime-local" className="inp" style={{ width: '100%' }} value={form.access_valid_until} onChange={e => setForm({ ...form, access_valid_until: e.target.value })} />
              </div>
              <div style={{ gridColumn: '1 / -1', display: 'flex', justifyContent: 'flex-end', gap: 8, marginTop: 4 }}>
                <button type="button" className="btn btn-ghost" onClick={() => setProvisionOpen(false)}>Cancel</button>
                <button type="submit" className="btn btn-primary" style={{ background: '#1E3A8A', color: '#FFFFFF', fontWeight: 800, padding: '8px 16px', borderRadius: 9 }}>
                  Create Account
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Top Alert Panel for Locked-Out Print Operators */}
      <div style={{
        background: lockedOperators.length > 0 ? '#FEF2F2' : '#F0FDF4',
        border: `1.5px solid ${lockedOperators.length > 0 ? '#FCA5A5' : '#BBF7D0'}`,
        borderRadius: 14,
        padding: '14px 18px',
        display: 'flex',
        flexDirection: 'column',
        gap: 10,
      }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8 }}>
          <div>
            <div style={{ fontSize: 14, fontWeight: 900, color: lockedOperators.length > 0 ? '#991B1B' : '#166534' }}>
              {lockedOperators.length > 0
                ? `🔒 Locked-Out / Suspended Print Operators (${lockedOperators.length})`
                : '✅ Zero Locked-Out Print Operators'}
            </div>
            <div style={{ fontSize: 12, color: lockedOperators.length > 0 ? '#B91C1C' : '#15803D' }}>
              Exclusive Reactivation Rule: Only the Institute Admin may reactivate suspended Print Operators and reset security strikes.
            </div>
          </div>
        </div>

        {lockedOperators.length > 0 && (
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))', gap: 10 }}>
            {lockedOperators.map(op => (
              <div key={op.username} style={{ background: '#FFFFFF', border: '1px solid #FECACA', borderRadius: 10, padding: '10px 12px', display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10 }}>
                <div>
                  <div style={{ fontSize: 13, fontWeight: 800, color: '#0F172A' }}>@{op.username}</div>
                  <div style={{ fontSize: 11.5, color: '#64748B' }}>{op.full_name} · Strikes: <strong style={{ color: '#DC2626' }}>{op.security_violations || 0}/3</strong></div>
                </div>
                <button
                  type="button"
                  className="btn btn-primary"
                  style={{ fontSize: 11.5, fontWeight: 800, background: '#2563EB', color: '#FFFFFF', padding: '6px 12px', borderRadius: 8 }}
                  onClick={() => { setReactivateReason(''); setReactivateModal(op); }}
                >
                  🔓 Reactivate &amp; Reset Strikes
                </button>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Unified User Directory */}
      <div style={{ background: '#FFFFFF', borderRadius: 16, border: '1px solid #E2E8F0', padding: '18px 20px', display: 'flex', flexDirection: 'column', gap: 14 }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 10 }}>
          <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
            {['ALL', 'COE', 'TEACHER', 'PRINT_OPERATOR', 'INSTITUTE_ADMIN'].map(r => (
              <button
                key={r}
                type="button"
                onClick={() => setRoleFilter(r)}
                style={{
                  padding: '6px 12px',
                  fontSize: 11.5,
                  fontWeight: 800,
                  borderRadius: 999,
                  cursor: 'pointer',
                  border: roleFilter === r ? '1.5px solid #1E3A8A' : '1px solid #CBD5E1',
                  background: roleFilter === r ? '#EFF6FF' : '#FFFFFF',
                  color: roleFilter === r ? '#1E3A8A' : '#475569',
                }}
              >
                {r}
              </button>
            ))}
          </div>
          <div style={{ display: 'flex', gap: 8 }}>
            <button type="button" className="btn btn-ghost" style={{ fontSize: 12, padding: '6px 12px', border: '1px solid #CBD5E1', borderRadius: 8 }} onClick={loadData}>
              {loading ? '↻ Loading...' : '↻ Refresh'}
            </button>
            <button
              type="button"
              className="btn btn-primary"
              style={{ background: '#1E3A8A', color: '#FFFFFF', fontSize: 12, fontWeight: 800, padding: '7px 14px', borderRadius: 9 }}
              onClick={() => setProvisionOpen(true)}
            >
              + Provision User
            </button>
          </div>
        </div>

        <div style={{ overflowX: 'auto' }}>
          <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 12.5 }}>
            <thead>
              <tr style={{ background: '#F8FAFC', borderBottom: '1px solid #E2E8F0', textAlign: 'left', color: '#475569', fontSize: 11 }}>
                <th style={{ padding: '9px 10px' }}>USER</th>
                <th style={{ padding: '9px 10px' }}>ROLE</th>
                <th style={{ padding: '9px 10px' }}>DEPT</th>
                <th style={{ padding: '9px 10px' }}>STATUS &amp; WINDOW</th>
                <th style={{ padding: '9px 10px' }}>ACTIONS</th>
              </tr>
            </thead>
            <tbody>
              {filteredUsers.map(u => {
                const isSelf = u.username === String(currentUsername || '').toLowerCase();
                return (
                  <tr key={u.username} style={{ borderBottom: '1px solid #F1F5F9' }}>
                    <td style={{ padding: '10px' }}>
                      <div style={{ fontWeight: 800, color: '#0F172A' }}>@{u.username}</div>
                      <div style={{ fontSize: 11.5, color: '#64748B' }}>{u.full_name}</div>
                    </td>
                    <td style={{ padding: '10px' }}>
                      <span style={{ fontSize: 10.5, fontWeight: 800, padding: '2px 8px', borderRadius: 6, background: '#EFF6FF', color: '#1D4ED8' }}>
                        {u.role}
                      </span>
                    </td>
                    <td style={{ padding: '10px', color: '#475569', fontWeight: 600 }}>{u.department_code || '—'}</td>
                    <td style={{ padding: '10px' }}>
                      <div style={{ fontSize: 11, fontWeight: 800, color: u.is_active ? '#15803D' : '#DC2626' }}>
                        {u.is_active ? '● Active' : '⛔ Deactivated'} · v{u.token_version || 1}
                        {u.role === 'PRINT_OPERATOR' && Number(u.security_violations || 0) > 0 && ` · Strikes ${u.security_violations}/3`}
                      </div>
                      {(u.access_valid_from || u.access_valid_until) && (
                        <div style={{ fontSize: 10.5, color: '#64748B' }}>
                          Window: {u.access_valid_from?.slice(0, 16) || 'Any'} → {u.access_valid_until?.slice(0, 16) || 'Any'}
                        </div>
                      )}
                    </td>
                    <td style={{ padding: '10px' }}>
                      <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                        {!u.is_active && u.role === 'PRINT_OPERATOR' && (
                          <button
                            type="button"
                            className="btn btn-ghost"
                            style={{ fontSize: 11, fontWeight: 800, color: '#1D4ED8', border: '1px solid #BFDBFE', borderRadius: 6, padding: '4px 8px' }}
                            onClick={() => { setReactivateReason(''); setReactivateModal(u); }}
                          >
                            Reactivate
                          </button>
                        )}
                        {u.is_active && !isSelf && (
                          <button
                            type="button"
                            className="btn btn-ghost"
                            disabled={busyUser === u.username}
                            style={{ fontSize: 11, color: '#DC2626', border: '1px solid #FECACA', borderRadius: 6, padding: '4px 8px' }}
                            onClick={() => handleDeactivate(u.username)}
                          >
                            Deactivate
                          </button>
                        )}
                        <button
                          type="button"
                          className="btn btn-ghost"
                          disabled={busyUser === u.username}
                          style={{ fontSize: 11, color: '#92400E', border: '1px solid #FDE68A', borderRadius: 6, padding: '4px 8px' }}
                          onClick={() => handleForceLogout(u.username)}
                        >
                          Force Logout
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
