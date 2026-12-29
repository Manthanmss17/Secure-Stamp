import React, { useState, useEffect, useCallback, useMemo } from 'react';
import toast from 'react-hot-toast';
import { api } from '../../shared/api';
import { evaluatePasswordPolicy, generateCompliantPassword } from '../../shared/security/passwordPolicy';
import {
  PILOT_USERNAME_PRESETS,
  ROLE_CAPABILITY_GUIDE,
  validateAccountUsername,
} from '../../shared/security/accountValidation';
import {
  ApiErrorAlert,
  ConfirmDialog,
  OneTimeSecretModal,
  StatusPill,
} from '../../shared/ui/FeedbackUi';

export default function PeopleAccessTab({ serverOnline, currentUsername }) {
  const [users, setUsers] = useState([]);
  const [departments, setDepartments] = useState([]);
  const [accountsReport, setAccountsReport] = useState(null);
  const [loading, setLoading] = useState(true);
  const [pageError, setPageError] = useState(null);
  const [roleFilter, setRoleFilter] = useState('ALL');

  const [provisionOpen, setProvisionOpen] = useState(false);
  const [editUserModal, setEditUserModal] = useState(null);
  const [resetPwdModal, setResetPwdModal] = useState(null);
  const [resetPwdValue, setResetPwdValue] = useState('');
  const [oneTimeSecret, setOneTimeSecret] = useState(null);
  const [confirmDeactivate, setConfirmDeactivate] = useState(null);
  const [confirmDeletePilot, setConfirmDeletePilot] = useState(null);
  const [reactivateModal, setReactivateModal] = useState(null);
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
    setPageError(null);
    try {
      const [uRes, dRes, repRes] = await Promise.all([
        api.listInstituteUsers(),
        api.listInstituteDepartments(),
        api.getAccountsReport().catch(() => null),
      ]);
      setUsers(uRes.users || []);
      setDepartments(dRes.departments || []);
      setAccountsReport(repRes);
    } catch (err) {
      setPageError(err);
      toast.error(err.userMessage || err.message || 'Failed to load user directory');
    } finally {
      setLoading(false);
    }
  }, [serverOnline]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const existingUsernames = useMemo(() => users.map((u) => u.username), [users]);
  const usernameCheck = useMemo(
    () => validateAccountUsername(form.username, existingUsernames),
    [form.username, existingUsernames]
  );
  const createPwPolicy = useMemo(
    () => evaluatePasswordPolicy(form.password, { username: usernameCheck.normalized }),
    [form.password, usernameCheck.normalized]
  );
  const resetPwPolicy = useMemo(
    () => evaluatePasswordPolicy(resetPwdValue, { username: resetPwdModal?.username || '' }),
    [resetPwdValue, resetPwdModal]
  );

  const handleProvision = async (e) => {
    e.preventDefault();
    if (!usernameCheck.valid) {
      toast.error(usernameCheck.reason || 'Invalid username');
      return;
    }
    if (!createPwPolicy.valid) {
      toast.error('Password does not meet security policy requirements.');
      return;
    }
    setPageError(null);
    const createdUsername = usernameCheck.normalized;
    const createdRole = form.role;
    const initialSecret = form.password;
    try {
      await api.provisionInstituteUser({
        ...form,
        username: createdUsername,
        access_valid_from: form.access_valid_from ? new Date(form.access_valid_from).toISOString() : null,
        access_valid_until: form.access_valid_until ? new Date(form.access_valid_until).toISOString() : null,
      });
      setProvisionOpen(false);
      setForm({
        username: '',
        full_name: '',
        role: 'TEACHER',
        department_code: 'IT',
        password: '',
        access_valid_from: '',
        access_valid_until: '',
      });
      setOneTimeSecret({
        title: 'Account Created — One-Time Temporary Password',
        username: createdUsername,
        role: createdRole,
        secretValue: initialSecret,
      });
      await loadData();
    } catch (err) {
      setPageError(err);
      toast.error(err.userMessage || err.message || 'User provisioning failed');
    }
  };

  const handleApplyEditUser = async (e) => {
    e.preventDefault();
    if (!editUserModal) return;
    setBusyUser(editUserModal.username);
    try {
      await api.updateInstituteUser(editUserModal.username, {
        full_name: editUserModal.full_name,
        department_code: editUserModal.department_code,
        is_active: Boolean(editUserModal.is_active),
        access_valid_from: editUserModal.access_valid_from ? new Date(editUserModal.access_valid_from).toISOString() : null,
        access_valid_until: editUserModal.access_valid_until ? new Date(editUserModal.access_valid_until).toISOString() : null,
      });
      toast.success(`Updated @${editUserModal.username}`);
      setEditUserModal(null);
      await loadData();
    } catch (err) {
      setPageError(err);
      toast.error(err.userMessage || err.message || 'Update failed');
    } finally {
      setBusyUser('');
    }
  };

  const handleConfirmResetPassword = async (e) => {
    e.preventDefault();
    if (!resetPwdModal || !resetPwPolicy.valid) return;
    const uname = resetPwdModal.username;
    const role = resetPwdModal.role;
    const tempSecret = resetPwdValue;
    setBusyUser(uname);
    try {
      await api.resetInstituteUserPassword(uname, tempSecret);
      setResetPwdModal(null);
      setResetPwdValue('');
      setOneTimeSecret({
        title: 'Password Reset — Must Change on Next Login',
        username: uname,
        role,
        secretValue: tempSecret,
      });
      await loadData();
    } catch (err) {
      setPageError(err);
      toast.error(err.userMessage || err.message || 'Password reset failed');
    } finally {
      setBusyUser('');
    }
  };

  const handleDeactivateConfirmed = async () => {
    if (!confirmDeactivate) return;
    const uname = confirmDeactivate.username;
    setBusyUser(uname);
    try {
      await api.updateInstituteUser(uname, { is_active: false });
      toast.success(`Deactivated @${uname}`);
      setConfirmDeactivate(null);
      await loadData();
    } catch (err) {
      setPageError(err);
      toast.error(err.userMessage || err.message || 'Deactivation failed');
    } finally {
      setBusyUser('');
    }
  };

  const handleDeletePilotConfirmed = async () => {
    if (!confirmDeletePilot) return;
    const uname = confirmDeletePilot.username;
    setBusyUser(uname);
    try {
      await api.deletePilotUser(uname);
      toast.success(`Deleted pilot account @${uname}`);
      setConfirmDeletePilot(null);
      await loadData();
    } catch (err) {
      setPageError(err);
      toast.error(err.userMessage || err.message || 'Delete pilot user failed');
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
      setPageError(err);
      toast.error(err.userMessage || err.message || 'Force logout failed');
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
      setPageError(err);
      toast.error(err.userMessage || err.message || 'Reactivation failed');
    } finally {
      setBusyUser('');
    }
  };

  const lockedOperators = users.filter(
    (u) => u.role === 'PRINT_OPERATOR' && (!u.is_active || Number(u.security_violations || 0) >= 3)
  );
  const filteredUsers = users.filter((u) => roleFilter === 'ALL' || u.role === roleFilter);
  const selectedRoleGuide = ROLE_CAPABILITY_GUIDE[form.role] || ROLE_CAPABILITY_GUIDE.TEACHER;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      {pageError && (
        <ApiErrorAlert error={pageError} onDismiss={() => setPageError(null)} onRateLimitDone={() => setPageError(null)} />
      )}

      {/* One-Time Password Copy Modal */}
      <OneTimeSecretModal
        open={Boolean(oneTimeSecret)}
        title={oneTimeSecret?.title}
        username={oneTimeSecret?.username}
        role={oneTimeSecret?.role}
        secretValue={oneTimeSecret?.secretValue}
        onClose={() => setOneTimeSecret(null)}
      />

      {/* Confirm Deactivate Modal */}
      <ConfirmDialog
        open={Boolean(confirmDeactivate)}
        title={`Deactivate @${confirmDeactivate?.username}?`}
        description="This immediately blocks logins and increments token_version to revoke active sessions."
        confirmLabel="Deactivate Account"
        danger
        busy={busyUser === confirmDeactivate?.username}
        onCancel={() => setConfirmDeactivate(null)}
        onConfirm={handleDeactivateConfirmed}
      />

      {/* Confirm Delete Pilot Account Modal */}
      <ConfirmDialog
        open={Boolean(confirmDeletePilot)}
        title={`Delete Throwaway Pilot Account @${confirmDeletePilot?.username}?`}
        description="Only PILOT-* accounts can be permanently removed. Non-pilot accounts remain blocked by the backend."
        confirmLabel="Delete Pilot Account"
        danger
        busy={busyUser === confirmDeletePilot?.username}
        typedConfirmation={confirmDeletePilot?.username || ''}
        onCancel={() => setConfirmDeletePilot(null)}
        onConfirm={handleDeletePilotConfirmed}
      />

      {/* Reactivate Locked Operator Modal */}
      {reactivateModal && (
        <div className="modal-overlay" onClick={() => setReactivateModal(null)}>
          <div className="modal" onClick={(e) => e.stopPropagation()} style={{ maxWidth: 460, background: '#FFFFFF', borderRadius: 6, padding: 22, border: '2px solid #172554', boxShadow: '6px 6px 0 #172554' }}>
            <h3 style={{ margin: '0 0 6px', fontSize: 17, fontWeight: 700, fontFamily: 'var(--font-display)', color: '#172554' }}>
              Reactivate Print Operator <span className="docket-mono">@{reactivateModal.username}</span>
            </h3>
            <p style={{ margin: '0 0 12px', fontSize: 12.5, color: '#475569' }}>
              Current strikes: <strong>{reactivateModal.security_violations || 0}</strong>. Only the Institute Admin may reactivate locked-out Print Operators and reset strikes to 0.
            </p>
            <form onSubmit={handleConfirmReactivate} style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              <div>
                <label htmlFor="ss-reactivate-reason" className="input-label" style={{ fontSize: 11.5, fontWeight: 800 }}>Mandatory Audit Reason (min 5 chars) *</label>
                <input
                  id="ss-reactivate-reason"
                  className="inp"
                  style={{ width: '100%' }}
                  value={reactivateReason}
                  onChange={(e) => setReactivateReason(e.target.value)}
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

      {/* Edit User Modal */}
      {editUserModal && (
        <div className="modal-overlay" onClick={() => setEditUserModal(null)}>
          <div className="modal" onClick={(e) => e.stopPropagation()} style={{ maxWidth: 480, background: '#FFFFFF', borderRadius: 16, padding: 22, border: '1px solid #CBD5E1' }}>
            <h3 style={{ margin: '0 0 12px', fontSize: 16, fontWeight: 900, color: '#0F172A' }}>
              Edit Governance Account @{editUserModal.username}
            </h3>
            <form onSubmit={handleApplyEditUser} style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              <div>
                <label htmlFor="ss-edit-fullname" className="input-label" style={{ fontSize: 11.5, fontWeight: 800 }}>Full Name</label>
                <input
                  id="ss-edit-fullname"
                  className="inp"
                  style={{ width: '100%' }}
                  value={editUserModal.full_name}
                  onChange={(e) => setEditUserModal({ ...editUserModal, full_name: e.target.value })}
                  required
                />
              </div>
              <div>
                <label htmlFor="ss-edit-dept" className="input-label" style={{ fontSize: 11.5, fontWeight: 800 }}>Department Code</label>
                <input
                  id="ss-edit-dept"
                  className="inp"
                  style={{ width: '100%' }}
                  value={editUserModal.department_code}
                  onChange={(e) => setEditUserModal({ ...editUserModal, department_code: e.target.value })}
                />
              </div>
              {editUserModal.role !== 'PRINT_OPERATOR' && (
                <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 12.5, fontWeight: 700 }}>
                  <input
                    type="checkbox"
                    checked={Boolean(editUserModal.is_active)}
                    onChange={(e) => setEditUserModal({ ...editUserModal, is_active: e.target.checked })}
                  />
                  <span>Account Active (re-enables deactivated COE/Teacher)</span>
                </label>
              )}
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
                <button type="button" className="btn btn-ghost" onClick={() => setEditUserModal(null)}>Cancel</button>
                <button type="submit" className="btn btn-primary" disabled={Boolean(busyUser)} style={{ background: '#1E3A8A', color: '#FFFFFF', fontWeight: 800, padding: '8px 16px', borderRadius: 9 }}>
                  {busyUser ? 'Saving...' : 'Save Changes'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Admin Reset Password Modal */}
      {resetPwdModal && (
        <div className="modal-overlay" onClick={() => setResetPwdModal(null)}>
          <div className="modal" onClick={(e) => e.stopPropagation()} style={{ maxWidth: 480, background: '#FFFFFF', borderRadius: 16, padding: 22, border: '1px solid #CBD5E1' }}>
            <h3 style={{ margin: '0 0 6px', fontSize: 16, fontWeight: 900, color: '#0F172A' }}>
              🔑 Reset Password for @{resetPwdModal.username}
            </h3>
            <p style={{ margin: '0 0 12px', fontSize: 12.5, color: '#475569' }}>
              Revokes active sessions (`token_version` + 1) and enforces mandatory password change at next login.
            </p>
            <form onSubmit={handleConfirmResetPassword} style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              <div>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 4 }}>
                  <label htmlFor="ss-reset-pw-input" className="input-label" style={{ fontSize: 11.5, fontWeight: 800 }}>New Temporary Password *</label>
                  <button
                    type="button"
                    onClick={() => setResetPwdValue(generateCompliantPassword(resetPwdModal.username))}
                    style={{ fontSize: 11, fontWeight: 800, padding: '3px 8px', borderRadius: 6, border: '1px solid #1E40AF', background: '#EFF6FF', color: '#1E40AF', cursor: 'pointer' }}
                  >
                    Generate Strong Password
                  </button>
                </div>
                <input
                  id="ss-reset-pw-input"
                  type="password"
                  className="inp"
                  style={{ width: '100%' }}
                  value={resetPwdValue}
                  onChange={(e) => setResetPwdValue(e.target.value)}
                  placeholder="Min 12 chars, no username or 'pilot'"
                  required
                />
                <div style={{ marginTop: 6, fontSize: 11.5, fontWeight: 700, color: resetPwPolicy.valid ? '#166534' : '#B45309' }}>
                  {resetPwPolicy.valid ? `✓ Policy satisfied (${resetPwPolicy.strength})` : 'Requires >= 12 chars, no username, no "pilot", non-default.'}
                </div>
              </div>
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
                <button type="button" className="btn btn-ghost" onClick={() => setResetPwdModal(null)}>Cancel</button>
                <button
                  type="submit"
                  className="btn btn-primary"
                  disabled={!resetPwPolicy.valid || Boolean(busyUser)}
                  style={{ background: '#1E3A8A', color: '#FFFFFF', fontWeight: 800, padding: '8px 16px', borderRadius: 9, opacity: resetPwPolicy.valid ? 1 : 0.5 }}
                >
                  {busyUser ? 'Resetting...' : 'Reset & Force Change'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Provision User Modal */}
      {provisionOpen && (
        <div className="modal-overlay" onClick={() => setProvisionOpen(false)}>
          <div className="modal" onClick={(e) => e.stopPropagation()} style={{ maxWidth: 620, background: '#FFFFFF', borderRadius: 6, padding: 22, border: '2px solid #172554', boxShadow: '6px 6px 0 #172554', maxHeight: '92vh', overflowY: 'auto' }}>
            <h3 style={{ margin: '0 0 8px', fontSize: 17, fontWeight: 700, fontFamily: 'var(--font-display)', color: '#172554' }}>+ Provision Role Account (Policy &amp; SoD Enforced)</h3>

            {/* Non-secret Pilot Username Prefill Chips (usernames/roles ONLY — zero passwords!) */}
            <div style={{ marginBottom: 12, padding: '8px 10px', borderRadius: 10, background: '#FFFBEB', border: '1px solid #FDE68A' }}>
              <div style={{ fontSize: 11, fontWeight: 800, color: '#92400E', marginBottom: 6 }}>
                Pilot Username Prefill (fills username, full name &amp; role only — never passwords):
              </div>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                {PILOT_USERNAME_PRESETS.map((p) => (
                  <button
                    key={p.username}
                    type="button"
                    disabled={existingUsernames.includes(p.username)}
                    onClick={() => setForm((prev) => ({
                      ...prev,
                      username: p.username,
                      full_name: p.full_name,
                      role: p.role,
                      department_code: p.department_code,
                    }))}
                    style={{
                      fontSize: 11,
                      fontWeight: 700,
                      padding: '3px 8px',
                      borderRadius: 4,
                      border: '1px solid #FCD34D',
                      background: existingUsernames.includes(p.username) ? '#F1F5F9' : '#FFFFFF',
                      color: existingUsernames.includes(p.username) ? '#94A3B8' : '#92400E',
                      cursor: existingUsernames.includes(p.username) ? 'not-allowed' : 'pointer',
                    }}
                  >
                    {existingUsernames.includes(p.username) ? `✓ ${p.username}` : `+ ${p.username}`}
                  </button>
                ))}
              </div>
            </div>

            <form onSubmit={handleProvision} style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12 }}>
              <div>
                <label htmlFor="ss-prov-username" className="input-label" style={{ fontSize: 11, fontWeight: 800 }}>Username *</label>
                <input
                  id="ss-prov-username"
                  className="inp"
                  style={{ width: '100%' }}
                  value={form.username}
                  onChange={(e) => setForm({ ...form, username: e.target.value })}
                  placeholder="e.g. prof_sharma or pilot-coe"
                  required
                />
                {form.username && (
                  <div style={{ marginTop: 4, fontSize: 11, fontWeight: 700, color: usernameCheck.valid ? '#166534' : '#DC2626' }}>
                    {usernameCheck.valid
                      ? (usernameCheck.isPilot ? '⚠ Pilot account prefix detected (flagged in accounts-report)' : '✓ Valid unique username')
                      : usernameCheck.reason}
                  </div>
                )}
              </div>
              <div>
                <label htmlFor="ss-prov-fullname" className="input-label" style={{ fontSize: 11, fontWeight: 800 }}>Full Name *</label>
                <input
                  id="ss-prov-fullname"
                  className="inp"
                  style={{ width: '100%' }}
                  value={form.full_name}
                  onChange={(e) => setForm({ ...form, full_name: e.target.value })}
                  placeholder="e.g. Prof. R. Sharma"
                  required
                />
              </div>
              <div>
                <label htmlFor="ss-prov-role" className="input-label" style={{ fontSize: 11, fontWeight: 800 }}>Role *</label>
                <select id="ss-prov-role" className="inp" style={{ width: '100%' }} value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value })}>
                  <option value="TEACHER">TEACHER (Subject Setter)</option>
                  <option value="COE">COE (Exam Controller / Station Approver)</option>
                  <option value="PRINT_OPERATOR">PRINT_OPERATOR (Desktop Station)</option>
                </select>
              </div>
              <div>
                <label htmlFor="ss-prov-dept" className="input-label" style={{ fontSize: 11, fontWeight: 800 }}>Department</label>
                <select id="ss-prov-dept" className="inp" style={{ width: '100%' }} value={form.department_code} onChange={(e) => setForm({ ...form, department_code: e.target.value })}>
                  {departments.map((d) => <option key={d.dept_code} value={d.dept_code}>{d.dept_code} — {d.dept_name}</option>)}
                  <option value="PILOT">PILOT</option>
                  <option value="PRINT_ROOM">PRINT_ROOM</option>
                  <option value="EXAM_CELL">EXAM_CELL</option>
                </select>
              </div>

              {/* Role Capability Explainer */}
              <div style={{ gridColumn: '1 / -1', padding: '8px 12px', borderRadius: 10, background: '#EFF6FF', border: '1px solid #BFDBFE', fontSize: 11.5, color: '#1E3A8A' }}>
                <div style={{ fontWeight: 800 }}>{selectedRoleGuide.label}</div>
                <div><strong>Can:</strong> {selectedRoleGuide.can}</div>
                <div><strong>Cannot:</strong> {selectedRoleGuide.cannot}</div>
              </div>

              <div style={{ gridColumn: '1 / -1' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 4 }}>
                  <label htmlFor="ss-prov-password" className="input-label" style={{ fontSize: 11, fontWeight: 800 }}>Temporary Initial Password *</label>
                  <button
                    type="button"
                    onClick={() => setForm((prev) => ({ ...prev, password: generateCompliantPassword(usernameCheck.normalized || 'user') }))}
                    style={{ fontSize: 11, fontWeight: 800, padding: '3px 9px', borderRadius: 6, border: '1px solid #1E40AF', background: '#EFF6FF', color: '#1E40AF', cursor: 'pointer' }}
                  >
                    🎲 Generate Strong Password
                  </button>
                </div>
                <input
                  id="ss-prov-password"
                  type="password"
                  className="inp"
                  style={{ width: '100%' }}
                  value={form.password}
                  onChange={(e) => setForm({ ...form, password: e.target.value })}
                  placeholder="Min 12 chars, no username or 'pilot' substring"
                  required
                />
                {form.password && (
                  <div style={{ marginTop: 4, fontSize: 11, fontWeight: 700, color: createPwPolicy.valid ? '#166534' : '#DC2626' }}>
                    {createPwPolicy.valid
                      ? `✓ Meets shared password policy (${createPwPolicy.strength}) — user must rotate on 1st login`
                      : 'Must be >= 12 chars, contain no username or "pilot", and not be a common default.'}
                  </div>
                )}
              </div>
              <div>
                <label htmlFor="ss-prov-from" className="input-label" style={{ fontSize: 11, fontWeight: 800 }}>Access Valid From (Optional)</label>
                <input id="ss-prov-from" type="datetime-local" className="inp" style={{ width: '100%' }} value={form.access_valid_from} onChange={(e) => setForm({ ...form, access_valid_from: e.target.value })} />
              </div>
              <div>
                <label htmlFor="ss-prov-until" className="input-label" style={{ fontSize: 11, fontWeight: 800 }}>Access Valid Until (Optional)</label>
                <input id="ss-prov-until" type="datetime-local" className="inp" style={{ width: '100%' }} value={form.access_valid_until} onChange={(e) => setForm({ ...form, access_valid_until: e.target.value })} />
              </div>
              <div style={{ gridColumn: '1 / -1', display: 'flex', justifyContent: 'flex-end', gap: 8, marginTop: 4 }}>
                <button type="button" className="btn btn-ghost" onClick={() => setProvisionOpen(false)}>Cancel</button>
                <button
                  type="submit"
                  className="btn btn-primary"
                  disabled={!usernameCheck.valid || !createPwPolicy.valid}
                  style={{
                    background: '#1E3A8A',
                    color: '#FFFFFF',
                    fontWeight: 800,
                    padding: '8px 16px',
                    borderRadius: 9,
                    opacity: usernameCheck.valid && createPwPolicy.valid ? 1 : 0.5,
                  }}
                >
                  Create Account &amp; Show Once
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Accounts Inventory Report Summary */}
      {accountsReport && (
        <div style={{ background: '#FFFFFF', borderRadius: 14, border: '1px solid #CBD5E1', padding: '12px 18px', display: 'flex', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between', gap: 12 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
            <strong style={{ fontSize: 13.5, color: '#0F172A' }}>📋 Accounts Report</strong>
            <StatusPill variant="neutral" label={`Total: ${accountsReport.total || 0}`} />
            <StatusPill
              variant={Number(accountsReport.pilot_count || 0) > 0 ? 'pilot' : 'ok'}
              label={`Pilot Accounts: ${accountsReport.pilot_count || 0}`}
            />
            <StatusPill
              variant="warn"
              label={`Default Names: ${accountsReport.bootstrap_default_name_count || 0}`}
            />
          </div>
          <div style={{ fontSize: 11.5, color: '#64748B' }}>
            Source: <code>{accountsReport.source || 'db'}</code> · All `PILOT-*` accounts must be removed before live exams (`pilot_count = 0`).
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
            {lockedOperators.map((op) => (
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
            {['ALL', 'COE', 'TEACHER', 'PRINT_OPERATOR', 'INSTITUTE_ADMIN'].map((r) => (
              <button
                key={r}
                type="button"
                onClick={() => setRoleFilter(r)}
                style={{
                  padding: '6px 12px',
                  fontSize: 11.5,
                  fontWeight: 800,
                  borderRadius: 4,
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
              {filteredUsers.map((u) => {
                const isSelf = u.username === String(currentUsername || '').toLowerCase();
                return (
                  <tr key={u.username} style={{ borderBottom: '1px solid #F1F5F9' }}>
                    <td style={{ padding: '10px' }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                        <span style={{ fontWeight: 800, color: '#0F172A' }}>@{u.username}</span>
                        {u.is_pilot && <StatusPill variant="pilot" label="PILOT" />}
                        {u.must_change_password && <StatusPill variant="warn" label="MUST ROTATE PW" />}
                      </div>
                      <div style={{ fontSize: 11.5, color: '#64748B' }}>{u.full_name}</div>
                    </td>
                    <td style={{ padding: '10px' }}>
                      <span style={{ fontSize: 10.5, fontWeight: 800, padding: '2px 8px', borderRadius: 6, background: '#EFF6FF', color: '#1D4ED8' }}>
                        {u.role}
                      </span>
                    </td>
                    <td style={{ padding: '10px', color: '#475569', fontWeight: 600 }}>{u.department_code || '—'}</td>
                    <td style={{ padding: '10px' }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                        {(() => {
                          const ver = u.token_version || 1;
                          if (!u.is_active) {
                            return <StatusPill variant="danger" label={`DISABLED · v${ver}`} />;
                          }
                          if (u.role === 'PRINT_OPERATOR') {
                            const st = String(u.station_status || 'NONE').toUpperCase();
                            if (st === 'ACTIVE') {
                              return <StatusPill variant="active" label={`STATION ACTIVE · v${ver}`} />;
                            }
                            if (st === 'PENDING_APPROVAL') {
                              return <StatusPill variant="pending" label={`AWAITING STATION APPROVAL · v${ver}`} />;
                            }
                            if (st === 'REVOKED' || st === 'REJECTED' || st === 'EXPIRED') {
                              return <StatusPill variant="warn" label={`STATION ${st} · v${ver}`} />;
                            }
                            return <StatusPill variant="pending" label={`PENDING STATION · v${ver}`} />;
                          }
                          return <StatusPill variant="active" label={`ACTIVE · v${ver}`} />;
                        })()}
                        {u.role === 'PRINT_OPERATOR' && Number(u.security_violations || 0) > 0 && (
                          <StatusPill variant="danger" label={`Strikes ${u.security_violations}/3`} />
                        )}
                      </div>
                      {u.is_active && u.role === 'PRINT_OPERATOR' && String(u.station_status || 'NONE').toUpperCase() !== 'ACTIVE' && (
                        <div style={{ fontSize: 10.5, color: '#92400E', marginTop: 3 }}>
                          {String(u.station_status || 'NONE').toUpperCase() === 'PENDING_APPROVAL'
                            ? 'Login enabled · Waiting for 2nd COE approval'
                            : 'Login enabled · Station key not yet approved'}
                        </div>
                      )}
                      {u.last_login && (
                        <div style={{ fontSize: 10.5, color: '#64748B', marginTop: 3 }}>Last login: {String(u.last_login).slice(0, 19).replace('T', ' ')}Z</div>
                      )}
                    </td>
                    <td style={{ padding: '10px' }}>
                      <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                        <button
                          type="button"
                          className="btn btn-ghost"
                          style={{ fontSize: 11, fontWeight: 700, border: '1px solid #CBD5E1', borderRadius: 6, padding: '4px 8px' }}
                          onClick={() => setEditUserModal({
                            username: u.username,
                            role: u.role,
                            full_name: u.full_name || '',
                            department_code: u.department_code || '',
                            is_active: Boolean(u.is_active),
                            access_valid_from: '',
                            access_valid_until: '',
                          })}
                        >
                          Edit
                        </button>
                        <button
                          type="button"
                          className="btn btn-ghost"
                          style={{ fontSize: 11, fontWeight: 700, color: '#1E40AF', border: '1px solid #BFDBFE', borderRadius: 6, padding: '4px 8px' }}
                          onClick={() => { setResetPwdValue(''); setResetPwdModal(u); }}
                        >
                          Reset PW
                        </button>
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
                            onClick={() => setConfirmDeactivate(u)}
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
                        {u.is_pilot && !isSelf && (
                          <button
                            type="button"
                            className="btn btn-ghost"
                            disabled={busyUser === u.username}
                            style={{ fontSize: 11, fontWeight: 800, color: '#991B1B', background: '#FEF2F2', border: '1px solid #FCA5A5', borderRadius: 6, padding: '4px 8px' }}
                            onClick={() => setConfirmDeletePilot(u)}
                          >
                            Delete Pilot
                          </button>
                        )}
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
