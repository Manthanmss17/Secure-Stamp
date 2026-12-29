import React, { useEffect } from 'react';
import { Toaster, toast } from 'react-hot-toast';
import { ErrorBoundary, Terminal } from '../../shared/ui/CommonUi';
import BlueprintTab from '../../shared/ui/BlueprintTab';
import { PrintOperatorsTabLazy as PrintOperatorsTab } from '../lazyPortals';
import DepartmentSubmissionsTab from './DepartmentSubmissionsTab';
import VaultTab from './VaultTab';
import EntropyTab from './EntropyTab';
import EdgeNodeTab from './EdgeNodeTab';
import QueuedPrintJobsTab from './QueuedPrintJobsTab';
import ForensicBacktrackingTab from './ForensicBacktrackingTab';
import StationsTab from './StationsTab';
import PilotModeBanner from '../../shared/ui/PilotModeBanner';
import SetupChecklistDashboard from '../../shared/ui/SetupChecklistDashboard';

export default function CoePortal({
  currentUser,
  activeTab,
  setActiveTab,
  serverOnline,
  cloudSync,
  clock,
  handleLogout,
  addLog,
  logs,
  setLogs,
  vaultStats,
  refreshVault,
  controllerDept,
  setControllerDept,
  controllerYear,
  setControllerYear,
  controllerSem,
  setControllerSem,
  controllerSubject,
  setControllerSubject,
  selectedMarks,
  setSelectedMarks,
  selectedDifficulty,
  setSelectedDifficulty,
  selectedCo,
  setSelectedCo,
  durationStr,
  setDurationStr,
  autoDurationEnabled,
  setAutoDurationEnabled,
  coeActivePattern,
  setCoeActivePattern,
  patternSyncTick,
  setPatternSyncTick,
  coeAdminPassword,
  setCoeAdminPassword,
  coeAssignedOperator,
  setCoeAssignedOperator,
  entropy,
  setEntropy,
}) {
  const unameLower = String(currentUser?.username || currentUser?.id || '').trim().toLowerCase();
  const isApproverOnly = unameLower.includes('approver') || String(currentUser?.role || '').toUpperCase() === 'STATION_APPROVER';

  const allAdminTabs = [
    { id: 'checklist',   label: 'Setup Checklist',         title: 'Setup Checklist',         icon: '📋' },
    { id: 'submissions', label: 'Department Submissions',    title: 'Department Submissions',    icon: '📁' },
    { id: 'blueprint',   label: 'Paper Pattern & Preview',   title: 'Paper Pattern & Preview',   icon: '📐' },
    { id: 'vault',       label: 'Blind Vault Registry',   title: 'Blind Vault Registry',   icon: '🔐' },
    { id: 'entropy',     label: 'Entropy & Server',       title: 'Entropy & Server',       icon: '🎲' },
    { id: 'stations',    label: 'Print Stations (PKI)',   title: 'Print Stations (PKI)',   icon: '🛡️' },
    { id: 'edge',        label: 'Edge Print Node',        title: 'Edge Print Node',        icon: '🖨️' },
    { id: 'operators',   label: 'Print Operators',        title: 'Print Operators',        icon: '👤' },
    { id: 'queue',       label: 'Queued Print Jobs',      title: 'Queued Print Jobs',      icon: '📋' },
    { id: 'forensics',   label: 'Backtracking Engine',    title: 'Backtracking Engine',    icon: '🔍' },
  ];
  const adminTabs = isApproverOnly
    ? allAdminTabs.filter(t => t.id === 'stations')
    : allAdminTabs;

  useEffect(() => {
    if (isApproverOnly && activeTab !== 'stations') {
      setActiveTab('stations');
    }
  }, [isApproverOnly, activeTab, setActiveTab]);

  const effectiveTab = isApproverOnly ? 'stations' : activeTab;
  return (
    <div className="app-wrapper academic-theme" style={{ minHeight: '100vh', background: '#F8FAFC', padding: '16px 20px', fontFamily: '"Inter", sans-serif' }}>
      <Toaster
        position="top-right"
        toastOptions={{
          style: {
            background: '#FFFFFF',
            color: '#0F2547',
            border: '1px solid #E2E8F0',
            boxShadow: '0 10px 25px -5px rgba(15, 37, 71, 0.08)',
            borderRadius: '12px',
            fontSize: '13px'
          },
          success: { iconTheme: { primary: '#059669', secondary: '#FFFFFF' } },
          error: { iconTheme: { primary: '#DC2626', secondary: '#FFFFFF' } },
        }}
      />

      <div className="academic-shell">
        {/* ── LEFT SIDEBAR (CRISP WHITE COLUMN) ── */}
        <aside className="academic-sidebar">
          <div>
            <div className="academic-brand">
              <div className="academic-brand-icon">🛡️</div>
              <div>
                <div className="academic-brand-text">SecureStamp</div>
                <div style={{ fontSize: 9.5, color: '#2563EB', fontWeight: 800, letterSpacing: '0.04em', textTransform: 'uppercase' }}>
                  ● Examination &amp; Evaluation Cell
                </div>
              </div>
            </div>

            <div className="academic-user-card" style={{ borderLeft: '3px solid #2563EB' }}>
              <div className="academic-user-avatar" style={{ background: 'linear-gradient(135deg, #1E40AF 0%, #3B82F6 100%)', color: '#FFF' }}>
                🏛️
              </div>
              <div style={{ overflow: 'hidden' }}>
                <div className="academic-user-name" title={currentUser.name}>
                  {currentUser.name}
                </div>
                <div className="academic-user-role" style={{ color: '#2563EB', display: 'flex', alignItems: 'center', gap: 4 }}>
                  <span>{isApproverOnly ? 'Station Approver' : 'Chief Controller'} · {currentUser.id}</span>
                </div>
              </div>
            </div>

            <nav className="academic-nav">
              {adminTabs.map(t => (
                <button
                  key={t.id}
                  type="button"
                  className={`academic-nav-item ${effectiveTab === t.id ? 'active' : ''}`}
                  onClick={() => setActiveTab(t.id)}
                >
                  <span className="academic-nav-icon">{t.icon}</span>
                  <span>{t.title}</span>
                </button>
              ))}
            </nav>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <div style={{ padding: '10px 12px', background: '#F8FAFC', borderRadius: '12px', border: '1px solid #E2E8F0', fontSize: 11, color: '#64748B' }}>
              <div style={{ fontWeight: 800, color: '#0F2547', marginBottom: 2 }}>
                🏛️ Institutional Authority
              </div>
              <div>Vasantdada Patil Pratishthan's College of Engineering and Visual Arts</div>
            </div>

            <button
              type="button"
              className="academic-logout-btn"
              onClick={handleLogout}
              title="Sign Out of COE Portal"
            >
              <span>🚪</span>
              <span>Logout</span>
            </button>
          </div>
        </aside>

        {/* ── CENTER MAIN CONTENT ── */}
        <main className="academic-main">
          {/* Top Bar */}
          <div className="academic-topbar">
            <h1 className="academic-page-title">
              {effectiveTab === 'checklist' && 'Exam & Pilot Setup Checklist'}
              {effectiveTab === 'submissions' && 'Department Submissions & Faculty Matrix'}
              {effectiveTab === 'blueprint' && 'Paper Pattern & Preview'}
              {effectiveTab === 'vault' && 'Cryptographic Blind Vault Registry'}
              {effectiveTab === 'entropy' && 'Physical Entropy & Noise Server'}
              {effectiveTab === 'stations' && 'Print Stations — Two-Person PKI Enrollment'}
              {effectiveTab === 'edge' && 'Edge Print Node — Exam Dispatch & Preset Preview'}
              {effectiveTab === 'operators' && 'Print Operators — Station Account Management'}
              {effectiveTab === 'queue' && 'Queued Exam Papers & Operator Assignments'}
              {effectiveTab === 'forensics' && 'Digital Document Fingerprinting & Forensic Backtracking Engine'}
            </h1>
            <div className="academic-topbar-right" style={{ gap: 8, flexWrap: 'wrap' }}>
              <span
                title={cloudSync.sync_error || 'Connected to Supabase Cloud'}
                style={{
                  padding: '4px 10px',
                  borderRadius: 999,
                  fontSize: 11.5,
                  fontWeight: 800,
                  background: cloudSync.storage_backend === 'supabase' ? '#ECFDF5' : '#FEF3C7',
                  color: cloudSync.storage_backend === 'supabase' ? '#047857' : '#92400E',
                  border: `1px solid ${cloudSync.storage_backend === 'supabase' ? '#6EE7B7' : '#F59E0B'}`,
                }}
              >
                {cloudSync.storage_backend === 'supabase'
                  ? '☁️ Synced to Supabase Cloud'
                  : '⚠️ Local Offline Mode — Not Shared Across PCs'}
              </span>
              <span className={`badge ${serverOnline ? 'badge-online' : 'badge-offline'}`}>
                <span className="pulse-dot" />
                {serverOnline ? 'ONLINE' : 'OFFLINE'}
              </span>
              <span className="live-clock">{clock}</span>
            </div>
          </div>

          {isApproverOnly ? (
            <ErrorBoundary>
              <div className="tab-panels">
                <StationsTab
                  currentUser={currentUser}
                  serverOnline={serverOnline}
                  addLog={addLog}
                />
              </div>
            </ErrorBoundary>
          ) : (
            <>
          {/* COE Hero & Institutional Authority Banner */}
          <div className="academic-hero-card">
            <div className="academic-hero-left">
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 8, flexWrap: 'wrap' }}>
                <span className="academic-hero-badge" style={{ background: '#EFF6FF', color: '#1D4ED8' }}>
                  🏛️ Controller of Examinations (COE) Console
                </span>
                <span style={{ fontSize: 11.5, color: '#059669', fontWeight: 700, display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                  <span className="pulse-dot" style={{ background: '#10B981', width: 6, height: 6 }} /> Active Exam Cycle SH-2026
                </span>
              </div>

              <h2 className="academic-hero-title">
                Welcome back, {currentUser?.name || 'Dr. Exam Controller'} 🏛️
              </h2>
              <p className="academic-hero-sub">
                Examination &amp; Evaluation Cell · Vasantdada Patil Pratishthan's College of Engineering and Visual Arts
                <br />
                Supervise department submissions, configure master blueprints, verify physical entropy seeds, and authorize hardware-isolated thermal print jobs.
              </p>

              <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
                <button
                  type="button"
                  className="academic-hero-btn"
                  onClick={() => setActiveTab('edge')}
                >
                  <span>🖨️</span>
                  <span>Edge Print Authorizations</span>
                </button>
                <button
                  type="button"
                  style={{
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: 8,
                    padding: '10px 18px',
                    background: '#FFFFFF',
                    color: '#1E293B',
                    borderRadius: '12px',
                    border: '1px solid #CBD5E1',
                    fontSize: '13px',
                    fontWeight: 700,
                    cursor: 'pointer',
                    boxShadow: '0 2px 6px rgba(0,0,0,0.03)'
                  }}
                  onClick={() => setActiveTab('blueprint')}
                >
                  <span>📐</span>
                  <span>Paper Pattern &amp; Preview</span>
                </button>
                <button
                  type="button"
                  style={{
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: 8,
                    padding: '10px 18px',
                    background: '#FFFFFF',
                    color: '#1E293B',
                    borderRadius: '12px',
                    border: '1px solid #CBD5E1',
                    fontSize: '13px',
                    fontWeight: 700,
                    cursor: 'pointer',
                    boxShadow: '0 2px 6px rgba(0,0,0,0.03)'
                  }}
                  onClick={() => setActiveTab('submissions')}
                >
                  <span>📁</span>
                  <span>Department Matrix</span>
                </button>
              </div>
            </div>

            {/* Right Dossier / Status Pill */}
            <div className="academic-hero-dossier">
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', borderBottom: '1px solid #E2E8F0', paddingBottom: 8 }}>
                <span style={{ fontSize: 12, fontWeight: 800, color: '#0F2547' }}>
                  🛡️ Institutional Authority &amp; Cloud Vault
                </span>
                <span style={{ fontSize: 11, color: '#059669', fontWeight: 700, display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                  <span className="pulse-dot" style={{ background: '#10B981', width: 6, height: 6 }} /> Active Status
                </span>
              </div>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 8, fontSize: 11.5 }}>
                <div style={{ background: '#FFFFFF', padding: '8px 10px', borderRadius: '10px', border: '1px solid #E2E8F0' }}>
                  <div style={{ color: '#64748B', fontSize: 10 }}>Cloud Vault</div>
                  <div style={{ fontWeight: 800, color: '#0F2547' }}>Supabase PostgreSQL</div>
                </div>
                <div style={{ background: '#FFFFFF', padding: '8px 10px', borderRadius: '10px', border: '1px solid #E2E8F0' }}>
                  <div style={{ color: '#64748B', fontSize: 10 }}>Quantum Shield</div>
                  <div style={{ fontWeight: 800, color: '#0F2547' }}>ML-KEM-768 + AES</div>
                </div>
                <div style={{ background: '#FFFFFF', padding: '8px 10px', borderRadius: '10px', border: '1px solid #E2E8F0' }}>
                  <div style={{ color: '#64748B', fontSize: 10 }}>Blind Server</div>
                  <div style={{ fontWeight: 800, color: '#059669' }}>Zero Plaintext</div>
                </div>
                <div style={{ background: '#FFFFFF', padding: '8px 10px', borderRadius: '10px', border: '1px solid #E2E8F0' }}>
                  <div style={{ color: '#64748B', fontSize: 10 }}>Exam Authority</div>
                  <div style={{ fontWeight: 800, color: '#0F2547' }}>VPPCOE COE-CHIEF</div>
                </div>
              </div>
            </div>
          </div>

          {/* COE Global Activity Metrics Bar */}
          <div className="academic-activity-bar" style={{ marginTop: 0, marginBottom: 6 }}>
            <div className="academic-activity-item">
              <div className="academic-activity-icon-box green">
                <span>📝</span>
              </div>
              <div>
                <div className="academic-activity-label">Vault Questions</div>
                <div className="academic-activity-val">{vaultStats?.total || '0'}</div>
              </div>
            </div>
            <div className="academic-activity-item">
              <div className="academic-activity-icon-box purple">
                <span>💻</span>
              </div>
              <div>
                <div className="academic-activity-label">Active Subjects</div>
                <div className="academic-activity-val">{vaultStats?.subjects?.length || 0}</div>
              </div>
            </div>
            <div className="academic-activity-item">
              <div className="academic-activity-icon-box amber">
                <span>📑</span>
              </div>
              <div>
                <div className="academic-activity-label">Department Submissions</div>
                <div className="academic-activity-val">Active Faculty Pool</div>
              </div>
            </div>
            <div className="academic-activity-item">
              <div className="academic-activity-icon-box blue">
                <span>☁️</span>
              </div>
              <div>
                <div className="academic-activity-label">Supabase Cloud Vault</div>
                <div className="academic-activity-val">Live Synchronized</div>
              </div>
            </div>
            <div className="academic-activity-item">
              <div className="academic-activity-icon-box rose">
                <span>🛡️</span>
              </div>
              <div>
                <div className="academic-activity-label">Security Proof</div>
                <div className="academic-activity-val">100% AES-256</div>
              </div>
            </div>
          </div>

          {/* ── TAB PANELS ── */}
          <PilotModeBanner
            serverOnline={serverOnline}
            onOpenChecklist={() => setActiveTab('checklist')}
          />
          <ErrorBoundary>
            <div className="tab-panels">
              {activeTab === 'checklist' && (
                <SetupChecklistDashboard
                  serverOnline={serverOnline}
                  onNavigateTab={(tabId) => setActiveTab(tabId === 'departments' || tabId === 'audit' ? 'submissions' : tabId)}
                />
              )}
              {activeTab === 'submissions' && (
                <DepartmentSubmissionsTab
                  addLog={addLog}
                  onSelectSubmission={(sub) => {
                    if (sub.department && setControllerDept) setControllerDept(sub.department);
                    if (sub.class_year && setControllerYear) setControllerYear(sub.class_year);
                    if (sub.semester && setControllerSem) setControllerSem(sub.semester);
                    if (sub.subject && setControllerSubject) setControllerSubject(sub.subject);
                    setActiveTab('edge');
                    toast.success(`Loaded ${sub.subject} (${sub.author_name}) into Exam Preparation Suite!`, { icon: '⚡' });
                  }}
                />
              )}
              {activeTab === 'blueprint' && (
                <BlueprintTab
                  addLog={addLog}
                  serverOnline={serverOnline}
                  vaultStats={vaultStats}
                  controllerSubject={controllerSubject}
                  selectedMarks={selectedMarks}
                  sharedPattern={coeActivePattern}
                  onSharedPatternChange={setCoeActivePattern}
                  onPatternSaved={(savedBp) => {
                    if (savedBp) setCoeActivePattern(savedBp);
                    setPatternSyncTick(t => t + 1);
                  }}
                />
              )}
              {activeTab === 'vault' && (
                <VaultTab
                  vaultStats={vaultStats}
                  refreshVault={refreshVault}
                  addLog={addLog}
                  controllerDept={controllerDept}
                  setControllerDept={setControllerDept}
                  controllerYear={controllerYear}
                  setControllerYear={setControllerYear}
                  controllerSem={controllerSem}
                  setControllerSem={setControllerSem}
                  controllerSubject={controllerSubject}
                  setControllerSubject={setControllerSubject}
                  onGoToEdge={() => setActiveTab('edge')}
                />
              )}
              {activeTab === 'entropy' && (
                <EntropyTab
                  addLog={addLog}
                  entropy={entropy}
                  setEntropy={setEntropy}
                  serverOnline={serverOnline}
                  vaultStats={vaultStats}
                  controllerDept={controllerDept}
                  setControllerDept={setControllerDept}
                  controllerYear={controllerYear}
                  setControllerYear={setControllerYear}
                  controllerSem={controllerSem}
                  setControllerSem={setControllerSem}
                  controllerSubject={controllerSubject}
                  setControllerSubject={setControllerSubject}
                  selectedMarks={selectedMarks}
                  setSelectedMarks={setSelectedMarks}
                  selectedDifficulty={selectedDifficulty}
                  setSelectedDifficulty={setSelectedDifficulty}
                  selectedCo={selectedCo}
                  setSelectedCo={setSelectedCo}
                  durationStr={durationStr}
                  setDurationStr={setDurationStr}
                  autoDurationEnabled={autoDurationEnabled}
                  setAutoDurationEnabled={setAutoDurationEnabled}
                  onGoToEdge={() => setActiveTab('edge')}
                />
              )}
              {activeTab === 'stations' && (
                <StationsTab
                  currentUser={currentUser}
                  serverOnline={serverOnline}
                  addLog={addLog}
                />
              )}
              {activeTab === 'edge' && (
                <EdgeNodeTab
                  addLog={addLog}
                  serverOnline={serverOnline}
                  vaultStats={vaultStats}
                  controllerSubject={controllerSubject}
                  currentUser={currentUser}
                  adminPassword={coeAdminPassword}
                  onAdminPasswordChange={setCoeAdminPassword}
                  assignedOperator={coeAssignedOperator}
                  onAssignedOperatorChange={setCoeAssignedOperator}
                  onOpenPatternTab={() => setActiveTab('blueprint')}
                  onOpenOperatorsTab={() => setActiveTab('operators')}
                  sharedPattern={coeActivePattern}
                  onSharedPatternChange={setCoeActivePattern}
                  patternSyncTick={patternSyncTick}
                />
              )}
              {activeTab === 'operators' && (
                <PrintOperatorsTab
                  serverOnline={serverOnline}
                  addLog={addLog}
                  adminPassword={coeAdminPassword}
                  onAdminPasswordChange={setCoeAdminPassword}
                  selectedOperator={coeAssignedOperator}
                  onAssignOperatorToEdge={(username) => {
                    setCoeAssignedOperator(username);
                    setActiveTab('edge');
                  }}
                />
              )}
              {activeTab === 'queue' && (
                <QueuedPrintJobsTab
                  serverOnline={serverOnline}
                  addLog={addLog}
                  onGoToEdge={() => setActiveTab('edge')}
                />
              )}
              {activeTab === 'forensics' && (
                <ForensicBacktrackingTab
                  serverOnline={serverOnline}
                  addLog={addLog}
                  currentUser={currentUser}
                />
              )}
            </div>
          </ErrorBoundary>

          {/* ── TERMINAL ── */}
          <Terminal logs={logs} onClear={() => setLogs([])} />
            </>
          )}
        </main>
      </div>
    </div>
  );
}
