import React, { useEffect } from 'react';
import {
  Activity,
  BookOpen,
  ClipboardList,
  Database,
  FileText,
  FolderLock,
  Landmark,
  LayoutGrid,
  ListChecks,
  Lock,
  LogOut,
  Printer,
  SearchCheck,
  ShieldCheck,
  Users,
} from 'lucide-react';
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
    { id: 'checklist',   label: 'Setup Checklist',        title: 'Setup Checklist',        Icon: ListChecks },
    { id: 'submissions', label: 'Department Submissions', title: 'Department Submissions', Icon: FolderLock },
    { id: 'blueprint',   label: 'Paper Pattern & Preview',title: 'Paper Pattern & Preview',Icon: LayoutGrid },
    { id: 'vault',       label: 'Blind Vault Registry',   title: 'Blind Vault Registry',   Icon: Lock },
    { id: 'entropy',     label: 'Entropy & Server',       title: 'Entropy & Server',       Icon: Activity },
    { id: 'stations',    label: 'Print Stations (PKI)',   title: 'Print Stations (PKI)',   Icon: ShieldCheck },
    { id: 'edge',        label: 'Edge Print Node',        title: 'Edge Print Node',        Icon: Printer },
    { id: 'operators',   label: 'Print Operators',        title: 'Print Operators',        Icon: Users },
    { id: 'queue',       label: 'Queued Print Jobs',      title: 'Queued Print Jobs',      Icon: ClipboardList },
    { id: 'forensics',   label: 'Backtracking Engine',    title: 'Backtracking Engine',    Icon: SearchCheck },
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
    <div className="academic-shell">
      <Toaster
        position="bottom-right"
        toastOptions={{
          style: {
            background: '#FFFFFF',
            color: '#172554',
            border: '1px solid #172554',
            boxShadow: '4px 4px 0 #172554',
            borderRadius: '4px',
            fontFamily: 'var(--font-sans)',
            fontWeight: 600,
            fontSize: '13px',
          },
          success: { iconTheme: { primary: '#166534', secondary: '#FFFFFF' } },
          error: { iconTheme: { primary: '#A8201A', secondary: '#FFFFFF' } },
        }}
      />

        {/* ── LEFT SIDEBAR (CUSTODY DOCKET) ── */}
        <aside className="academic-sidebar">
          <div>
            <div className="academic-brand">
              <div className="academic-brand-icon">
                <ShieldCheck size={20} strokeWidth={1.75} aria-hidden="true" />
              </div>
              <div style={{ minWidth: 0 }}>
                <div className="academic-brand-text">SecureStamp</div>
                <div className="docket-mono" style={{ fontSize: 9, color: 'var(--rosette)', fontWeight: 500, letterSpacing: '0.05em', textTransform: 'uppercase' }}>
                  Examination &amp; Evaluation Cell
                </div>
              </div>
            </div>

            <div className="academic-user-card" style={{ borderLeft: '3px solid var(--ink)' }}>
              <div className="academic-user-avatar" style={{ background: 'var(--ink)', color: '#FFFFFF' }}>
                <Landmark size={16} strokeWidth={1.75} aria-hidden="true" />
              </div>
              <div style={{ overflow: 'hidden', minWidth: 0 }}>
                <div className="academic-user-name" title={currentUser.name}>
                  {currentUser.name}
                </div>
                <div className="academic-user-role docket-mono">
                  {isApproverOnly ? 'APPROVER' : 'COE'} · {currentUser.id}
                </div>
              </div>
            </div>

            <nav className="academic-nav" style={{ gap: 2 }}>
              {adminTabs.map(t => {
                const TabIcon = t.Icon;
                return (
                  <button
                    key={t.id}
                    type="button"
                    className={`academic-nav-item ${effectiveTab === t.id ? 'active' : ''}`}
                    style={{ minHeight: 35, padding: '6px 10px', fontSize: 12.5 }}
                    onClick={() => setActiveTab(t.id)}
                  >
                    <TabIcon size={16} strokeWidth={1.75} className="academic-nav-icon" aria-hidden="true" />
                    <span>{t.title}</span>
                  </button>
                );
              })}
            </nav>
          </div>

          <button
            type="button"
            className="academic-logout-btn"
            onClick={handleLogout}
            title="Sign Out of COE Portal"
          >
            <LogOut size={16} strokeWidth={1.75} aria-hidden="true" />
            <span>Logout</span>
          </button>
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
                className="docket-mono"
                title={cloudSync.sync_error || 'Connected to Supabase Cloud'}
                style={{
                  padding: '4px 10px',
                  borderRadius: 4,
                  fontSize: 11,
                  fontWeight: 500,
                  background: cloudSync.storage_backend === 'supabase' ? 'var(--success-tint)' : 'var(--warning-tint)',
                  color: cloudSync.storage_backend === 'supabase' ? 'var(--success)' : 'var(--warning)',
                  border: `1px solid ${cloudSync.storage_backend === 'supabase' ? 'var(--success)' : 'var(--warning)'}`,
                }}
              >
                {cloudSync.storage_backend === 'supabase'
                  ? 'Synced to Supabase Cloud'
                  : 'Local Offline Mode'}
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
                <span className="academic-hero-badge">
                  <Landmark size={14} strokeWidth={1.75} aria-hidden="true" />
                  <span>Controller of Examinations (COE) Console</span>
                </span>
                <span className="docket-mono" style={{ fontSize: 11, color: 'var(--success)', fontWeight: 500, display: 'inline-flex', alignItems: 'center', gap: 5 }}>
                  <span className="pulse-dot" style={{ background: 'var(--success)', width: 6, height: 6 }} /> Active Exam Cycle SH-2026
                </span>
              </div>

              <h2 className="academic-hero-title">
                Welcome back, {currentUser?.name || 'Dr. Exam Controller'}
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
                  <Printer size={16} strokeWidth={1.75} aria-hidden="true" />
                  <span>Edge Print Authorizations</span>
                </button>
                <button
                  type="button"
                  className="btn btn-ghost"
                  onClick={() => setActiveTab('blueprint')}
                >
                  <LayoutGrid size={16} strokeWidth={1.75} aria-hidden="true" />
                  <span>Paper Pattern &amp; Preview</span>
                </button>
                <button
                  type="button"
                  className="btn btn-ghost"
                  onClick={() => setActiveTab('submissions')}
                >
                  <FolderLock size={16} strokeWidth={1.75} aria-hidden="true" />
                  <span>Department Matrix</span>
                </button>
              </div>
            </div>

            {/* Right Dossier / Status Pill */}
            <div className="academic-hero-dossier">
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', borderBottom: '1px solid var(--rule)', paddingBottom: 8 }}>
                <span style={{ fontSize: 12, fontWeight: 700, color: 'var(--ink)', display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                  <ShieldCheck size={15} strokeWidth={1.75} aria-hidden="true" />
                  <span>Institutional Authority &amp; Cloud Vault</span>
                </span>
                <span className="docket-mono" style={{ fontSize: 10.5, color: 'var(--success)', fontWeight: 500, display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                  <span className="pulse-dot" style={{ background: 'var(--success)', width: 6, height: 6 }} /> Active
                </span>
              </div>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 8, fontSize: 11.5 }}>
                <div style={{ background: '#FFFFFF', padding: '8px 10px', borderRadius: 4, border: '1px solid var(--rule)' }}>
                  <div style={{ color: 'var(--muted)', fontSize: 10 }}>Cloud Vault</div>
                  <div style={{ fontWeight: 700, color: 'var(--ink)' }}>Supabase PostgreSQL</div>
                </div>
                <div style={{ background: '#FFFFFF', padding: '8px 10px', borderRadius: 4, border: '1px solid var(--rule)' }}>
                  <div style={{ color: 'var(--muted)', fontSize: 10 }}>Quantum Shield</div>
                  <div className="docket-mono" style={{ fontWeight: 500, color: 'var(--ink)', fontSize: 11 }}>ML-KEM-768 + AES</div>
                </div>
                <div style={{ background: '#FFFFFF', padding: '8px 10px', borderRadius: 4, border: '1px solid var(--rule)' }}>
                  <div style={{ color: 'var(--muted)', fontSize: 10 }}>Blind Server</div>
                  <div style={{ fontWeight: 700, color: 'var(--success)' }}>Zero Plaintext</div>
                </div>
                <div style={{ background: '#FFFFFF', padding: '8px 10px', borderRadius: 4, border: '1px solid var(--rule)' }}>
                  <div style={{ color: 'var(--muted)', fontSize: 10 }}>Exam Authority</div>
                  <div className="docket-mono" style={{ fontWeight: 500, color: 'var(--ink)', fontSize: 11 }}>VPPCOE COE-CHIEF</div>
                </div>
              </div>
            </div>
          </div>

          {/* COE Global Activity Metrics Bar */}
          <div className="academic-activity-bar" style={{ marginTop: 0, marginBottom: 4 }}>
            <div className="academic-activity-item">
              <div className="academic-activity-icon-box green">
                <FileText size={18} strokeWidth={1.75} aria-hidden="true" />
              </div>
              <div>
                <div className="academic-activity-label">Vault Questions</div>
                <div className="academic-activity-val">{vaultStats?.total || '0'}</div>
              </div>
            </div>
            <div className="academic-activity-item">
              <div className="academic-activity-icon-box purple">
                <BookOpen size={18} strokeWidth={1.75} aria-hidden="true" />
              </div>
              <div>
                <div className="academic-activity-label">Active Subjects</div>
                <div className="academic-activity-val">{vaultStats?.subjects?.length || 0}</div>
              </div>
            </div>
            <div className="academic-activity-item">
              <div className="academic-activity-icon-box amber">
                <FolderLock size={18} strokeWidth={1.75} aria-hidden="true" />
              </div>
              <div>
                <div className="academic-activity-label">Department Submissions</div>
                <div className="academic-activity-val">Active Faculty Pool</div>
              </div>
            </div>
            <div className="academic-activity-item">
              <div className="academic-activity-icon-box blue">
                <Database size={18} strokeWidth={1.75} aria-hidden="true" />
              </div>
              <div>
                <div className="academic-activity-label">Supabase Cloud Vault</div>
                <div className="academic-activity-val">Live Synchronized</div>
              </div>
            </div>
            <div className="academic-activity-item">
              <div className="academic-activity-icon-box rose">
                <ShieldCheck size={18} strokeWidth={1.75} aria-hidden="true" />
              </div>
              <div>
                <div className="academic-activity-label">Security Proof</div>
                <div className="academic-activity-val docket-mono">100% AES-256</div>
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
  );
}
