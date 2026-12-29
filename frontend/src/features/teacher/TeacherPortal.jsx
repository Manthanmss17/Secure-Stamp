import React from 'react';
import {
  FileText,
  FolderLock,
  GraduationCap,
  Landmark,
  LayoutGrid,
  Lock,
  LogOut,
  ScanText,
  ShieldCheck,
  Target,
} from 'lucide-react';
import { Toaster, toast } from 'react-hot-toast';
import { ErrorBoundary } from '../../shared/ui/CommonUi';
import BlueprintTab from '../../shared/ui/BlueprintTab';
import IngestionTab from './IngestionTab';
import TeacherSubmissionsTab from './TeacherSubmissionsTab';

export default function TeacherPortal({
  currentUser,
  teacherTab,
  setTeacherTab,
  serverOnline,
  clock,
  handleLogout,
  addLog,
  refreshVault,
  controllerSubject,
  setControllerSubject,
  controllerDept,
  vaultStats,
  selectedMarks,
}) {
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
                  <div className="docket-mono" style={{ fontSize: 9.5, color: 'var(--rosette)', fontWeight: 500, letterSpacing: '0.06em', textTransform: 'uppercase' }}>
                    Faculty Docket · Vault
                  </div>
                </div>
              </div>

              <div className="academic-user-card">
                <div className="academic-user-avatar">
                  {currentUser?.name?.split(' ').map(n => n[0]).join('').slice(0, 2) || 'SP'}
                </div>
                <div style={{ overflow: 'hidden', minWidth: 0 }}>
                  <div className="academic-user-name" title={currentUser.name}>
                    {currentUser.name}
                  </div>
                  <div className="academic-user-role docket-mono">
                    SETTER · {currentUser.id}
                  </div>
                </div>
              </div>

              <nav className="academic-nav">
                <button
                  type="button"
                  className={`academic-nav-item ${teacherTab === 'setting' ? 'active' : ''}`}
                  onClick={() => setTeacherTab('setting')}
                >
                  <FileText size={18} strokeWidth={1.75} className="academic-nav-icon" aria-hidden="true" />
                  <span>Authoring Desk</span>
                </button>
                <button
                  type="button"
                  className={`academic-nav-item ${teacherTab === 'blueprint' ? 'active' : ''}`}
                  onClick={() => setTeacherTab('blueprint')}
                >
                  <LayoutGrid size={18} strokeWidth={1.75} className="academic-nav-icon" aria-hidden="true" />
                  <span>Exam Blueprint</span>
                </button>
                <button
                  type="button"
                  className={`academic-nav-item ${teacherTab === 'submissions' ? 'active' : ''}`}
                  onClick={() => setTeacherTab('submissions')}
                >
                  <FolderLock size={18} strokeWidth={1.75} className="academic-nav-icon" aria-hidden="true" />
                  <span>Vault Submissions</span>
                </button>
              </nav>
            </div>

            <button
              type="button"
              className="academic-logout-btn"
              onClick={handleLogout}
              title="Sign Out of Faculty Portal"
            >
              <LogOut size={16} strokeWidth={1.75} aria-hidden="true" />
              <span>Logout</span>
            </button>
          </aside>

          {/* ── CENTER MAIN CONTENT ── */}
          <main className="academic-main">
            {/* Top Bar */}
            <div className="academic-topbar">
              <div>
                <div className="docket-mono" style={{ fontSize: 10, color: 'var(--rosette)', textTransform: 'uppercase', letterSpacing: '0.08em', marginBottom: 2 }}>
                  Encrypted Compartment · {currentUser?.id}
                </div>
                <h1 className="academic-page-title">
                  {teacherTab === 'setting' ? 'Authoring Desk' : teacherTab === 'blueprint' ? 'Exam Blueprint' : 'Vault Submissions'}
                </h1>
              </div>
              <div className="academic-topbar-right">
                <span className={`badge ${serverOnline ? 'badge-online' : 'badge-offline'}`}>
                  <span className="pulse-dot" />
                  {serverOnline ? 'ONLINE' : 'OFFLINE'}
                </span>
                <span className="live-clock">{clock}</span>
              </div>
            </div>

            {/* Faculty Welcome & Paper Setting Hero Card */}
            {teacherTab === 'setting' && (
              <div className="academic-hero-card">
                <div className="academic-hero-left">
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 8, flexWrap: 'wrap' }}>
                    <span className="academic-hero-badge">
                      <GraduationCap size={14} strokeWidth={1.75} aria-hidden="true" />
                      <span>Faculty Paper Setter Portal</span>
                    </span>
                    <span className="docket-mono" style={{ fontSize: 11, color: 'var(--success)', fontWeight: 500, display: 'inline-flex', alignItems: 'center', gap: 5 }}>
                      <span className="pulse-dot" style={{ background: 'var(--success)', width: 6, height: 6 }} /> Active Exam Cycle SH-2026
                    </span>
                  </div>

                  <h2 className="academic-hero-title">
                    Welcome back, {currentUser?.name || 'Prof. S. Patil'}
                  </h2>
                  <p className="academic-hero-sub">
                    {currentUser?.dept || 'Department of Information Technology'} · {currentUser?.college || "Vasantdada Patil Pratishthan's College of Engineering and Visual Arts"}
                    <br />
                    Author, review, and encrypt examination papers for your assigned courses. All questions are encrypted in ephemeral memory with hardware-isolated keys before entering the university vault.
                  </p>
                  <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
                    <button
                      type="button"
                      className="academic-hero-btn"
                      onClick={() => {
                        const target = document.getElementById('faculty-authoring-anchor');
                        if (target) {
                          target.scrollIntoView({ behavior: 'smooth' });
                        } else {
                          const el = document.querySelector('input[type="file"]');
                          if (el) el.click?.();
                        }
                      }}
                    >
                      <FileText size={16} strokeWidth={1.75} aria-hidden="true" />
                      <span>Start Setting Questions</span>
                    </button>
                    <button
                      type="button"
                      className="btn btn-ghost"
                      onClick={() => setTeacherTab('submissions')}
                    >
                      <FolderLock size={16} strokeWidth={1.75} aria-hidden="true" />
                      <span>My Vaulted Submissions →</span>
                    </button>
                  </div>
                </div>

                <div className="academic-hero-dossier">
                  <div className="academic-dossier-header">
                    <div className="academic-dossier-title-wrap">
                      <div className="academic-dossier-icon">
                        <ShieldCheck size={18} strokeWidth={1.75} aria-hidden="true" />
                      </div>
                      <div>
                        <div className="academic-dossier-title">Institutional Security Dossier</div>
                        <div style={{ fontSize: 10.5, color: 'var(--muted)' }}>Confidential Paper Setter Enclave</div>
                      </div>
                    </div>
                    <span className="academic-dossier-badge">
                      <span className="pulse-dot" style={{ width: 6, height: 6, background: 'var(--success)' }} />
                      Enclave Active
                    </span>
                  </div>

                  <div className="academic-dossier-grid">
                    <div className="academic-dossier-item">
                      <div className="academic-dossier-item-header">
                        <Lock size={14} strokeWidth={1.75} aria-hidden="true" />
                        <span>Zero-Knowledge Vault</span>
                      </div>
                      <div className="academic-dossier-item-sub">
                        AES-256-GCM Ephemeral Isolation. Zero faculty-to-faculty disclosure.
                      </div>
                    </div>

                    <div className="academic-dossier-item">
                      <div className="academic-dossier-item-header">
                        <ScanText size={14} strokeWidth={1.75} aria-hidden="true" />
                        <span>GLM-4V Multimodal OCR</span>
                      </div>
                      <div className="academic-dossier-item-sub">
                        Neural extraction for LaTeX formulas, diagrams &amp; paper tables.
                      </div>
                    </div>

                    <div className="academic-dossier-item">
                      <div className="academic-dossier-item-header">
                        <Target size={14} strokeWidth={1.75} aria-hidden="true" />
                        <span>OBE &amp; Bloom's Engine</span>
                      </div>
                      <div className="academic-dossier-item-sub">
                        Automated L1–L6 cognitive levels &amp; NBA Course Outcomes (CO1–CO6).
                      </div>
                    </div>

                    <div className="academic-dossier-item">
                      <div className="academic-dossier-item-header">
                        <Landmark size={14} strokeWidth={1.75} aria-hidden="true" />
                        <span>CoE Cryptographic Seal</span>
                      </div>
                      <div className="academic-dossier-item-sub">
                        Tamper-evident SHA-256 digest linked to university examination registry.
                      </div>
                    </div>
                  </div>

                  <div className="academic-dossier-footer">
                    <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                      <span style={{ fontWeight: 700, color: 'var(--ink)' }}>Clearance:</span>
                      <span style={{ color: 'var(--rosette)', fontWeight: 700 }}>Level-1 Paper Setter</span>
                    </div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 4 }}>
                      <span style={{ fontSize: 10, color: 'var(--muted)' }}>SESSION:</span>
                      <code className="docket-mono" style={{ fontSize: 10, background: 'var(--paper)', padding: '1px 6px', borderRadius: 4, border: '1px solid var(--rule)', color: 'var(--ink)' }}>
                        SEC-{currentUser?.id || 'FAC26'}
                      </code>
                    </div>
                  </div>
                </div>
              </div>
            )}

            {/* Main Interactive Workspace Panel */}
            <ErrorBoundary>
              {teacherTab === 'setting' && (
                <IngestionTab
                  addLog={addLog}
                  refreshVault={refreshVault}
                  serverOnline={serverOnline}
                  teacherUser={currentUser}
                  controllerSubject={controllerSubject}
                  setControllerSubject={setControllerSubject}
                  controllerDept={controllerDept}
                  vaultStats={vaultStats}
                  onGoToBlueprint={() => setTeacherTab('blueprint')}
                  onVaultSuccess={(subj) => {
                    setTeacherTab('blueprint');
                    toast.success(`Questions vaulted! Now configure Blueprint pattern for ${subj || 'your exam'}.`, { duration: 4500 });
                  }}
                />
              )}
              {teacherTab === 'blueprint' && (
                <BlueprintTab
                  addLog={addLog}
                  serverOnline={serverOnline}
                  vaultStats={vaultStats}
                  controllerSubject={controllerSubject}
                  selectedMarks={selectedMarks}
                />
              )}
              {teacherTab === 'submissions' && (
                <TeacherSubmissionsTab
                  teacherUser={currentUser}
                  addLog={addLog}
                  refreshVault={refreshVault}
                  onGoToSetting={() => setTeacherTab('setting')}
                />
              )}
            </ErrorBoundary>
          </main>
        </div>
    );
}
