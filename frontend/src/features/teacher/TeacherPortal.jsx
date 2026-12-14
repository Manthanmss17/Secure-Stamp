import React from 'react';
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
      <div style={{ maxWidth: 1600, margin: '0 auto', padding: '16px 20px' }}>
        <Toaster
          position="top-right"
          toastOptions={{
            style: {
              background: '#FFFFFF',
              color: '#0F2547',
              border: '1px solid #CBD5E1',
              boxShadow: '0 10px 30px rgba(30, 64, 175, 0.12)',
              fontWeight: 600,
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
                  <div style={{ fontSize: 9.5, color: '#059669', fontWeight: 800, letterSpacing: '0.04em', textTransform: 'uppercase' }}>
                    ● Cryptographic Vault
                  </div>
                </div>
              </div>

              <div className="academic-user-card">
                <div className="academic-user-avatar">
                  {currentUser?.name?.split(' ').map(n => n[0]).join('').slice(0, 2) || 'SP'}
                </div>
                <div style={{ overflow: 'hidden' }}>
                  <div className="academic-user-name" title={currentUser.name}>
                    {currentUser.name}
                  </div>
                  <div className="academic-user-role">
                    🏛️ Faculty Setter · {currentUser.id}
                  </div>
                </div>
              </div>

              <nav className="academic-nav">
                <button
                  type="button"
                  className={`academic-nav-item ${teacherTab === 'setting' ? 'active' : ''}`}
                  onClick={() => setTeacherTab('setting')}
                >
                  <span className="academic-nav-icon">📊</span>
                  <span>Dashboard</span>
                </button>
                <button
                  type="button"
                  className={`academic-nav-item ${teacherTab === 'blueprint' ? 'active' : ''}`}
                  onClick={() => setTeacherTab('blueprint')}
                >
                  <span className="academic-nav-icon">📐</span>
                  <span>Exam Blueprint</span>
                </button>
                <button
                  type="button"
                  className={`academic-nav-item ${teacherTab === 'submissions' ? 'active' : ''}`}
                  onClick={() => setTeacherTab('submissions')}
                >
                  <span className="academic-nav-icon">📁</span>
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
              <span>🚪</span>
              <span>Logout</span>
            </button>
          </aside>

          {/* ── CENTER MAIN CONTENT ── */}
          <main className="academic-main">
            {/* Top Bar */}
            <div className="academic-topbar">
              <h1 className="academic-page-title">
                {teacherTab === 'setting' ? 'Dashboard' : teacherTab === 'blueprint' ? 'Exam Blueprint' : 'Vault Submissions'}
              </h1>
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
                      🎓 Faculty Paper Setter Portal
                    </span>
                    <span style={{ fontSize: 11.5, color: '#059669', fontWeight: 700, display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                      <span className="pulse-dot" style={{ background: '#10B981', width: 6, height: 6 }} /> Active Exam Cycle SH-2026
                    </span>
                  </div>

                  <h2 className="academic-hero-title">
                    Welcome back, {currentUser?.name || 'Prof. S. Patil'} 👋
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
                      <span>📝</span>
                      <span>Start Setting Questions</span>
                    </button>
                    <button
                      type="button"
                      style={{
                        padding: '10px 18px',
                        borderRadius: 12,
                        border: '1px solid #CBD5E1',
                        background: '#FFFFFF',
                        color: '#0F172A',
                        fontWeight: 700,
                        fontSize: 13,
                        cursor: 'pointer',
                        display: 'inline-flex',
                        alignItems: 'center',
                        gap: 6
                      }}
                      onClick={() => setTeacherTab('submissions')}
                    >
                      <span>📁</span>
                      <span>My Vaulted Submissions →</span>
                    </button>
                  </div>
                </div>

                <div className="academic-hero-dossier">
                  <div className="academic-dossier-header">
                    <div className="academic-dossier-title-wrap">
                      <div className="academic-dossier-icon">🛡️</div>
                      <div>
                        <div className="academic-dossier-title">Institutional Security Dossier</div>
                        <div style={{ fontSize: 10, color: '#64748B' }}>Confidential Paper Setter Enclave</div>
                      </div>
                    </div>
                    <span className="academic-dossier-badge">
                      <span className="pulse-dot" style={{ width: 6, height: 6, background: '#10B981' }} />
                      Enclave Active
                    </span>
                  </div>

                  <div className="academic-dossier-grid">
                    <div className="academic-dossier-item">
                      <div className="academic-dossier-item-header">
                        <span>🔒</span>
                        <span>Zero-Knowledge Vault</span>
                      </div>
                      <div className="academic-dossier-item-sub">
                        AES-256-GCM Ephemeral Isolation. Zero faculty-to-faculty disclosure.
                      </div>
                    </div>

                    <div className="academic-dossier-item">
                      <div className="academic-dossier-item-header">
                        <span>🧠</span>
                        <span>GLM-4V Multimodal OCR</span>
                      </div>
                      <div className="academic-dossier-item-sub">
                        Neural extraction for LaTeX formulas, diagrams & paper tables.
                      </div>
                    </div>

                    <div className="academic-dossier-item">
                      <div className="academic-dossier-item-header">
                        <span>🎯</span>
                        <span>OBE & Bloom's Engine</span>
                      </div>
                      <div className="academic-dossier-item-sub">
                        Automated L1–L6 cognitive levels & NBA Course Outcomes (CO1–CO6).
                      </div>
                    </div>

                    <div className="academic-dossier-item">
                      <div className="academic-dossier-item-header">
                        <span>🏛️</span>
                        <span>CoE Cryptographic Seal</span>
                      </div>
                      <div className="academic-dossier-item-sub">
                        Tamper-evident SHA-256 digest linked to university examination registry.
                      </div>
                    </div>
                  </div>

                  <div className="academic-dossier-footer">
                    <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                      <span style={{ fontWeight: 700, color: '#0F172A' }}>Clearance:</span>
                      <span style={{ color: '#0284C7', fontWeight: 600 }}>Level-1 Paper Setter</span>
                    </div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 4 }}>
                      <span style={{ fontSize: 10, color: '#94A3B8' }}>SESSION:</span>
                      <code style={{ fontSize: 9.5, background: '#E2E8F0', padding: '1px 5px', borderRadius: 4, fontFamily: 'monospace', color: '#0F172A' }}>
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
                    toast.success(`Questions vaulted! Now configure Blueprint pattern for ${subj || 'your exam'}.`, { duration: 4500, icon: '📐' });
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
      </div>
    );
}
