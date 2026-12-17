import React, { useState } from 'react';
import WatchtowerTab from './WatchtowerTab';
import PeopleAccessTab from './PeopleAccessTab';
import DepartmentsTab from './DepartmentsTab';
import AuditIntegrityTab from './AuditIntegrityTab';
import StationsForensicsTab from './StationsForensicsTab';
import PilotModeBanner from '../../shared/ui/PilotModeBanner';
import SetupChecklistDashboard from '../../shared/ui/SetupChecklistDashboard';

const ADMIN_TABS = [
  { id: 'watchtower', label: 'System Watchtower', icon: '🛡️' },
  { id: 'checklist', label: 'Setup Checklist', icon: '📋' },
  { id: 'people', label: 'People & Access Control', icon: '👥' },
  { id: 'departments', label: 'Departments & Subjects', icon: '🏛️' },
  { id: 'audit', label: 'Audit Trail & Integrity', icon: '📜' },
  { id: 'stations', label: 'Stations & Forensics', icon: '🖨️' },
];

export default function InstituteAdminLayout({ user, serverOnline, onLogout }) {
  const [activeTab, setActiveTab] = useState('watchtower');

  return (
    <div className="academic-shell">
      <aside className="academic-sidebar">
        <div>
          <div className="academic-brand">
            <div className="academic-brand-icon">🛡️</div>
            <div>
              <div className="academic-brand-text">SecureStamp</div>
              <div style={{ fontSize: 9.5, color: '#1D4ED8', fontWeight: 800, letterSpacing: '0.04em', textTransform: 'uppercase' }}>
                ● Institute Governance
              </div>
            </div>
          </div>

          <div className="academic-user-card">
            <div className="academic-user-avatar" style={{ background: '#DBEAFE', color: '#1E3A8A' }}>IA</div>
            <div style={{ overflow: 'hidden' }}>
              <div className="academic-user-name" title={user?.name}>{user?.name || 'Institute Admin'}</div>
              <div className="academic-user-role">🔐 @{user?.username} · Blind Oversight</div>
            </div>
          </div>

          <nav className="academic-nav">
            {ADMIN_TABS.map(tab => (
              <button
                key={tab.id}
                type="button"
                className={`academic-nav-item ${activeTab === tab.id ? 'active' : ''}`}
                onClick={() => setActiveTab(tab.id)}
              >
                <span className="academic-nav-icon">{tab.icon}</span>
                <span>{tab.label}</span>
              </button>
            ))}
          </nav>
        </div>

        <div style={{ paddingTop: 14, borderTop: '1px solid #E2E8F0', display: 'flex', flexDirection: 'column', gap: 10 }}>
          <div style={{ fontSize: 11, background: '#EFF6FF', border: '1px solid #BFDBFE', color: '#1E3A8A', borderRadius: 10, padding: '8px 10px', fontWeight: 700, lineHeight: 1.4 }}>
            🔒 Zero-Trust Invariant Active: Cryptographically blind to decrypted questions &amp; paper PDFs.
          </div>
          <button
            type="button"
            className="btn btn-ghost w-full"
            style={{ fontSize: 12, fontWeight: 800, color: '#DC2626', border: '1px solid #FECACA', borderRadius: 9, padding: '8px' }}
            onClick={onLogout}
          >
            🚪 Logout Institute Admin
          </button>
        </div>
      </aside>

      <main className="academic-main">
        <div className="academic-topbar">
          <h1 className="academic-page-title">
            {activeTab === 'watchtower' && 'Institute System Watchtower & Emergency Controls'}
            {activeTab === 'checklist' && 'Pilot & First-Run Setup Checklist'}
            {activeTab === 'people' && 'People, Separation of Duties & Exclusive Operator Reactivation'}
            {activeTab === 'departments' && 'Engineering Departments & Teacher Subject Scope'}
            {activeTab === 'audit' && 'Cryptographic Audit Trail & Compliance Export'}
            {activeTab === 'stations' && 'Print Station Fleet & Forensic Case Outcomes'}
          </h1>
          <div className="academic-topbar-right" style={{ gap: 8 }}>
            <span className={`badge ${serverOnline ? 'badge-online' : 'badge-offline'}`}>
              <span className="pulse-dot" />
              {serverOnline ? 'GOVERNANCE ONLINE' : 'OFFLINE'}
            </span>
          </div>
        </div>

        <div style={{ padding: '4px 0 24px' }}>
          <PilotModeBanner
            serverOnline={serverOnline}
            onOpenChecklist={() => setActiveTab('checklist')}
            onOpenAccountsReport={() => setActiveTab('people')}
          />
          {activeTab === 'watchtower' && <WatchtowerTab serverOnline={serverOnline} onNavigateTab={setActiveTab} />}
          {activeTab === 'checklist' && <SetupChecklistDashboard serverOnline={serverOnline} onNavigateTab={setActiveTab} />}
          {activeTab === 'people' && <PeopleAccessTab serverOnline={serverOnline} currentUsername={user?.username} />}
          {activeTab === 'departments' && <DepartmentsTab serverOnline={serverOnline} />}
          {activeTab === 'audit' && <AuditIntegrityTab serverOnline={serverOnline} />}
          {activeTab === 'stations' && <StationsForensicsTab serverOnline={serverOnline} />}
        </div>
      </main>
    </div>
  );
}
