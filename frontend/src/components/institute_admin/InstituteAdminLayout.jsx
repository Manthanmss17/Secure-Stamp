import React, { useState } from 'react';
import {
  Building2,
  ListChecks,
  Lock,
  LogOut,
  Printer,
  ScrollText,
  ShieldCheck,
  Users,
} from 'lucide-react';
import WatchtowerTab from './WatchtowerTab';
import PeopleAccessTab from './PeopleAccessTab';
import DepartmentsTab from './DepartmentsTab';
import AuditIntegrityTab from './AuditIntegrityTab';
import StationsForensicsTab from './StationsForensicsTab';
import PilotModeBanner from '../../shared/ui/PilotModeBanner';
import SetupChecklistDashboard from '../../shared/ui/SetupChecklistDashboard';

const ADMIN_TABS = [
  { id: 'watchtower', label: 'System Watchtower', Icon: ShieldCheck },
  { id: 'checklist', label: 'Setup Checklist', Icon: ListChecks },
  { id: 'people', label: 'People & Access Control', Icon: Users },
  { id: 'departments', label: 'Departments & Subjects', Icon: Building2 },
  { id: 'audit', label: 'Audit Trail & Integrity', Icon: ScrollText },
  { id: 'stations', label: 'Stations & Forensics', Icon: Printer },
];

export default function InstituteAdminLayout({ user, serverOnline, onLogout }) {
  const [activeTab, setActiveTab] = useState('watchtower');

  return (
    <div className="academic-shell">
      <aside className="academic-sidebar">
        <div>
          <div className="academic-brand">
            <div className="academic-brand-icon">
              <ShieldCheck size={20} strokeWidth={1.75} aria-hidden="true" />
            </div>
            <div style={{ minWidth: 0 }}>
              <div className="academic-brand-text">SecureStamp</div>
              <div className="docket-mono" style={{ fontSize: 9.5, color: 'var(--rosette)', fontWeight: 500, letterSpacing: '0.05em', textTransform: 'uppercase' }}>
                Institute Governance
              </div>
            </div>
          </div>

          <div className="academic-user-card">
            <div className="academic-user-avatar" style={{ background: 'var(--ink)', color: '#FFFFFF' }}>IA</div>
            <div style={{ overflow: 'hidden', minWidth: 0 }}>
              <div className="academic-user-name" title={user?.name}>{user?.name || 'Institute Admin'}</div>
              <div className="academic-user-role docket-mono">@{user?.username} · Blind</div>
            </div>
          </div>

          <nav className="academic-nav">
            {ADMIN_TABS.map(tab => {
              const TabIcon = tab.Icon;
              return (
                <button
                  key={tab.id}
                  type="button"
                  className={`academic-nav-item ${activeTab === tab.id ? 'active' : ''}`}
                  onClick={() => setActiveTab(tab.id)}
                >
                  <TabIcon size={17} strokeWidth={1.75} className="academic-nav-icon" aria-hidden="true" />
                  <span>{tab.label}</span>
                </button>
              );
            })}
          </nav>
        </div>

        <div style={{ paddingTop: 12, borderTop: '1px solid var(--rule)', display: 'flex', flexDirection: 'column', gap: 10 }}>
          <div style={{ fontSize: 11, background: 'var(--paper-elevated)', border: '1px solid var(--rule)', color: 'var(--ink)', borderRadius: 4, padding: '8px 10px', fontWeight: 600, lineHeight: 1.4, display: 'flex', alignItems: 'flex-start', gap: 6 }}>
            <Lock size={14} strokeWidth={1.75} style={{ flexShrink: 0, marginTop: 2, color: 'var(--rosette)' }} aria-hidden="true" />
            <span>Zero-Trust Invariant: Cryptographically blind to questions &amp; paper PDFs.</span>
          </div>
          <button
            type="button"
            className="btn btn-ghost w-full"
            style={{ fontSize: 12, fontWeight: 700, color: 'var(--stamp)', background: 'var(--stamp-tint)', border: '1px solid var(--stamp)', borderRadius: 4, padding: '8px', justifyContent: 'center' }}
            onClick={onLogout}
          >
            <LogOut size={15} strokeWidth={1.75} aria-hidden="true" />
            <span>Logout Institute Admin</span>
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
