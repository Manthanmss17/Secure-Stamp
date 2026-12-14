import React from 'react';
import { Toaster } from 'react-hot-toast';
import { InstituteAdminLayoutLazy as InstituteAdminLayout } from '../lazyPortals';

export default function InstituteAdminPortal({ user, serverOnline, onLogout }) {
  return (
    <div style={{ maxWidth: 1600, margin: '0 auto', padding: '16px 20px' }}>
      <Toaster
        position="top-right"
        toastOptions={{
          style: { background: '#FFFFFF', color: '#0F172A', border: '1px solid #CBD5E1', fontWeight: 600, fontSize: '13px' },
          success: { iconTheme: { primary: '#059669', secondary: '#FFFFFF' } },
          error: { iconTheme: { primary: '#DC2626', secondary: '#FFFFFF' } },
        }}
      />
      <InstituteAdminLayout user={user} serverOnline={serverOnline} onLogout={onLogout} />
    </div>
  );
}
