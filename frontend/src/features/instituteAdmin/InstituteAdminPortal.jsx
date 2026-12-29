import React from 'react';
import { Toaster } from 'react-hot-toast';
import { InstituteAdminLayoutLazy as InstituteAdminLayout } from '../lazyPortals';

export default function InstituteAdminPortal({ user, serverOnline, onLogout }) {
  return (
    <InstituteAdminLayout user={user} serverOnline={serverOnline} onLogout={onLogout} />
  );
}
