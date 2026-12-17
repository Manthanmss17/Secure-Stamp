import React, { useEffect, useState } from 'react';
import { api } from '../api';

export default function PilotModeBanner({
  serverOnline = true,
  onOpenChecklist = null,
  onOpenAccountsReport = null,
}) {
  const [pilotMode, setPilotMode] = useState(null);

  useEffect(() => {
    if (!serverOnline) return undefined;
    let mounted = true;
    api.getSetupChecklist()
      .then((res) => {
        if (mounted && res?.pilot_mode) {
          setPilotMode(res.pilot_mode);
        }
      })
      .catch(() => {
        // Ignore if role/network unavailable
      });
    return () => {
      mounted = false;
    };
  }, [serverOnline]);

  if (!pilotMode?.active) return null;

  return (
    <div
      role="status"
      style={{
        background: 'linear-gradient(90deg, #FEF3C7 0%, #FFFBEB 100%)',
        border: '1.5px solid #F59E0B',
        borderRadius: 12,
        padding: '10px 16px',
        marginBottom: 12,
        display: 'flex',
        justifyContent: 'space-between',
        alignItems: 'center',
        flexWrap: 'wrap',
        gap: 10,
        color: '#78350F',
      }}
    >
      <div style={{ fontSize: 12.5, lineHeight: 1.45 }}>
        <strong>🧪 PILOT MODE ACTIVE ({pilotMode.pilot_count} pilot account{pilotMode.pilot_count === 1 ? '' : 's'} detected)</strong>{' '}
        — Use synthetic / dummy non-exam papers only. Live-exam verdict remains <strong>NO-GO</strong> until all pilot accounts and volumes are cleaned up.
      </div>
      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
        {onOpenChecklist && (
          <button
            type="button"
            className="btn btn-ghost"
            onClick={onOpenChecklist}
            style={{ fontSize: 11.5, fontWeight: 800, padding: '5px 10px', borderRadius: 8, border: '1px solid #D97706', color: '#92400E', background: '#FFFFFF' }}
          >
            📋 Setup Checklist
          </button>
        )}
        {onOpenAccountsReport && (
          <button
            type="button"
            className="btn btn-ghost"
            onClick={onOpenAccountsReport}
            style={{ fontSize: 11.5, fontWeight: 800, padding: '5px 10px', borderRadius: 8, border: '1px solid #D97706', color: '#92400E', background: '#FFFFFF' }}
          >
            👥 View Accounts Report →
          </button>
        )}
      </div>
    </div>
  );
}
