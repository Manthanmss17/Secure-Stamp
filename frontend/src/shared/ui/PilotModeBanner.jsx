import React, { useEffect, useState } from 'react';
import { FlaskConical, ListChecks, Users } from 'lucide-react';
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
        background: 'var(--warning-tint)',
        border: '1.5px solid var(--warning)',
        borderRadius: 6,
        padding: '10px 14px',
        marginBottom: 12,
        display: 'flex',
        justifyContent: 'space-between',
        alignItems: 'center',
        flexWrap: 'wrap',
        gap: 10,
        color: 'var(--warning)',
      }}
    >
      <div style={{ fontSize: 12.5, lineHeight: 1.45, display: 'inline-flex', alignItems: 'center', gap: 7, flexWrap: 'wrap' }}>
        <FlaskConical size={15} strokeWidth={1.75} aria-hidden="true" />
        <strong>PILOT MODE ACTIVE ({pilotMode.pilot_count} pilot account{pilotMode.pilot_count === 1 ? '' : 's'} detected)</strong>
        <span>— Use synthetic / dummy non-exam papers only. Live-exam verdict remains <strong>NO-GO</strong> until all pilot accounts and volumes are cleaned up.</span>
      </div>
      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
        {onOpenChecklist && (
          <button
            type="button"
            className="btn btn-ghost"
            onClick={onOpenChecklist}
            style={{ fontSize: 11.5, fontWeight: 700, padding: '5px 10px', borderRadius: 4, border: '1px solid var(--warning)', color: 'var(--warning)', background: '#FFFFFF' }}
          >
            <ListChecks size={13} strokeWidth={1.75} aria-hidden="true" />
            <span>Setup Checklist</span>
          </button>
        )}
        {onOpenAccountsReport && (
          <button
            type="button"
            className="btn btn-ghost"
            onClick={onOpenAccountsReport}
            style={{ fontSize: 11.5, fontWeight: 700, padding: '5px 10px', borderRadius: 4, border: '1px solid var(--warning)', color: 'var(--warning)', background: '#FFFFFF' }}
          >
            <Users size={13} strokeWidth={1.75} aria-hidden="true" />
            <span>View Accounts Report →</span>
          </button>
        )}
      </div>
    </div>
  );
}
