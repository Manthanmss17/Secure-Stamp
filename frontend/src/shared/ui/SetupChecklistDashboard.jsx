import React, { useCallback, useEffect, useState } from 'react';
import { api } from '../api';
import { normalizeThrownError } from '../api/errorMapper';
import { ApiErrorAlert, LoadingSkeleton, StatusPill } from './FeedbackUi';

export default function SetupChecklistDashboard({ serverOnline = true, onNavigateTab = null }) {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [errorObj, setErrorObj] = useState(null);

  const loadChecklist = useCallback(async () => {
    if (!serverOnline) return;
    setLoading(true);
    setErrorObj(null);
    try {
      const res = await api.getSetupChecklist();
      setData(res);
    } catch (err) {
      setErrorObj(normalizeThrownError(err));
    } finally {
      setLoading(false);
    }
  }, [serverOnline]);

  useEffect(() => {
    loadChecklist();
  }, [loadChecklist]);

  const steps = data?.steps || [];
  const progress = data?.progress || { completed: 0, total: steps.length || 9, percent: 0 };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <div style={{
        background: '#FFFFFF',
        border: '1px solid #E2E8F0',
        borderRadius: 16,
        padding: '18px 20px',
        display: 'flex',
        flexDirection: 'column',
        gap: 12,
      }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 10 }}>
          <div>
            <h3 style={{ margin: 0, fontSize: 16, fontWeight: 800, color: '#0F172A' }}>
              📋 Interactive Setup &amp; Dry-Run Checklist ({progress.completed}/{progress.total})
            </h3>
            <div style={{ fontSize: 12.5, color: '#64748B', marginTop: 2 }}>
              Live status across accounts, curriculum isolation, two-person station PKI, blind vault, blueprint, print job, and hash-chained audit verification.
            </div>
          </div>
          <button
            type="button"
            className="btn btn-ghost"
            onClick={loadChecklist}
            disabled={loading || !serverOnline}
            style={{ fontSize: 12, fontWeight: 700, padding: '6px 12px', border: '1px solid #CBD5E1', borderRadius: 8 }}
          >
            {loading ? '↻ Refreshing...' : '↻ Refresh Status'}
          </button>
        </div>

        <div style={{ width: '100%', height: 10, background: '#E2E8F0', borderRadius: 999, overflow: 'hidden' }}>
          <div
            style={{
              width: `${Math.max(4, progress.percent || 0)}%`,
              height: '100%',
              background: progress.completed === progress.total
                ? 'linear-gradient(90deg, #059669, #10B981)'
                : 'linear-gradient(90deg, #1D4ED8, #3B82F6)',
              transition: 'width 0.25s ease',
            }}
          />
        </div>
      </div>

      {errorObj && <ApiErrorAlert error={errorObj} onDismiss={() => setErrorObj(null)} />}

      {loading && !data ? (
        <LoadingSkeleton rows={4} />
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          {steps.map((step) => (
            <div
              key={step.id}
              style={{
                background: '#FFFFFF',
                border: `1.5px solid ${step.done ? '#A7F3D0' : '#CBD5E1'}`,
                borderRadius: 14,
                padding: '14px 18px',
                display: 'flex',
                flexDirection: 'column',
                gap: 8,
              }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 10 }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
                  <span style={{
                    width: 26,
                    height: 26,
                    borderRadius: '50%',
                    display: 'inline-flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    fontSize: 12,
                    fontWeight: 800,
                    background: step.done ? '#DCFCE7' : '#EFF6FF',
                    color: step.done ? '#166534' : '#1D4ED8',
                  }}>
                    {step.done ? '✓' : step.order}
                  </span>
                  <strong style={{ fontSize: 14.5, color: '#0F172A' }}>{step.title}</strong>
                  <StatusPill tone={step.done ? 'success' : 'neutral'} label={step.done ? 'COMPLETE' : 'PENDING'} />
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                  <span style={{ fontSize: 12, color: '#475569', fontWeight: 600 }}>{step.detail}</span>
                  {onNavigateTab && step.suggested_tab && (
                    <button
                      type="button"
                      className="btn btn-ghost"
                      onClick={() => onNavigateTab(step.suggested_tab)}
                      style={{ fontSize: 11.5, fontWeight: 700, padding: '4px 10px', borderRadius: 8, border: '1px solid #CBD5E1' }}
                    >
                      Open Screen →
                    </button>
                  )}
                </div>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 10, fontSize: 12 }}>
                <div style={{ background: '#F8FAFC', borderRadius: 8, padding: '8px 10px', border: '1px solid #E2E8F0' }}>
                  <strong style={{ color: '#0F172A' }}>What this does:</strong>{' '}
                  <span style={{ color: '#475569' }}>{step.what_this_does}</span>
                </div>
                <div style={{ background: '#F0FDF4', borderRadius: 8, padding: '8px 10px', border: '1px solid #BBF7D0' }}>
                  <strong style={{ color: '#065F46' }}>What you should see:</strong>{' '}
                  <span style={{ color: '#047857' }}>{step.what_you_see}</span>
                </div>
                <div style={{ background: '#FFFBEB', borderRadius: 8, padding: '8px 10px', border: '1px solid #FDE68A' }}>
                  <strong style={{ color: '#92400E' }}>What to try to break:</strong>{' '}
                  <span style={{ color: '#78350F' }}>{step.try_to_break}</span>
                </div>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
