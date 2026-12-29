import React, { useCallback, useEffect, useState } from 'react';
import { Check, ListChecks, RefreshCw } from 'lucide-react';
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
        border: '1px solid var(--rule)',
        borderRadius: 6,
        padding: '16px 20px',
        display: 'flex',
        flexDirection: 'column',
        gap: 12,
      }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 10 }}>
          <div>
            <h3 style={{ margin: 0, fontSize: 16, fontWeight: 700, fontFamily: 'var(--font-display)', color: 'var(--ink)', display: 'inline-flex', alignItems: 'center', gap: 7 }}>
              <ListChecks size={17} strokeWidth={1.75} aria-hidden="true" />
              <span>Interactive Setup &amp; Dry-Run Checklist ({progress.completed}/{progress.total})</span>
            </h3>
            <div style={{ fontSize: 12.5, color: 'var(--muted)', marginTop: 2 }}>
              Live status across accounts, curriculum isolation, two-person station PKI, blind vault, blueprint, print job, and hash-chained audit verification.
            </div>
          </div>
          <button
            type="button"
            className="btn btn-ghost"
            onClick={loadChecklist}
            disabled={loading || !serverOnline}
            style={{ fontSize: 12, fontWeight: 700, padding: '6px 12px', border: '1px solid var(--field-border)', borderRadius: 4 }}
          >
            <RefreshCw size={13} strokeWidth={1.75} className={loading ? 'animate-spin' : ''} aria-hidden="true" />
            <span>{loading ? 'Refreshing...' : 'Refresh Status'}</span>
          </button>
        </div>

        <div style={{ width: '100%', height: 8, background: 'var(--paper-elevated)', border: '1px solid var(--rule)', borderRadius: 4, overflow: 'hidden' }}>
          <div
            style={{
              width: `${Math.max(4, progress.percent || 0)}%`,
              height: '100%',
              background: progress.completed === progress.total ? 'var(--success)' : 'var(--ink)',
              transition: 'width 0.25s ease',
            }}
          />
        </div>
      </div>

      {errorObj && <ApiErrorAlert error={errorObj} onDismiss={() => setErrorObj(null)} />}

      {loading && !data ? (
        <LoadingSkeleton rows={4} />
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
          {steps.map((step) => (
            <div
              key={step.id}
              style={{
                background: '#FFFFFF',
                border: `1.5px solid ${step.done ? 'var(--success)' : 'var(--rule)'}`,
                borderRadius: 6,
                padding: '14px 18px',
                display: 'flex',
                flexDirection: 'column',
                gap: 8,
              }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 10 }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
                  <span className="docket-mono" style={{
                    width: 24,
                    height: 24,
                    borderRadius: 4,
                    display: 'inline-flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    fontSize: 11.5,
                    fontWeight: 500,
                    background: step.done ? 'var(--success-tint)' : 'var(--bento-lavender)',
                    color: step.done ? 'var(--success)' : 'var(--ink)',
                    border: `1px solid ${step.done ? 'var(--success)' : 'var(--rule)'}`,
                  }}>
                    {step.done ? <Check size={14} strokeWidth={2} aria-hidden="true" /> : step.order}
                  </span>
                  <strong style={{ fontSize: 14.5, color: 'var(--ink)', fontFamily: 'var(--font-display)' }}>{step.title}</strong>
                  <StatusPill tone={step.done ? 'success' : 'neutral'} label={step.done ? 'COMPLETE' : 'PENDING'} />
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                  <span style={{ fontSize: 12, color: 'var(--muted)', fontWeight: 600 }}>{step.detail}</span>
                  {onNavigateTab && step.suggested_tab && (
                    <button
                      type="button"
                      className="btn btn-ghost"
                      onClick={() => onNavigateTab(step.suggested_tab)}
                      style={{ fontSize: 11.5, fontWeight: 700, padding: '4px 10px', borderRadius: 4, border: '1px solid var(--field-border)' }}
                    >
                      Open Screen →
                    </button>
                  )}
                </div>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 10, fontSize: 12 }}>
                <div style={{ background: 'var(--paper-elevated)', borderRadius: 4, padding: '8px 10px', border: '1px solid var(--rule)' }}>
                  <strong style={{ color: 'var(--ink)' }}>What this does:</strong>{' '}
                  <span style={{ color: 'var(--muted)' }}>{step.what_this_does}</span>
                </div>
                <div style={{ background: 'var(--success-tint)', borderRadius: 4, padding: '8px 10px', border: '1px solid var(--success)' }}>
                  <strong style={{ color: 'var(--success)' }}>What you should see:</strong>{' '}
                  <span style={{ color: 'var(--ink)' }}>{step.what_you_see}</span>
                </div>
                <div style={{ background: 'var(--warning-tint)', borderRadius: 4, padding: '8px 10px', border: '1px solid var(--warning)' }}>
                  <strong style={{ color: 'var(--warning)' }}>What to try to break:</strong>{' '}
                  <span style={{ color: 'var(--ink)' }}>{step.try_to_break}</span>
                </div>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
