import React, { useState, useEffect, useCallback } from 'react';
import { Printer, RefreshCw, SearchCheck } from 'lucide-react';
import toast from 'react-hot-toast';
import { api } from '../../shared/api';

export default function StationsForensicsTab({ serverOnline }) {
  const [stationJobs, setStationJobs] = useState([]);
  const [investigations, setInvestigations] = useState([]);
  const [loading, setLoading] = useState(true);

  const loadData = useCallback(async () => {
    if (!serverOnline) return;
    setLoading(true);
    try {
      const res = await api.getInstituteStationsForensics();
      setStationJobs(res.station_jobs || []);
      setInvestigations(res.investigations || []);
    } catch (err) {
      toast.error(err.message || 'Failed loading stations & forensics telemetry');
    } finally {
      setLoading(false);
    }
  }, [serverOnline]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      {/* Read-Only Print Station Fleet Monitor */}
      <div style={{ background: '#FFFFFF', borderRadius: 6, border: '1px solid var(--rule)', padding: '18px 20px' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 12, gap: 10, flexWrap: 'wrap' }}>
          <div>
            <h3 style={{ margin: 0, fontSize: 16, fontWeight: 700, fontFamily: 'var(--font-display)', color: 'var(--ink)', display: 'inline-flex', alignItems: 'center', gap: 7 }}>
              <Printer size={16} strokeWidth={1.75} aria-hidden="true" />
              <span>Print Station Fleet Telemetry (Read-Only)</span>
            </h3>
            <div style={{ fontSize: 12, color: 'var(--muted)' }}>Live copy counts, batch IDs, and RAM watchdog status — zero question text or PDF payloads.</div>
          </div>
          <button type="button" className="btn btn-ghost" style={{ fontSize: 12, padding: '6px 12px' }} onClick={loadData}>
            <RefreshCw size={13} strokeWidth={1.75} className={loading ? 'animate-spin' : ''} aria-hidden="true" />
            <span>{loading ? 'Loading...' : 'Refresh'}</span>
          </button>
        </div>

        <div style={{ overflowX: 'auto' }}>
          <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 12 }}>
            <thead>
              <tr style={{ background: 'var(--paper-elevated)', borderBottom: '2px solid var(--ink)', textAlign: 'left', color: 'var(--ink)', fontSize: 10.5 }}>
                <th style={{ padding: '8px' }}>JOB ID</th>
                <th style={{ padding: '8px' }}>OPERATOR</th>
                <th style={{ padding: '8px' }}>PRINTER</th>
                <th style={{ padding: '8px' }}>PROGRESS</th>
                <th style={{ padding: '8px' }}>BATCH / ATTEMPT</th>
                <th style={{ padding: '8px' }}>STATUS</th>
              </tr>
            </thead>
            <tbody>
              {stationJobs.map(j => (
                <tr key={j.job_id} style={{ borderBottom: '1px solid var(--rule)' }}>
                  <td className="docket-mono" style={{ padding: '8px', fontWeight: 500, color: 'var(--ink)' }}>{j.job_id}</td>
                  <td style={{ padding: '8px', fontWeight: 700 }}>@{j.assigned_operator || 'unassigned'}</td>
                  <td style={{ padding: '8px', color: 'var(--muted)' }}>{j.printer_name || '—'}</td>
                  <td className="docket-mono" style={{ padding: '8px', fontWeight: 500 }}>{j.copies_completed} / {j.copies_requested}</td>
                  <td className="docket-mono" style={{ padding: '8px', fontSize: 11 }}>
                    {j.batch_id ? `${j.batch_id.slice(0, 10)}... (#${j.attempt_number})` : '—'}
                  </td>
                  <td style={{ padding: '8px' }}>
                    <span className="docket-mono" style={{
                      fontSize: 10,
                      fontWeight: 500,
                      padding: '2px 7px',
                      borderRadius: 4,
                      background: j.status === 'completed' || j.status === 'PRINTED' ? 'var(--success-tint)' : j.status === 'WAITING_FOR_RAM' ? 'var(--warning-tint)' : 'var(--paper-elevated)',
                      color: j.status === 'completed' || j.status === 'PRINTED' ? 'var(--success)' : j.status === 'WAITING_FOR_RAM' ? 'var(--warning)' : 'var(--rosette)',
                      border: `1px solid ${j.status === 'completed' || j.status === 'PRINTED' ? 'var(--success)' : j.status === 'WAITING_FOR_RAM' ? 'var(--warning)' : 'var(--rule)'}`,
                    }}>
                      {j.status}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Forensic Backtracking Investigations Summary */}
      <div style={{ background: '#FFFFFF', borderRadius: 6, border: '1px solid var(--rule)', padding: '18px 20px' }}>
        <h3 style={{ margin: '0 0 10px', fontSize: 16, fontWeight: 700, fontFamily: 'var(--font-display)', color: 'var(--ink)', display: 'inline-flex', alignItems: 'center', gap: 7 }}>
          <SearchCheck size={16} strokeWidth={1.75} aria-hidden="true" />
          <span>Forensic Backtracking Case Outcomes</span>
        </h3>
        {investigations.length === 0 ? (
          <div style={{ fontSize: 12.5, color: 'var(--muted)', fontStyle: 'italic' }}>No forensic backtracking investigations recorded yet.</div>
        ) : (
          <div style={{ overflowX: 'auto' }}>
            <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 12 }}>
              <thead>
                <tr style={{ background: 'var(--paper-elevated)', borderBottom: '2px solid var(--ink)', textAlign: 'left', color: 'var(--ink)', fontSize: 10.5 }}>
                  <th style={{ padding: '8px' }}>INVESTIGATION ID</th>
                  <th style={{ padding: '8px' }}>EVIDENCE FILE</th>
                  <th style={{ padding: '8px' }}>OUTCOME</th>
                  <th style={{ padding: '8px' }}>CONFIDENCE</th>
                  <th style={{ padding: '8px' }}>MATCHED BATCH</th>
                </tr>
              </thead>
              <tbody>
                {investigations.map(inv => (
                  <tr key={inv.investigation_id} style={{ borderBottom: '1px solid var(--rule)' }}>
                    <td className="docket-mono" style={{ padding: '8px', fontWeight: 500 }}>{inv.investigation_id}</td>
                    <td style={{ padding: '8px' }}>{inv.original_filename} ({inv.file_type})</td>
                    <td style={{ padding: '8px', fontWeight: 700, color: inv.verification_status === 'VERIFIED' ? 'var(--success)' : 'var(--warning)' }}>
                      {inv.verification_status}
                    </td>
                    <td className="docket-mono" style={{ padding: '8px', fontWeight: 500 }}>{Math.round((inv.confidence_score || 0) * 100)}%</td>
                    <td className="docket-mono" style={{ padding: '8px', fontSize: 11 }}>{inv.matched_batch_id || '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
