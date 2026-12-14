import React, { useState, useEffect, useCallback } from 'react';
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
      <div style={{ background: '#FFFFFF', borderRadius: 16, border: '1px solid #E2E8F0', padding: '18px 20px' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 12 }}>
          <div>
            <h3 style={{ margin: 0, fontSize: 15, fontWeight: 800, color: '#0F172A' }}>🖨️ Print Station Fleet Telemetry (Read-Only)</h3>
            <div style={{ fontSize: 12, color: '#64748B' }}>Live copy counts, batch IDs, and RAM watchdog status — zero question text or PDF payloads.</div>
          </div>
          <button type="button" className="btn btn-ghost" style={{ fontSize: 12, border: '1px solid #CBD5E1', borderRadius: 8, padding: '6px 12px' }} onClick={loadData}>
            {loading ? '↻ Loading...' : '↻ Refresh'}
          </button>
        </div>

        <div style={{ overflowX: 'auto' }}>
          <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 12 }}>
            <thead>
              <tr style={{ background: '#F8FAFC', borderBottom: '1px solid #E2E8F0', textAlign: 'left', color: '#475569', fontSize: 11 }}>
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
                <tr key={j.job_id} style={{ borderBottom: '1px solid #F1F5F9' }}>
                  <td style={{ padding: '8px', fontFamily: 'monospace', fontWeight: 700, color: '#1E3A8A' }}>{j.job_id}</td>
                  <td style={{ padding: '8px', fontWeight: 700 }}>@{j.assigned_operator || 'unassigned'}</td>
                  <td style={{ padding: '8px', color: '#475569' }}>{j.printer_name || '—'}</td>
                  <td style={{ padding: '8px', fontWeight: 800 }}>{j.copies_completed} / {j.copies_requested}</td>
                  <td style={{ padding: '8px', fontFamily: 'monospace', fontSize: 11 }}>
                    {j.batch_id ? `${j.batch_id.slice(0, 10)}... (#${j.attempt_number})` : '—'}
                  </td>
                  <td style={{ padding: '8px' }}>
                    <span style={{
                      fontSize: 10.5,
                      fontWeight: 800,
                      padding: '2px 8px',
                      borderRadius: 999,
                      background: j.status === 'completed' || j.status === 'PRINTED' ? '#DCFCE7' : j.status === 'WAITING_FOR_RAM' ? '#FEF3C7' : '#EFF6FF',
                      color: j.status === 'completed' || j.status === 'PRINTED' ? '#166534' : j.status === 'WAITING_FOR_RAM' ? '#B45309' : '#1D4ED8',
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
      <div style={{ background: '#FFFFFF', borderRadius: 16, border: '1px solid #E2E8F0', padding: '18px 20px' }}>
        <h3 style={{ margin: '0 0 10px', fontSize: 15, fontWeight: 800, color: '#0F172A' }}>
          🔬 Forensic Backtracking Case Outcomes
        </h3>
        {investigations.length === 0 ? (
          <div style={{ fontSize: 12.5, color: '#64748B', fontStyle: 'italic' }}>No forensic backtracking investigations recorded yet.</div>
        ) : (
          <div style={{ overflowX: 'auto' }}>
            <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 12 }}>
              <thead>
                <tr style={{ background: '#F8FAFC', borderBottom: '1px solid #E2E8F0', textAlign: 'left', color: '#475569', fontSize: 11 }}>
                  <th style={{ padding: '8px' }}>INVESTIGATION ID</th>
                  <th style={{ padding: '8px' }}>EVIDENCE FILE</th>
                  <th style={{ padding: '8px' }}>OUTCOME</th>
                  <th style={{ padding: '8px' }}>CONFIDENCE</th>
                  <th style={{ padding: '8px' }}>MATCHED BATCH</th>
                </tr>
              </thead>
              <tbody>
                {investigations.map(inv => (
                  <tr key={inv.investigation_id} style={{ borderBottom: '1px solid #F1F5F9' }}>
                    <td style={{ padding: '8px', fontFamily: 'monospace', fontWeight: 700 }}>{inv.investigation_id}</td>
                    <td style={{ padding: '8px' }}>{inv.original_filename} ({inv.file_type})</td>
                    <td style={{ padding: '8px', fontWeight: 800, color: inv.verification_status === 'VERIFIED' ? '#059669' : '#B45309' }}>
                      {inv.verification_status}
                    </td>
                    <td style={{ padding: '8px', fontWeight: 700 }}>{Math.round((inv.confidence_score || 0) * 100)}%</td>
                    <td style={{ padding: '8px', fontFamily: 'monospace', fontSize: 11 }}>{inv.matched_batch_id || '—'}</td>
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
