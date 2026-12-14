import React from 'react';
import { EdgePrintDispatchLazy as EdgePrintDispatch } from '../lazyPortals';
import { useTestPaperPreview, TestPaperPreviewModal } from '../../shared/ui/PaperPreviewHelpers';

export default function EdgeNodeTab({
  addLog,
  serverOnline,
  vaultStats,
  controllerSubject,
  currentUser,
  adminPassword = '',
  onAdminPasswordChange = null,
  assignedOperator = '',
  onAssignedOperatorChange = null,
  onOpenPatternTab = null,
  onOpenOperatorsTab = null,
  sharedPattern = null,
  onSharedPatternChange = null,
  patternSyncTick = 0,
}) {
  const activeSubject = controllerSubject || vaultStats?.subjects?.[0] || 'General';
  const previewTools = useTestPaperPreview(serverOnline, adminPassword, addLog);

  return (
    <>
      <EdgePrintDispatch
        addLog={addLog}
        serverOnline={serverOnline}
        currentUser={currentUser}
        vaultStats={vaultStats}
        defaultSubject={activeSubject}
        adminPassword={adminPassword}
        onAdminPasswordChange={onAdminPasswordChange}
        assignedOperator={assignedOperator}
        onAssignedOperatorChange={onAssignedOperatorChange}
        onOpenPatternTab={onOpenPatternTab}
        onOpenOperatorsTab={onOpenOperatorsTab}
        sharedPattern={sharedPattern}
        onSharedPatternChange={onSharedPatternChange}
        patternSyncTick={patternSyncTick}
        previewTools={previewTools}
      />
      <TestPaperPreviewModal
        jobId={previewTools.previewJobId}
        pdfUrl={previewTools.previewPdfUrl}
        onClose={previewTools.closeTestPaperPreview}
      />
    </>
  );
}

// ── TERMINAL ───────────────────────────────────────────────────────────────────
