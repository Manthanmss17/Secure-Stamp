import React from 'react';

export const LivePrintConsoleLazy = React.lazy(() =>
  import('../components/operator/LivePrintConsole')
);
export const EdgePrintDispatchLazy = React.lazy(() =>
  import('../components/coe/EdgePrintDispatch')
);
export const PrintOperatorsTabLazy = React.lazy(() =>
  import('../components/coe/PrintOperatorsTab')
);
export const InstituteAdminLayoutLazy = React.lazy(() =>
  import('../components/institute_admin/InstituteAdminLayout')
);
export const CoePatternBuilderLazy = React.lazy(() =>
  import('../components/CoePatternBuilder')
);
export const LoginPageLazy = lazy(() => import('./auth/LoginPage'));
export const PrintOperatorPortalLazy = lazy(() => import('./operator/PrintOperatorPortal'));
export const InstituteAdminPortalLazy = lazy(() => import('./instituteAdmin/InstituteAdminPortal'));
export const TeacherPortalLazy = lazy(() => import('./teacher/TeacherPortal'));
export const CoePortalLazy = lazy(() => import('./coe/CoePortal'));
