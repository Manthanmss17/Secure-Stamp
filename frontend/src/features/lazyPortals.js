import React, { lazy } from 'react';

const DisabledPortalStub = () => null;

export const LivePrintConsoleLazy = __ENABLE_DESKTOP_OPERATOR__
  ? React.lazy(() => import('../components/operator/LivePrintConsole'))
  : DisabledPortalStub;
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
export const PrintOperatorPortalLazy = __ENABLE_DESKTOP_OPERATOR__
  ? lazy(() => import('./operator/PrintOperatorPortal'))
  : DisabledPortalStub;
export const InstituteAdminPortalLazy = lazy(() => import('./instituteAdmin/InstituteAdminPortal'));
export const TeacherPortalLazy = lazy(() => import('./teacher/TeacherPortal'));
export const CoePortalLazy = lazy(() => import('./coe/CoePortal'));
