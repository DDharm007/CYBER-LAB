import { createBrowserRouter } from 'react-router-dom';
import { ProtectedRoute } from '@/components/ProtectedRoute';
import { ToolWorkspacePlaceholder } from '@/components/ToolWorkspacePlaceholder';
import { AppShell } from '@/layouts/AppShell';
import { DASHBOARD_NAV, TOOLS } from '@/lib/tools';
import { LoginPage } from '@/pages/LoginPage';
import { RegisterPage } from '@/pages/RegisterPage';
import { SettingsPagePlaceholder } from '@/pages/SettingsPage';

export const router = createBrowserRouter([
  { path: '/login', element: <LoginPage /> },
  { path: '/register', element: <RegisterPage /> },
  {
    path: '/',
    element: (
      <ProtectedRoute>
        <AppShell />
      </ProtectedRoute>
    ),
    children: [
      {
        index: true,
        element: <ToolWorkspacePlaceholder tool={DASHBOARD_NAV} />,
      },
      ...TOOLS.map((tool) => ({
        path: tool.route.replace(/^\//, ''),
        element: <ToolWorkspacePlaceholder tool={tool} />,
      })),
      {
        path: 'settings',
        element: <SettingsPagePlaceholder />,
      },
    ],
  },
]);
