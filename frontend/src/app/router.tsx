import { createBrowserRouter } from 'react-router-dom';
import { ProtectedRoute } from '@/components/ProtectedRoute';
import { ToolWorkspacePlaceholder } from '@/components/ToolWorkspacePlaceholder';
import { DashboardPage } from '@/features/dashboard/DashboardPage';
import { NetworkScannerPage } from '@/features/network-scanner/NetworkScannerPage';
import { AppShell } from '@/layouts/AppShell';
import { TOOLS } from '@/lib/tools';
import { LoginPage } from '@/pages/LoginPage';
import { RegisterPage } from '@/pages/RegisterPage';
import { SettingsPage } from '@/pages/SettingsPage';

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
        element: <DashboardPage />,
      },
      ...TOOLS.map((tool) => ({
        path: tool.route.replace(/^\//, ''),
        element:
          tool.id === 'network-scanner' ? (
            <NetworkScannerPage />
          ) : (
            <ToolWorkspacePlaceholder tool={tool} />
          ),
      })),
      {
        path: 'settings',
        element: <SettingsPage />,
      },
    ],
  },
]);
