import { createBrowserRouter } from 'react-router-dom';
import { ToolWorkspacePlaceholder } from '@/components/ToolWorkspacePlaceholder';
import { AppShell } from '@/layouts/AppShell';
import { DASHBOARD_NAV, TOOLS } from '@/lib/tools';
import { SettingsPagePlaceholder } from '@/pages/SettingsPage';

export const router = createBrowserRouter([
  {
    path: '/',
    element: <AppShell />,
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
