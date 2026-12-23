import { lazy } from 'react';
import { createBrowserRouter } from 'react-router-dom';
import { ProtectedRoute } from '@/components/ProtectedRoute';
import { ToolWorkspacePlaceholder } from '@/components/ToolWorkspacePlaceholder';
import { AppShell } from '@/layouts/AppShell';
import { TOOLS } from '@/lib/tools';
import { LoginPage } from '@/pages/LoginPage';
import { RegisterPage } from '@/pages/RegisterPage';

const DashboardPage = lazy(() =>
  import('@/features/dashboard/DashboardPage').then((m) => ({ default: m.DashboardPage })),
);
const NetworkScannerPage = lazy(() =>
  import('@/features/network-scanner/NetworkScannerPage').then((m) => ({
    default: m.NetworkScannerPage,
  })),
);
const PasswordAnalyzerPage = lazy(() =>
  import('@/features/password-analyzer/PasswordAnalyzerPage').then((m) => ({
    default: m.PasswordAnalyzerPage,
  })),
);
const PhishingDetectorPage = lazy(() =>
  import('@/features/phishing-detector/PhishingDetectorPage').then((m) => ({
    default: m.PhishingDetectorPage,
  })),
);
const LogAnalyzerPage = lazy(() =>
  import('@/features/log-analyzer/LogAnalyzerPage').then((m) => ({
    default: m.LogAnalyzerPage,
  })),
);
const FileIntegrityPage = lazy(() =>
  import('@/features/file-integrity/FileIntegrityPage').then((m) => ({
    default: m.FileIntegrityPage,
  })),
);
const SiemPage = lazy(() =>
  import('@/features/siem/SiemPage').then((m) => ({ default: m.SiemPage })),
);
const BruteForcePage = lazy(() =>
  import('@/features/brute-force/BruteForcePage').then((m) => ({ default: m.BruteForcePage })),
);
const VulnerabilityAssessmentPage = lazy(() =>
  import('@/features/vulnerability-assessment/VulnerabilityAssessmentPage').then((m) => ({
    default: m.VulnerabilityAssessmentPage,
  })),
);
const PortScannerPage = lazy(() =>
  import('@/features/port-scanner/PortScannerPage').then((m) => ({
    default: m.PortScannerPage,
  })),
);
const IncidentResponsePage = lazy(() =>
  import('@/features/incident-response/IncidentResponsePage').then((m) => ({
    default: m.IncidentResponsePage,
  })),
);
const ReportsAnalyticsPage = lazy(() =>
  import('@/pages/ReportsAnalyticsPage').then((m) => ({ default: m.ReportsAnalyticsPage })),
);
const SettingsPage = lazy(() =>
  import('@/pages/SettingsPage').then((m) => ({ default: m.SettingsPage })),
);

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
          ) : tool.id === 'password-analyzer' ? (
            <PasswordAnalyzerPage />
          ) : tool.id === 'phishing-detector' ? (
            <PhishingDetectorPage />
          ) : tool.id === 'log-analyzer' ? (
            <LogAnalyzerPage />
          ) : tool.id === 'file-integrity' ? (
            <FileIntegrityPage />
          ) : tool.id === 'mini-siem' ? (
            <SiemPage />
          ) : tool.id === 'brute-force' ? (
            <BruteForcePage />
          ) : tool.id === 'vulnerability-assessment' ? (
            <VulnerabilityAssessmentPage />
          ) : tool.id === 'port-scanner' ? (
            <PortScannerPage />
          ) : tool.id === 'incident-response' ? (
            <IncidentResponsePage />
          ) : (
            <ToolWorkspacePlaceholder tool={tool} />
          ),
      })),
      {
        path: 'reports',
        element: <ReportsAnalyticsPage />,
      },
      {
        path: 'settings',
        element: <SettingsPage />,
      },
    ],
  },
]);
