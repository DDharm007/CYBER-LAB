import { createBrowserRouter } from 'react-router-dom';
import { ProtectedRoute } from '@/components/ProtectedRoute';
import { ToolWorkspacePlaceholder } from '@/components/ToolWorkspacePlaceholder';
import { BruteForcePage } from '@/features/brute-force/BruteForcePage';
import { DashboardPage } from '@/features/dashboard/DashboardPage';
import { FileIntegrityPage } from '@/features/file-integrity/FileIntegrityPage';
import { IncidentResponsePage } from '@/features/incident-response/IncidentResponsePage';
import { LogAnalyzerPage } from '@/features/log-analyzer/LogAnalyzerPage';
import { NetworkScannerPage } from '@/features/network-scanner/NetworkScannerPage';
import { PasswordAnalyzerPage } from '@/features/password-analyzer/PasswordAnalyzerPage';
import { PhishingDetectorPage } from '@/features/phishing-detector/PhishingDetectorPage';
import { PortScannerPage } from '@/features/port-scanner/PortScannerPage';
import { SiemPage } from '@/features/siem/SiemPage';
import { VulnerabilityAssessmentPage } from '@/features/vulnerability-assessment/VulnerabilityAssessmentPage';
import { AppShell } from '@/layouts/AppShell';
import { TOOLS } from '@/lib/tools';
import { LoginPage } from '@/pages/LoginPage';
import { RegisterPage } from '@/pages/RegisterPage';
import { ReportsAnalyticsPage } from '@/pages/ReportsAnalyticsPage';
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
