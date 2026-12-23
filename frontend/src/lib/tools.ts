import {
  Activity,
  FileCheck2,
  FileSearch,
  KeyRound,
  LayoutDashboard,
  Network,
  Radar,
  ShieldAlert,
  ShieldCheck,
  Siren,
  TerminalSquare,
  type LucideIcon,
} from 'lucide-react';

export type ToolCategory = 'Operations' | 'Recon & Assets' | 'Detection & Forensics';

export interface ToolDefinition {
  id: string;
  code: string;
  name: string;
  shortName: string;
  route: string;
  category: ToolCategory;
  description: string;
  milestone: string;
  icon: LucideIcon;
  shortcut?: string;
}

export const DASHBOARD_NAV: ToolDefinition = {
  id: 'dashboard',
  code: '00',
  name: 'Security Dashboard',
  shortName: 'Dashboard',
  route: '/',
  category: 'Operations',
  description: 'Unified overview of real database metrics, scans, alerts, and system health.',
  milestone: 'Milestone 05',
  icon: LayoutDashboard,
  shortcut: 'G D',
};

export const TOOLS: ToolDefinition[] = [
  {
    id: 'network-scanner',
    code: '01',
    name: 'Network Scanner',
    shortName: 'Network Scan',
    route: '/tools/network-scanner',
    category: 'Recon & Assets',
    description: 'Authorised IP/CIDR host discovery, TCP port scanning, and service detection.',
    milestone: 'Milestone 06',
    icon: Network,
  },
  {
    id: 'password-analyzer',
    code: '02',
    name: 'Password Analyzer',
    shortName: 'Passwords',
    route: '/tools/password-analyzer',
    category: 'Recon & Assets',
    description: 'In-memory entropy, character distribution, pattern, and dictionary assessment.',
    milestone: 'Milestone 07',
    icon: KeyRound,
  },
  {
    id: 'phishing-detector',
    code: '03',
    name: 'Phishing Detector',
    shortName: 'Phishing',
    route: '/tools/phishing-detector',
    category: 'Detection & Forensics',
    description: 'SSRF-guarded URL, domain, homograph, and email header threat analysis.',
    milestone: 'Milestone 08',
    icon: ShieldAlert,
  },
  {
    id: 'log-analyzer',
    code: '04',
    name: 'Log Analyzer',
    shortName: 'Log Analysis',
    route: '/tools/log-analyzer',
    category: 'Detection & Forensics',
    description: 'Streaming ingestion, parsing, anomaly detection, and timeline exploration.',
    milestone: 'Milestone 09',
    icon: FileSearch,
  },
  {
    id: 'file-integrity',
    code: '05',
    name: 'File Integrity Monitor',
    shortName: 'File Integrity',
    route: '/tools/file-integrity',
    category: 'Recon & Assets',
    description: 'SHA-256 baseline creation and drift detection for authorised directories.',
    milestone: 'Milestone 10',
    icon: FileCheck2,
  },
  {
    id: 'mini-siem',
    code: '06',
    name: 'Mini SIEM',
    shortName: 'Mini SIEM',
    route: '/tools/siem',
    category: 'Operations',
    description: 'Centralised security event ingestion, correlation rules, and alert triage.',
    milestone: 'Milestone 11',
    icon: Activity,
  },
  {
    id: 'brute-force',
    code: '07',
    name: 'Brute-Force Detector',
    shortName: 'Brute-Force',
    route: '/tools/brute-force',
    category: 'Detection & Forensics',
    description: 'Sliding-window authentication log analysis with threshold-based alerts.',
    milestone: 'Milestone 12',
    icon: ShieldCheck,
  },
  {
    id: 'vulnerability-assessment',
    code: '08',
    name: 'Vulnerability Assessment',
    shortName: 'Vuln Assess',
    route: '/tools/vulnerabilities',
    category: 'Recon & Assets',
    description: 'Authorised asset inventory, CVE matching, CVSS classification, and remediation.',
    milestone: 'Milestone 13',
    icon: Radar,
  },
  {
    id: 'port-scanner',
    code: '09',
    name: 'Python Port Scanner',
    shortName: 'Port Scanner',
    route: '/tools/port-scanner',
    category: 'Recon & Assets',
    description: 'Configurable bounded-concurrency TCP scanner with cancellation and exports.',
    milestone: 'Milestone 14',
    icon: TerminalSquare,
  },
  {
    id: 'incident-response',
    code: '10',
    name: 'Incident Response',
    shortName: 'Incidents',
    route: '/tools/incidents',
    category: 'Operations',
    description: 'Structured incident lifecycle, evidence tracking, timelines, and checklists.',
    milestone: 'Milestone 15',
    icon: Siren,
  },
];

export const TOOL_CATEGORIES: ToolCategory[] = [
  'Operations',
  'Recon & Assets',
  'Detection & Forensics',
];

export function findToolByPath(pathname: string): ToolDefinition | undefined {
  if (pathname === '/') return DASHBOARD_NAV;
  return TOOLS.find((t) => pathname.startsWith(t.route));
}
