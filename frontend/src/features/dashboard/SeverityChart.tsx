import { Bar, BarChart, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { EmptyState } from '@/components/ui';

export interface SeverityBucket {
  severity: string;
  count: number;
}

const SEVERITY_COLORS: Record<string, string> = {
  critical: '#F06A72',
  high: '#E67E66',
  medium: '#E6AD58',
  low: '#36C991',
  info: '#8B7CFF',
};

export function SeverityChart({ data }: { data: SeverityBucket[] }) {
  const total = data.reduce((sum, item) => sum + item.count, 0);
  if (total === 0) {
    return (
      <EmptyState
        title="No findings classified yet"
        description="Severity distribution renders once real threats, vulnerabilities, or SIEM events are stored."
      />
    );
  }

  return (
    <div className="h-[220px] w-full">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data} margin={{ top: 8, right: 12, left: -16, bottom: 0 }}>
          <XAxis
            dataKey="severity"
            tick={{ fill: '#9297A5', fontSize: 11, fontFamily: 'JetBrains Mono' }}
            axisLine={{ stroke: '#272A35' }}
            tickLine={false}
          />
          <YAxis
            allowDecimals={false}
            tick={{ fill: '#9297A5', fontSize: 11, fontFamily: 'JetBrains Mono' }}
            axisLine={{ stroke: '#272A35' }}
            tickLine={false}
          />
          <Tooltip
            cursor={{ fill: '#171A24' }}
            contentStyle={{
              backgroundColor: '#101219',
              borderColor: '#272A35',
              fontSize: '12px',
              color: '#F1F2F6',
            }}
          />
          <Bar dataKey="count" radius={[3, 3, 0, 0]}>
            {data.map((entry) => (
              <Cell
                key={entry.severity}
                fill={SEVERITY_COLORS[entry.severity] ?? '#8B7CFF'}
              />
            ))}
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}
