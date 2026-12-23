import { Link } from 'react-router-dom';
import { Badge } from '@/components/ui';
import { TOOLS } from '@/lib/tools';

export interface ToolStatusItem {
  tool_id: string;
  display_name: string;
  enabled: boolean;
  engine: string;
  status: string;
}

export function ToolStatusGrid({ tools }: { tools: ToolStatusItem[] }) {
  const routeById = new Map(TOOLS.map((t) => [t.id, t]));

  return (
    <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-2">
      {tools.map((item) => {
        const meta = routeById.get(item.tool_id);
        const tone =
          item.status === 'ready'
            ? 'success'
            : item.status === 'fallback'
              ? 'warning'
              : 'neutral';
        return (
          <Link
            key={item.tool_id}
            to={meta?.route ?? '/'}
            className="border border-edge bg-canvas hover:bg-elevated/70 rounded px-3 py-2.5 transition-colors flex flex-col justify-between gap-2"
          >
            <div className="flex items-center justify-between gap-2">
              <span className="font-mono text-[10px] text-accent">
                {meta ? `TOOL ${meta.code}` : item.tool_id}
              </span>
              <Badge tone={tone}>{item.status}</Badge>
            </div>
            <div>
              <div className="text-xs font-medium text-primary truncate">{item.display_name}</div>
              <div className="text-[10px] font-mono text-secondary mt-0.5">{item.engine}</div>
            </div>
          </Link>
        );
      })}
    </div>
  );
}
