import { Badge, EmptyState, Panel } from '@/components/ui';
import type { ToolDefinition } from '@/lib/tools';

export interface ToolWorkspacePlaceholderProps {
  tool: ToolDefinition;
}

export function ToolWorkspacePlaceholder({ tool }: ToolWorkspacePlaceholderProps) {
  const Icon = tool.icon;
  return (
    <div className="space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <div className="flex items-center gap-2 mb-1">
            <span className="font-mono text-xs text-accent">TOOL {tool.code}</span>
            <Badge tone="neutral">{tool.category}</Badge>
            <Badge tone="accent">{tool.milestone}</Badge>
          </div>
          <h1 className="text-xl font-semibold text-primary">{tool.name}</h1>
          <p className="text-sm text-secondary mt-1">{tool.description}</p>
        </div>
      </div>

      <Panel>
        <EmptyState
          icon={<Icon className="h-4 w-4 text-accent" aria-hidden="true" />}
          title={`${tool.name} scheduled for ${tool.milestone}`}
          description="This workspace displays zero fabricated metrics or mock results. Its analytical engine, API endpoints, and interactive workflow will be activated in the scheduled milestone."
        />
      </Panel>
    </div>
  );
}
