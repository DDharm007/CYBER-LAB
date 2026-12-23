import { AlertTriangle, RotateCcw } from 'lucide-react';
import { Component, type ErrorInfo, type ReactNode } from 'react';
import { Button } from '@/components/ui';

interface ErrorBoundaryProps {
  children: ReactNode;
}

interface ErrorBoundaryState {
  hasError: boolean;
  message: string;
}

export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  state: ErrorBoundaryState = { hasError: false, message: '' };

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return {
      hasError: true,
      message: error.message || 'An unexpected rendering error occurred.',
    };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error('CYBER//LAB workspace boundary caught error:', error, info);
  }

  private handleReset = () => {
    this.setState({ hasError: false, message: '' });
  };

  render() {
    if (this.state.hasError) {
      return (
        <div
          role="alert"
          className="border border-critical/40 bg-surface rounded-md p-6 max-w-xl mx-auto my-8 space-y-3"
        >
          <div className="flex items-center gap-2 text-critical">
            <AlertTriangle className="h-5 w-5 shrink-0" aria-hidden="true" />
            <h2 className="text-sm font-semibold">Workspace Render Error</h2>
          </div>
          <p className="text-xs text-secondary leading-relaxed">{this.state.message}</p>
          <div className="pt-1">
            <Button size="sm" variant="secondary" onClick={this.handleReset}>
              <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
              Retry Workspace
            </Button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}
