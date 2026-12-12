import { Component, type ErrorInfo, type ReactNode } from 'react';
import { ShieldAlert } from 'lucide-react';

interface Props {
  children: ReactNode;
}

interface State {
  hasError: boolean;
  message: string;
}

export class ErrorBoundary extends Component<Props, State> {
  public state: State = {
    hasError: false,
    message: '',
  };

  public static getDerivedStateFromError(error: Error): State {
    return {
      hasError: true,
      message: error.message || 'An unexpected application error occurred.',
    };
  }

  public componentDidCatch(error: Error, errorInfo: ErrorInfo): void {
    console.error('HACKERA ErrorBoundary:', error, errorInfo);
  }

  public render(): ReactNode {
    if (this.state.hasError) {
      return (
        <div className="min-h-screen bg-[#FFFFFF] text-[#25251F] flex items-center justify-center p-4">
          <div className="max-w-md w-full soft-3d-card rounded-2xl p-6 space-y-4">
            <div className="flex items-center gap-2.5 text-[#8B7521]">
              <ShieldAlert className="w-5 h-5 shrink-0" />
              <h1 className="text-base font-semibold text-[#25251F]">Workspace Recovery Required</h1>
            </div>
            <p className="text-xs text-[#5C5B52] leading-relaxed">
              HACKERA encountered a runtime boundary error. Your persisted repository records remain safe.
            </p>
            <pre className="text-xs font-mono bg-[#FAF9F4] border border-[#E6E4DA] rounded-lg p-3 overflow-x-auto text-[#25251F]">
              {this.state.message}
            </pre>
            <button
              type="button"
              onClick={() => window.location.reload()}
              className="btn-3d-mustard h-9 px-4 text-xs font-semibold rounded-lg transition-colors cursor-pointer whitespace-nowrap"
            >
              Reload Workspace
            </button>
          </div>
        </div>
      );
    }

    return this.props.children;
  }
}
