import React from 'react';
import { NotFound3DView } from './NotFound3DView';

interface ErrorBoundaryProps {
  children: React.ReactNode;
  onReset?: () => void;
}

interface ErrorBoundaryState {
  hasError: boolean;
  errorMessage: string;
}

export class ErrorBoundary extends React.Component<
  ErrorBoundaryProps,
  ErrorBoundaryState
> {
  constructor(props: ErrorBoundaryProps) {
    super(props);
    this.state = {
      hasError: false,
      errorMessage: '',
    };
  }

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return {
      hasError: true,
      errorMessage:
        error?.message || 'An unexpected error occurred in the application.',
    };
  }

  override componentDidCatch(error: Error) {
    console.error('HACKERA UI boundary caught error:', error);
  }

  private handleReturn = () => {
    this.setState({ hasError: false, errorMessage: '' });
    if (this.props.onReset) {
      this.props.onReset();
    } else if (window.location.pathname !== '/') {
      window.history.pushState({}, '', '/');
      window.dispatchEvent(new PopStateEvent('popstate'));
    }
  };

  override render() {
    if (this.state.hasError) {
      return (
        <NotFound3DView
          requestedPath={window.location.pathname || '/'}
          errorTitle="Unexpected page error"
          errorMessage={this.state.errorMessage}
          returnLabel="Return to workspace"
          onReturnHome={this.handleReturn}
        />
      );
    }
    return this.props.children;
  }
}
