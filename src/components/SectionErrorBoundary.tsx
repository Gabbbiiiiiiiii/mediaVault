'use client';

import { Component, type ReactNode } from 'react';
import { AlertTriangle, RefreshCw } from 'lucide-react';

interface SectionErrorBoundaryProps {
  title: string;
  fallbackActionLabel?: string;
  onFallbackAction?: () => void;
  children: ReactNode;
}

interface SectionErrorBoundaryState {
  hasError: boolean;
}

export class SectionErrorBoundary extends Component<
  SectionErrorBoundaryProps,
  SectionErrorBoundaryState
> {
  constructor(props: SectionErrorBoundaryProps) {
    super(props);
    this.state = { hasError: false };
  }

  static getDerivedStateFromError(): SectionErrorBoundaryState {
    return { hasError: true };
  }

  componentDidCatch(): void {
    // Error handled gracefully by local fallback UI
  }

  render() {
    if (!this.state.hasError) {
      return this.props.children;
    }

    return (
      <div className="mx-auto max-w-lg rounded-3xl border border-rose-500/35 bg-slate-950/90 p-7 text-center shadow-2xl">
        <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-2xl border border-rose-500/35 bg-rose-500/15 text-rose-300">
          <AlertTriangle className="h-5 w-5" />
        </div>
        <h3 className="mt-4 text-base font-semibold text-white">{this.props.title}</h3>
        <p className="mt-1.5 text-xs leading-relaxed text-slate-400">
          Something went wrong while loading this section. If you are offline, connect once online
          so the app can finish caching all assets, then try again.
        </p>
        <div className="mt-5 flex flex-wrap items-center justify-center gap-2.5">
          <button
            type="button"
            onClick={() => this.setState({ hasError: false })}
            className="inline-flex items-center gap-1.5 rounded-xl bg-indigo-600 px-4 py-2 text-xs font-semibold text-white transition hover:bg-indigo-500"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Try Again
          </button>
          {this.props.onFallbackAction ? (
            <button
              type="button"
              onClick={() => {
                this.setState({ hasError: false });
                this.props.onFallbackAction?.();
              }}
              className="rounded-xl border border-slate-700 bg-slate-900 px-4 py-2 text-xs font-medium text-slate-200 transition hover:bg-slate-800"
            >
              {this.props.fallbackActionLabel ?? 'Back to Library'}
            </button>
          ) : null}
        </div>
      </div>
    );
  }
}
