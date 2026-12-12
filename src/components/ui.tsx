import type { ButtonHTMLAttributes, ReactNode } from 'react';
import { AlertOctagon, AlertTriangle, CheckCircle2, Info, ShieldAlert } from 'lucide-react';
import type { FindingSeverity } from '../types';

export function HackeraShieldMark({
  size = 'md',
}: {
  variant?: 'outlined' | 'squircle';
  size?: 'sm' | 'md' | 'lg';
}) {
  const svgSize = size === 'lg' ? 'w-11 h-12' : size === 'sm' ? 'w-6 h-7' : 'w-8 h-9';
  return (
    <svg viewBox="0 0 40 46" fill="none" className={`${svgSize} shrink-0`} aria-hidden="true">
      <path
        d="M20 2.5L4 8.8V21.5C4 31.4 10.8 40.2 20 43.5C29.2 40.2 36 31.4 36 21.5V8.8L20 2.5Z"
        stroke="#625D28"
        strokeWidth="2.2"
        fill="rgba(255,255,255,0.6)"
      />
      <path
        d="M20 6.5L8 11.2V21.2C8 29.1 13.2 36.2 20 39C26.8 36.2 32 29.1 32 21.2V11.2L20 6.5Z"
        fill="#625D28"
      />
      <path
        d="M14.5 15.5V29M25.5 15.5V29M14.5 22.2H25.5"
        stroke="#FFFFFF"
        strokeWidth="2.8"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export function formatTimestamp(value: unknown): string {
  if (!value) return 'Just now';
  try {
    let date: Date;
    if (
      typeof value === 'object' &&
      value !== null &&
      'toDate' in value &&
      typeof (value as { toDate: () => Date }).toDate === 'function'
    ) {
      date = (value as { toDate: () => Date }).toDate();
    } else if (value instanceof Date) {
      date = value;
    } else if (typeof value === 'string' || typeof value === 'number') {
      date = new Date(value);
    } else {
      return 'Just now';
    }
    if (Number.isNaN(date.getTime())) return 'Just now';
    return date.toLocaleString(undefined, {
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    });
  } catch {
    return 'Just now';
  }
}

export function SeverityText({ severity }: { severity: FindingSeverity }) {
  const config: Record<FindingSeverity, { label: string; color: string; Icon: typeof AlertOctagon }> = {
    critical: { label: 'Critical', color: 'text-[#B91C1C]', Icon: AlertOctagon },
    high: { label: 'High', color: 'text-[#9A6700]', Icon: ShieldAlert },
    medium: { label: 'Medium', color: 'text-[#8B7521]', Icon: AlertTriangle },
    low: { label: 'Low', color: 'text-[#61643F]', Icon: Info },
  };
  const { label, color, Icon } = config[severity] || config.low;
  return (
    <span className={`inline-flex items-center gap-1 text-xs font-semibold tabular-nums ${color} whitespace-nowrap`}>
      <Icon className="w-3.5 h-3.5 shrink-0" />
      <span>{label}</span>
    </span>
  );
}

export function StatusText({ status }: { status: string }) {
  const map: Record<string, { label: string; color: string }> = {
    open: { label: 'Needs fix', color: 'text-[#9A6700]' },
    patch_ready: { label: 'Fix ready', color: 'text-[#8B7521]' },
    approved: { label: 'Approved', color: 'text-[#556139]' },
    pr_opened: { label: 'PR opened', color: 'text-[#556139]' },
    resolved: { label: 'Fixed', color: 'text-[#556139]' },
    dismissed: { label: 'Ignored', color: 'text-[#6F6E64]' },
    passed: { label: 'Checks passed', color: 'text-[#556139]' },
    failed: { label: 'Checks failed', color: 'text-[#B91C1C]' },
    completed: { label: 'Done', color: 'text-[#556139]' },
  };
  const info = map[status] || { label: status, color: 'text-[#5C5B52]' };
  return <span className={`text-xs font-semibold ${info.color} whitespace-nowrap`}>{info.label}</span>;
}

export function GlassButton({
  children,
  variant = 'glass',
  size = 'md',
  className = '',
  ...props
}: ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: 'glass' | 'primary' | 'olive' | 'danger';
  size?: 'sm' | 'md';
}) {
  const styles: Record<string, string> = {
    glass: 'btn-glass-frost',
    primary: 'btn-3d-mustard font-semibold',
    olive:
      'bg-[#85865A]/12 border border-[#85865A]/45 text-[#25251F] shadow-[0_1px_3px_rgba(37,37,31,0.05),inset_0_1px_0_rgba(255,255,255,0.8)] hover:bg-[#85865A]/20 hover:border-[#85865A]',
    danger:
      'bg-[#FEF2F2] border border-[#FCA5A5] text-[#991B1B] shadow-[0_1px_2px_rgba(185,28,28,0.08)] hover:bg-[#FEE2E2] hover:border-[#F87171]',
  };

  const sizeStyles = size === 'sm' ? 'h-8 px-3 text-xs rounded-lg gap-1.5' : 'h-9 px-3.5 text-xs rounded-lg gap-2';

  return (
    <button
      {...props}
      className={`inline-flex items-center justify-center font-medium transition-colors duration-150 cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed whitespace-nowrap shrink-0 focus-visible:outline-2 focus-visible:outline-[#B6A34A] focus-visible:outline-offset-2 ${sizeStyles} ${styles[variant]} ${className}`}
    >
      {children}
    </button>
  );
}

export function EmptyState({
  icon,
  title,
  description,
  action,
}: {
  icon: ReactNode;
  title: string;
  description: string;
  action?: ReactNode;
}) {
  return (
    <div className="soft-3d-card rounded-xl p-7 text-center flex flex-col items-center justify-center">
      <div className="flex items-center justify-center text-[#85865A] mb-2.5">
        {icon}
      </div>
      <h3 className="font-display text-sm font-semibold text-[#25251F]">{title}</h3>
      <p className="text-xs text-[#5C5B52] mt-1 max-w-md leading-relaxed">{description}</p>
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

export function GateBadge({ passed }: { passed: boolean }) {
  return passed ? (
    <span className="inline-flex items-center gap-1 text-xs font-semibold text-[#556139] whitespace-nowrap">
      <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
      <span>Ready to deploy</span>
    </span>
  ) : (
    <span className="inline-flex items-center gap-1 text-xs font-semibold text-[#B91C1C] whitespace-nowrap">
      <AlertOctagon className="w-3.5 h-3.5 shrink-0" />
      <span>Fixes needed</span>
    </span>
  );
}
