import { AlertTriangle, ShieldAlert, ShieldCheck } from 'lucide-react';
import { RiskClassification } from '../types/phishguard';

interface StatusIndicatorProps {
  classification: RiskClassification;
  size?: 'sm' | 'md' | 'lg';
}

export function StatusIndicator({ classification, size = 'md' }: StatusIndicatorProps) {
  const iconSize = size === 'lg' ? 'w-5 h-5' : size === 'sm' ? 'w-3.5 h-3.5' : 'w-4 h-4';
  const textSize = size === 'lg' ? 'text-base' : size === 'sm' ? 'text-xs' : 'text-sm';

  if (classification === 'Safe') {
    return (
      <span className={`inline-flex items-center gap-1.5 font-medium text-emerald-400 ${textSize}`}>
        <ShieldCheck className={iconSize} aria-hidden="true" />
        <span>Safe</span>
      </span>
    );
  }

  if (classification === 'Suspicious') {
    return (
      <span className={`inline-flex items-center gap-1.5 font-medium text-amber-400 ${textSize}`}>
        <AlertTriangle className={iconSize} aria-hidden="true" />
        <span>Suspicious</span>
      </span>
    );
  }

  return (
    <span className={`inline-flex items-center gap-1.5 font-medium text-red-400 ${textSize}`}>
      <ShieldAlert className={iconSize} aria-hidden="true" />
      <span>Phishing</span>
    </span>
  );
}

export function getRiskBarColor(classification: RiskClassification): string {
  if (classification === 'Safe') return 'bg-emerald-500';
  if (classification === 'Suspicious') return 'bg-amber-500';
  return 'bg-red-500';
}

export function getRiskTextColor(classification: RiskClassification): string {
  if (classification === 'Safe') return 'text-emerald-400';
  if (classification === 'Suspicious') return 'text-amber-400';
  return 'text-red-400';
}
