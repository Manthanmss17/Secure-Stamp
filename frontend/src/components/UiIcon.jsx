import React from 'react';
import {
  Activity,
  AlertTriangle,
  Camera,
  CheckCircle2,
  Clock,
  Cpu,
  Database,
  Eye,
  FileText,
  Flame,
  KeyRound,
  Lock,
  Printer,
  RefreshCw,
  ScanText,
  Server,
  ShieldCheck,
  Trash2,
  Usb,
  XCircle,
  Zap,
} from 'lucide-react';

const ICON_MAP = {
  shield: ShieldCheck,
  key: KeyRound,
  lock: Lock,
  camera: Camera,
  printer: Printer,
  chip: Cpu,
  server: Server,
  fire: Flame,
  clock: Clock,
  database: Database,
  bolt: Zap,
  check: CheckCircle2,
  cross: XCircle,
  warning: AlertTriangle,
  eye: Eye,
  usb: Usb,
  spin: RefreshCw,
  wave: Activity,
  trash: Trash2,
  cpu: Cpu,
  noise: Activity,
  paper: FileText,
  zap: Zap,
  scan: ScanText,
};

export function UiIcon({
  name,
  icon: IconComponent,
  size = 18,
  strokeWidth = 1.75,
  className = '',
  style = undefined,
  ariaLabel = undefined,
}) {
  const Comp = IconComponent || ICON_MAP[name] || ShieldCheck;
  const accessibilityProps = ariaLabel
    ? { 'aria-label': ariaLabel, role: 'img' }
    : { 'aria-hidden': 'true' };

  return (
    <Comp
      size={size}
      strokeWidth={strokeWidth}
      className={className}
      style={{ flexShrink: 0, display: 'inline-block', verticalAlign: 'middle', ...style }}
      {...accessibilityProps}
    />
  );
}

export default UiIcon;
