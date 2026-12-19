import { Cloud, Monitor, Server, Shield, Wrench } from 'lucide-react';

export function Mark({ className }: { className: string }) {
  return <img src="./mark.png" alt="" className={`object-contain saturate-[0.42] hue-rotate-[-12deg] brightness-95 ${className}`} />;
}

const icons: Record<string, typeof Monitor> = {
  'endpoint-systems': Monitor,
  'core-infrastructure': Server,
  'cloud-services': Cloud,
  'security-operations': Shield,
};

export function domainIcon(id: string) {
  return icons[id] ?? Wrench;
}
