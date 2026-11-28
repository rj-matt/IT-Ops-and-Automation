// Brand artwork: abstract architectural compositions drawn in SVG (no stock imagery, no network
// requests). One art direction for all of them: navy foundation, lit planes in the domain's
// accent, a diagonal light band at the brand angle (~40deg), and a faint grain. They are
// decorative and hidden from assistive technology; replace with commissioned photography by
// swapping these components (same aspect ratios).
import { useId } from 'react';

function Grain({ id, opacity = 0.09 }: { id: string; opacity?: number }) {
  return (
    <>
      <filter id={id} x="0" y="0" width="100%" height="100%">
        <feTurbulence type="fractalNoise" baseFrequency="0.9" numOctaves="2" stitchTiles="stitch" />
        <feColorMatrix type="saturate" values="0" />
        <feComponentTransfer><feFuncA type="linear" slope={opacity} /></feComponentTransfer>
        <feBlend mode="overlay" in2="SourceGraphic" />
      </filter>
    </>
  );
}

const svgProps = { 'aria-hidden': true, focusable: 'false', preserveAspectRatio: 'xMidYMid slice' } as const;

/** Homepage masthead: intersecting architectural planes, upper right. */
export function MastheadArt({ className }: { className?: string }) {
  const u = useId().replace(/:/g, '');
  return (
    <svg viewBox="0 0 720 300" className={className} {...svgProps}>
      <defs>
        <linearGradient id={`${u}a`} x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor="#0f3d6e" /><stop offset="1" stopColor="#0b1119" />
        </linearGradient>
        <linearGradient id={`${u}b`} x1="0" y1="1" x2="1" y2="0">
          <stop offset="0" stopColor="#07565e" stopOpacity="0.9" /><stop offset="1" stopColor="#12b8b5" stopOpacity="0.55" />
        </linearGradient>
        <linearGradient id={`${u}c`} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stopColor="#1678d3" stopOpacity="0.55" /><stop offset="1" stopColor="#073b75" stopOpacity="0.1" />
        </linearGradient>
        <linearGradient id={`${u}fade`} x1="0" y1="0" x2="1" y2="0">
          <stop offset="0" stopColor="#000" /><stop offset="0.35" stopColor="#fff" />
        </linearGradient>
        <mask id={`${u}m`}><rect width="720" height="300" fill={`url(#${u}fade)`} /></mask>
        <Grain id={`${u}g`} opacity={0.12} />
      </defs>
      <g mask={`url(#${u}m)`} filter={`url(#${u}g)`}>
        <polygon points="250,300 470,0 720,0 720,300" fill={`url(#${u}a)`} />
        <polygon points="420,300 640,0 720,0 720,120 590,300" fill={`url(#${u}c)`} />
        <polygon points="520,300 720,30 720,300" fill={`url(#${u}b)`} />
        <polygon points="330,300 560,0 600,0 370,300" fill="#25d6d3" opacity="0.08" />
        <g stroke="#79c6f2" strokeOpacity="0.16" strokeWidth="1">
          <line x1="300" y1="300" x2="520" y2="0" />
          <line x1="470" y1="300" x2="690" y2="0" />
          <line x1="380" y1="210" x2="720" y2="210" />
          <line x1="452" y1="112" x2="720" y2="112" />
        </g>
        <rect x="612" y="148" width="54" height="2" fill="#25d6d3" opacity="0.8" />
      </g>
    </svg>
  );
}

function Frame({ u, children, from, to }: { u: string; children: React.ReactNode; from: string; to: string }) {
  return (
    <>
      <defs>
        <linearGradient id={`${u}bg`} x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor={from} /><stop offset="1" stopColor={to} />
        </linearGradient>
        <linearGradient id={`${u}band`} x1="0" y1="0" x2="1" y2="0">
          <stop offset="0" stopColor="#fff" stopOpacity="0" /><stop offset="0.5" stopColor="#fff" stopOpacity="0.07" /><stop offset="1" stopColor="#fff" stopOpacity="0" />
        </linearGradient>
        <Grain id={`${u}g`} />
      </defs>
      <g filter={`url(#${u}g)`}>
        <rect width="320" height="200" fill={`url(#${u}bg)`} />
        {children}
        <polygon points="120,200 270,0 330,0 180,200" fill={`url(#${u}band)`} />
      </g>
    </>
  );
}

/** Endpoint Systems: a workstation, azure blue on deep navy. */
export function EndpointArt({ className }: { className?: string }) {
  const u = useId().replace(/:/g, '');
  return (
    <svg viewBox="0 0 320 200" className={className} {...svgProps}>
      <defs>
        <linearGradient id={`${u}scr`} x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor="#269bf0" stopOpacity="0.85" /><stop offset="1" stopColor="#073b75" stopOpacity="0.9" />
        </linearGradient>
      </defs>
      <Frame u={u} from="#0d2a4a" to="#0b1119">
        <polygon points="40,170 320,120 320,200 40,200" fill="#0a1a2b" />
        <polygon points="118,58 252,36 262,126 128,148" fill="#0b1724" stroke="#79c6f2" strokeOpacity="0.35" />
        <polygon points="124,64 246,44 255,120 133,140" fill={`url(#${u}scr)`} />
        <polygon points="133,140 255,120 300,140 168,166" fill="#16324f" stroke="#79c6f2" strokeOpacity="0.25" />
        <g stroke="#f1f5f9" strokeOpacity="0.5" strokeWidth="2" strokeLinecap="round">
          <line x1="140" y1="82" x2="196" y2="73" /><line x1="140" y1="94" x2="220" y2="81" /><line x1="140" y1="106" x2="178" y2="100" />
        </g>
      </Frame>
    </svg>
  );
}

/** Core Infrastructure: server racks, deep teal on midnight blue. */
export function InfrastructureArt({ className }: { className?: string }) {
  const u = useId().replace(/:/g, '');
  const racks = [0, 1, 2];
  return (
    <svg viewBox="0 0 320 200" className={className} {...svgProps}>
      <Frame u={u} from="#0a2f3a" to="#0b1119">
        {racks.map((r) => {
          const x = 92 + r * 72;
          const top = 24 - r * 8;
          return (
            <g key={r}>
              <polygon points={`${x},${top} ${x + 58},${top - 6} ${x + 58},${190} ${x},${196}`} fill="#0b1a24" stroke="#12b8b5" strokeOpacity="0.28" />
              {Array.from({ length: 9 }, (_, i) => {
                const y = top + 12 + i * 18;
                return (
                  <g key={i}>
                    <polygon points={`${x + 6},${y} ${x + 52},${y - 5} ${x + 52},${y + 9} ${x + 6},${y + 14}`} fill="#102a36" />
                    <rect x={x + 10} y={y + 4.5 - i * 0} width="8" height="2" fill={i % 3 === 0 ? '#25d6d3' : '#12b8b5'} opacity={i % 3 === 0 ? 0.95 : 0.45} />
                  </g>
                );
              })}
            </g>
          );
        })}
      </Frame>
    </svg>
  );
}

/** Cloud Services: atmospheric light, cobalt and sky blue. */
export function CloudArt({ className }: { className?: string }) {
  const u = useId().replace(/:/g, '');
  return (
    <svg viewBox="0 0 320 200" className={className} {...svgProps}>
      <defs>
        <filter id={`${u}blur`}><feGaussianBlur stdDeviation="14" /></filter>
        <linearGradient id={`${u}sky`} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stopColor="#1678d3" stopOpacity="0.7" /><stop offset="1" stopColor="#0b1119" stopOpacity="0" />
        </linearGradient>
      </defs>
      <Frame u={u} from="#0c2f5c" to="#0b1119">
        <rect width="320" height="120" fill={`url(#${u}sky)`} />
        <g filter={`url(#${u}blur)`}>
          <ellipse cx="210" cy="96" rx="110" ry="28" fill="#79c6f2" opacity="0.35" />
          <ellipse cx="270" cy="70" rx="70" ry="20" fill="#f1f5f9" opacity="0.22" />
          <ellipse cx="170" cy="140" rx="130" ry="26" fill="#269bf0" opacity="0.28" />
          <ellipse cx="290" cy="150" rx="60" ry="18" fill="#79c6f2" opacity="0.2" />
        </g>
        <g stroke="#79c6f2" strokeOpacity="0.12">
          <line x1="150" y1="200" x2="300" y2="0" /><line x1="210" y1="200" x2="350" y2="10" />
        </g>
      </Frame>
    </svg>
  );
}

/** Security Operations: an access corridor of receding frames, teal and cool slate. */
export function SecurityArt({ className }: { className?: string }) {
  const u = useId().replace(/:/g, '');
  const frames = [0, 1, 2, 3, 4];
  return (
    <svg viewBox="0 0 320 200" className={className} {...svgProps}>
      <Frame u={u} from="#14303a" to="#0b1119">
        <polygon points="80,200 200,112 260,112 320,200" fill="#0d1d26" />
        {frames.map((i) => {
          const s = 1 - i * 0.17;
          const w = 150 * s, h = 168 * s;
          const cx = 232 - i * 6, by = 186 - i * 15;
          return (
            <rect key={i} x={cx - w / 2} y={by - h} width={w} height={h} fill="none"
              stroke={i === 0 ? '#87e1de' : '#4a6478'} strokeOpacity={0.55 - i * 0.07} strokeWidth={i === 0 ? 2 : 1.4} />
          );
        })}
        <rect x="219" y="72" width="10" height="56" fill="#12b8b5" opacity="0.18" />
        <rect x="221" y="96" width="6" height="2" fill="#25d6d3" />
      </Frame>
    </svg>
  );
}

export const DOMAIN_ART: Record<string, (p: { className?: string }) => React.JSX.Element> = {
  'endpoint-systems': EndpointArt,
  'core-infrastructure': InfrastructureArt,
  'cloud-services': CloudArt,
  'security-operations': SecurityArt,
};

/** The product mark: two intersecting bands at the brand angle. */
export function Mark({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 24 24" className={className} aria-hidden focusable="false">
      <rect x="0.5" y="0.5" width="23" height="23" rx="5" fill="var(--ah-surface)" stroke="var(--ah-border)" />
      <polygon points="5,19 11.5,5 15,5 8.5,19" fill="var(--ah-blue)" />
      <polygon points="10.5,19 17,5 19.5,5 13,19" fill="var(--ah-teal)" />
    </svg>
  );
}
