// Brand artwork. The product mark is drawn in SVG; the Overview masthead and the four domain
// cards use supplied raster images (src/assets, WebP). All of it is decorative and hidden from
// assistive technology.
import endpointImage from '../assets/domains/endpoint-systems.webp';
import infrastructureImage from '../assets/domains/core-infrastructure.webp';
import cloudImage from '../assets/domains/cloud-services.webp';
import securityImage from '../assets/domains/security-operations.webp';
import heroImage from '../assets/hero.webp';

// Overview images (raster, supplied artwork): the masthead and one per operational domain. Bundled by Vite as
// separate files next to the app, so they load from disk (file://) and from any host.
export const HERO_IMAGE = heroImage;

export const DOMAIN_IMAGES: Record<string, string> = {
  'endpoint-systems': endpointImage,
  'core-infrastructure': infrastructureImage,
  'cloud-services': cloudImage,
  'security-operations': securityImage,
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
