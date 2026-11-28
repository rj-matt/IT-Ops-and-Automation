import pkg from '../package.json';

// Product identity, in one place. The organization name is shown in the sidebar footer only.
// NOTE: the deployed site is public (GitHub Pages); see ARCHITECTURE.md before publishing.
export const BRAND = {
  product: 'Automation Hub',
  organization: 'Bay Computing',
  version: pkg.version,
} as const;
