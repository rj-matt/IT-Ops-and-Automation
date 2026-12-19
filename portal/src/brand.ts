import pkg from '../package.json';

export const BRAND = {
  product: 'Service Engine',
  organization: 'Bay Computing',
  version: pkg.version,
} as const;
