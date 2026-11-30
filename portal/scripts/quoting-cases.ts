// The values the quoting fuzz test and the Windows hand test use: known-awkward values plus
// seeded random strings (reproducible). Synthetic test data only.

const CHARS = [...'abcXYZ019 _-.,:;/\\\'"`$@#%&*()[]{}<>|!?~^=+', '\u2018', '\u2019', '\u201C', '\u201D', '\u2013', '\u2014', 'é', '日', '\t'];

export const KNOWN_CASES = [
  'plain', 'two words', "it's", 'C:\\Program Files\\App', 'C:\\Temp\\', 'a;b', 'a|b', '$HOME', '$(whoami)', '`whoami`', '@array', 'a,b', 'x&y',
  '0x10', '1kb', '1e3', '1.0', '007', '+5', '%PATH%', '\u2019quoted\u2019', '\u201Cdouble\u201D', 'caf\u00e9', '\u65e5\u672c',
  '\u2013dash', '\u2014dash', 'a\u2013b', '*', '?', '[a]', '{}', '#hash', 'a#b', '~', '~user', '!', 'a b ', '-x',
];

function rng(seed: number) {
  let s = seed >>> 0;
  return () => ((s = (s * 1664525 + 1013904223) >>> 0) / 2 ** 32);
}

export function randomCases(n: number, seed: number): string[] {
  const r = rng(seed);
  const out: string[] = [];
  for (let i = 0; i < n; i++) {
    const len = 1 + Math.floor(r() * 12);
    let v = '';
    for (let j = 0; j < len; j++) v += CHARS[Math.floor(r() * CHARS.length)];
    out.push(v);
  }
  return out;
}

export function quotingCases(): string[] {
  return [...KNOWN_CASES, ...randomCases(300, 20261130)];
}
