/** "-ScanLan", "--scan-lan" and "ScanLan" all become "scanlan". */
export function normalizeName(name: string): string {
  return name.replace(/^-+/, '').replace(/-/g, '').toLowerCase();
}
