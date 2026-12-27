// The anonymous scan a visitor started. It survives refresh, sign-up and OAuth redirects.
const KEY = 'gp-public-scan';
const DAY = 864e5;

export function saveScan(scan) {
  try { localStorage.setItem(KEY, JSON.stringify({ ...scan, at: Date.now() })); } catch {}
}
export function loadScan() {
  try {
    const s = JSON.parse(localStorage.getItem(KEY));
    return s && typeof s.id === 'string' && Date.now() - s.at < DAY ? s : null;
  } catch { return null; }
}
export function clearScan() {
  try { localStorage.removeItem(KEY); } catch {}
}
