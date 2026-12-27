export type SavedScan = { id: string; url: string; at: number };
export function saveScan(scan: { id: string; url: string }): void;
export function loadScan(): SavedScan | null;
export function clearScan(): void;
