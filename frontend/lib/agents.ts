/** Mascot artwork from the grepurpl site (green team = the frog). */
const FILE: Record<string, string> = { red: "red", blue: "blue", green: "frog", yellow: "yellow" };

export function agentImg(key: string): string {
  return `/grepurpl/assets/${FILE[key] ?? "yellow"}-c.webp`;
}
