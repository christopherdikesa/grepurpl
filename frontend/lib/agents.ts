/** Mascot artwork from the grepurpl site. */
const FILE: Record<string, string> = { red: "red", blue: "blue", green: "green", yellow: "yellow" };

export function agentImg(key: string): string {
  return `/landing/${FILE[key] ?? "yellow"}.webp`;
}
