import { isIPv6 } from "node:net";

/** One IPv6 customer usually holds a whole /64, so all of it counts as one source. */
export function sourceKey(address: string): string {
  if (!isIPv6(address)) return address;
  // An IPv4 visitor as a dual-stack listener reports it.
  const mapped = /^\[::ffff:([0-9a-f]+):([0-9a-f]+)\]$/.exec(
    new URL(`http://[${address.split("%")[0]}]`).host,
  );
  if (mapped) {
    const [high = 0, low = 0] = mapped.slice(1).map((group) => Number.parseInt(group, 16));
    return [high >> 8, high & 255, low >> 8, low & 255].join(".");
  }
  const [head = "", tail] = address.toLowerCase().split("%")[0]?.split("::") ?? [];
  const left = head ? head.split(":") : [];
  const right = tail ? tail.split(":") : [];
  // An embedded IPv4 address fills two groups, always in the last 32 bits.
  const width = left.length + right.length + (address.includes(".") ? 1 : 0);
  const groups = tail === undefined ? left : [...left, ...Array(8 - width).fill("0"), ...right];
  return groups
    .slice(0, 4)
    .map((group) => Number.parseInt(group, 16).toString(16))
    .join(":");
}

/** Counts attempts per key in fixed one-minute windows. Memory is bounded. */
export class AttemptLimit {
  private window = 0;
  private counts = new Map<string, number>();
  constructor(
    private readonly perMinute: number,
    private readonly maxKeys = 10_000,
  ) {}

  allow(key: string, now: Date): boolean {
    const window = Math.floor(now.getTime() / 60_000);
    if (window !== this.window) {
      this.window = window;
      this.counts.clear();
    }
    const used = this.counts.get(key) ?? 0;
    // Forget the oldest source when full. A shared bucket would let one attacker block newcomers.
    if (used === 0 && this.counts.size >= this.maxKeys)
      this.counts.delete(this.counts.keys().next().value as string);
    this.counts.set(key, used + 1);
    return used < this.perMinute;
  }
}
