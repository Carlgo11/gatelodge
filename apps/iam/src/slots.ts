/** Lets a few tasks run at once. Others wait their turn, first come first served. */
export class Slots {
  private running = 0;
  private readonly waiting: (() => void)[] = [];
  constructor(private readonly size: number) {}

  /** Running and waiting tasks. */
  get open(): number {
    return this.running + this.waiting.length;
  }
  async run<T>(task: () => Promise<T>): Promise<T> {
    if (this.running >= this.size) await new Promise<void>((resolve) => this.waiting.push(resolve));
    else this.running++;
    try {
      return await task();
    } finally {
      const next = this.waiting.shift();
      // The next task takes over this place.
      if (next) next();
      else this.running--;
    }
  }
}
