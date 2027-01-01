import { AsyncLocalStorage } from "node:async_hooks";

const current = new AsyncLocalStorage<string>();
/** Everything recorded while this runs belongs to one request, and carries the reference its caller got. */
export const correlated = <T>(id: string, run: () => T): T => current.run(id, run);
/** The reference of this request, or a new one for work that no request began. */
export const correlation = (): string => current.getStore() ?? crypto.randomUUID();
