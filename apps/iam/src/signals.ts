import type { SQL } from "bun";
import { z } from "zod";
import { contextOf, type MethodId } from "./authentication.ts";
import type { Tx } from "./runtime.ts";

/** The kinds of values a source may declare. */
const TYPES = {
  text: z.string(),
  number: z.number(),
  boolean: z.boolean(),
  texts: z.array(z.string()),
};
type Facts = Record<string, z.infer<(typeof TYPES)[keyof typeof TYPES]>>;
/** In characters of JSON. More could make the policy service refuse every question. */
const MAX_FACTS = 4096;

interface LocalTime {
  /** From 1 for Monday to 7 for Sunday. */
  weekday: number;
  hour: number;
  minute: number;
  zone: string;
}
export function localTime(at: Date, zone: string): LocalTime {
  const parts = new Intl.DateTimeFormat("en-GB", {
    timeZone: zone,
    hourCycle: "h23",
    weekday: "short",
    hour: "2-digit",
    minute: "2-digit",
  }).formatToParts(at);
  const part = (type: Intl.DateTimeFormatPartTypes) =>
    parts.find((entry) => entry.type === type)?.value ?? "";
  const weekday = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"].indexOf(part("weekday")) + 1;
  return { weekday, hour: Number(part("hour")), minute: Number(part("minute")), zone };
}

/**
 * What a policy may weigh besides grants. A rule that names one nobody supplied is
 * skipped. Policies hold only rules that allow (see policy.ts), so that denies.
 */
export interface Signals {
  /** The server's clock, in UTC. */
  now: string;
  /** The same moment where the organization is. The policy service has no time zones of its own. */
  local: LocalTime;
  signIn: { method: MethodId; time: string };
  [source: string]: string | LocalTime | Facts;
}
interface SignalSubject {
  principalId: string;
  sessionId: string;
  clientId: string;
  now: Date;
}
const words = z.string().regex(/^[^\p{C}\p{Zl}\p{Zp}"]{1,200}$/u);
const declaration = z.strictObject({
  name: z.string().regex(/^[a-z][A-Za-z0-9]{0,31}$/),
  /** Who is the authority for these facts, for whoever reviews a policy. */
  provider: z.string().min(1).max(200),
  /** How old an observation may be. An older one counts as missing. */
  maxAgeSeconds: z
    .int()
    .positive()
    .max(366 * 24 * 60 * 60),
  /** Every fact the source can supply. One that is not optional has to be in every answer. */
  attributes: z
    .record(
      z.string().regex(/^[a-z][A-Za-z0-9]{0,31}$/),
      z.strictObject({
        type: z.enum(Object.keys(TYPES) as (keyof typeof TYPES)[]),
        optional: z.boolean().optional(),
        /** For people who read or write a policy. Without one they see source.fact. */
        name: words.optional(),
        hint: words.optional(),
        /** What the values mean that are known beforehand, such as countries. Others stay possible. */
        values: z.record(z.string(), words).optional(),
        /** Values that say nothing, such as a code for an unknown country. Exclusions refuse them. */
        unknown: z.array(z.string().min(1)).optional(),
      }),
    )
    .refine((attributes) => Object.keys(attributes).length > 0),
});
interface Observation {
  observedAt: Date;
  facts: Facts;
}
/**
 * One further kind of evidence, such as a country or device posture. It answers from facts the
 * service verified itself, never from what an application or browser claims. It answers null when it
 * knows nothing. An answer that is too old, or not as declared, is left out whole. There are no
 * default values, because one could let people in.
 */
export interface SignalSource extends Readonly<z.infer<typeof declaration>> {
  read(subject: SignalSubject): Promise<Observation | null>;
}
export interface SignalSettings {
  /** Evidence beyond the clock and the sign-in. None exists yet. */
  sources?: readonly SignalSource[];
  /** An IANA name, such as Europe/Stockholm. */
  timeZone?: string;
}
const SOURCE_TIMEOUT = 500;
/** The moment asked about is read before the source answers. */
const MAX_AHEAD = 2 * SOURCE_TIMEOUT;
const RESERVED = ["now", "local", "signIn"];
const isText = (type: string) => type === "text" || type === "texts";

/** Refuses at startup an incomplete declaration, and what would let one source speak for another. */
export function checkSources(sources: readonly SignalSource[]): void {
  for (const { read: _, ...declared } of sources) declaration.parse(declared);
  for (const { name, attributes } of sources)
    for (const [fact, { type, values, unknown }] of Object.entries(attributes))
      if ((values || unknown) && !isText(type))
        throw new Error(`${name}.${fact}: only texts can have names and unknown values`);
  const names = sources.map((source) => source.name);
  if (new Set([...names, ...RESERVED]).size !== names.length + RESERVED.length)
    throw new Error("Signal sources need names of their own");
}

/** What the source declared and nothing else, or an error. */
function observationOf({ attributes, maxAgeSeconds }: SignalSource, now: Date, answer: unknown) {
  const facts = z.strictObject(
    Object.fromEntries(
      Object.entries(attributes).map(([name, { type, optional }]) => [
        name,
        optional ? TYPES[type].optional() : TYPES[type],
      ]),
    ),
  );
  const observation = z.strictObject({ observedAt: z.date(), facts }).parse(answer);
  const age = now.getTime() - observation.observedAt.getTime();
  if (age > maxAgeSeconds * 1000 || age < -MAX_AHEAD) throw new Error("not observed in time");
  return observation.facts as Facts;
}

async function ask(source: SignalSource, subject: SignalSubject): Promise<Facts | null> {
  let timer: Timer | undefined;
  const late = new Promise<null>((resolve) => {
    timer = setTimeout(resolve, SOURCE_TIMEOUT, null);
  });
  try {
    const answer = await Promise.race([source.read(subject), late]);
    const facts = observationOf(source, subject.now, answer);
    return JSON.stringify(facts).length > MAX_FACTS ? null : facts;
  } catch {
    // Missing, so rules that need it do not match. Others go on.
    return null;
  } finally {
    clearTimeout(timer);
  }
}

export async function readSignals(
  sql: SQL | Tx,
  { sources = [], timeZone = "UTC" }: SignalSettings,
  subject: SignalSubject,
  eventId: string,
): Promise<Signals> {
  const [event] = await sql`SELECT * FROM iam.authentication_events
    WHERE id = ${eventId} AND principal_id = ${subject.principalId}`;
  const { method, time } = contextOf(event);
  const signals: Signals = {
    now: subject.now.toISOString(),
    local: localTime(subject.now, timeZone),
    signIn: { method, time: time.toISOString() },
  };
  const answers = await Promise.all(sources.map((source) => ask(source, subject)));
  sources.forEach(({ name }, i) => {
    const answer = answers[i];
    if (answer) signals[name] = answer;
  });
  return signals;
}
