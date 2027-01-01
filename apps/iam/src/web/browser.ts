/// <reference lib="dom" />
/** What the browser scripts of both sites share. It imports nothing. */
const csrf = document.querySelector<HTMLMetaElement>('meta[name="csrf"]')?.content ?? "";
export const outcome = document.querySelector("#status") as HTMLElement;

export class Failure extends Error {
  constructor(
    message: string,
    readonly code = "",
  ) {
    super(message);
  }
}

export async function send<T>(
  path: string,
  body: unknown,
  messages: Record<string, string>,
): Promise<T> {
  const response = await fetch(path, {
    method: "POST",
    headers: { "content-type": "application/json", "x-csrf-token": csrf },
    body: JSON.stringify(body),
  });
  const answer = await response.json().catch(() => ({}));
  if (response.ok) return answer;
  const reference = answer.correlationId ? ` Reference: ${answer.correlationId}` : "";
  const message = messages[answer.error] ?? "Something went wrong. Try again.";
  throw new Failure(message + reference, answer.error);
}

/** Nothing else can be pressed until the returned function is called. */
export function hold(element: HTMLElement): () => void {
  // Methods the destination does not accept stay disabled.
  const buttons = [...document.querySelectorAll<HTMLButtonElement>("button:not(:disabled)")];
  for (const button of buttons) button.disabled = true;
  element.ariaBusy = "true";
  return () => {
    for (const button of buttons) button.disabled = false;
    element.ariaBusy = null;
  };
}
