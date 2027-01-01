/// <reference lib="dom" />
type Child = Node | string | null | false | undefined;
type Props = Record<string, string | boolean | ((event: Event) => void) | undefined>;

/** Text only ever becomes text. Nothing here takes markup. */
export function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  props: Props = {},
  ...children: Child[]
): HTMLElementTagNameMap[K] {
  const element = document.createElement(tag);
  for (const [name, value] of Object.entries(props)) {
    if (typeof value === "function") element.addEventListener(name, value);
    else if (value === true) element.setAttribute(name, "");
    else if (typeof value === "string") element.setAttribute(name, value);
  }
  element.append(
    ...children.filter((child) => child !== null && child !== false && child !== undefined),
  );
  return element;
}
export const button = (text: string, look: string, press: () => void, label?: string) =>
  el("button", { type: "button", class: look, click: press, "aria-label": label }, text);
let fields = 0;
/** A name above whatever is filled in. */
export function field(name: string, input: HTMLElement, hint = ""): HTMLElement {
  input.id ||= `field-${++fields}`;
  const about = hint ? el("small", { id: `${input.id}-hint` }, hint) : null;
  if (about) input.setAttribute("aria-describedby", about.id);
  return el("div", { class: "field" }, el("label", { for: input.id }, name), input, about);
}
export function select(
  options: readonly (readonly [value: string, text: string])[],
  chosen: string,
  change: (value: string) => void,
  label?: string,
): HTMLSelectElement {
  const element = el("select", { "aria-label": label, change: () => change(element.value) });
  for (const [value, text] of options)
    element.append(new Option(text, value, false, value === chosen));
  return element;
}
