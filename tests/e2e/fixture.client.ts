/// <reference lib="dom" />
import { startAuthentication, startRegistration } from "@simplewebauthn/browser";

const status = document.querySelector("#status") as HTMLElement;
async function post(path: string, body?: unknown) {
  const response = await fetch(path, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body ?? {}),
  });
  if (!response.ok) throw new Error(await response.text());
  return response.json();
}
const on = (id: string, action: () => Promise<void>) =>
  document.querySelector(id)?.addEventListener("click", () => {
    action().catch((error) => {
      status.textContent = `failed ${error}`;
    });
  });

on("#enroll", async () => {
  const response = await startRegistration({ optionsJSON: await post("/register/options") });
  status.textContent = JSON.stringify(await post("/register/verify", response));
});
on("#signin", async () => {
  const response = await startAuthentication({ optionsJSON: await post("/signin/options") });
  const loginChallenge = new URLSearchParams(location.search).get("login_challenge");
  const { next } = await post("/signin/verify", { response, loginChallenge });
  location.assign(next);
});
