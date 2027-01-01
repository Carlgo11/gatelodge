import { type CDPSession, expect, type Page } from "@playwright/test";

export const DEMO = "https://demo.example.test";
export interface Claims {
  sub: string;
  sid: string;
  auth_time: number;
  iat: number;
  acr: string;
  amr: string[];
  "urn:sso:session_ref": string;
}

export interface Provider {
  sid: string;
  skip: boolean;
  lengths: number[];
  replayed: number[];
}

const authenticators = new WeakMap<Page, { cdp: CDPSession; authenticatorId: string }>();
/** Enrolls a new synthetic person. An earlier person's key on this page is taken away first. */
export async function enroll(page: Page) {
  const earlier = authenticators.get(page);
  const cdp = earlier?.cdp ?? (await page.context().newCDPSession(page));
  if (earlier)
    await cdp.send("WebAuthn.removeVirtualAuthenticator", {
      authenticatorId: earlier.authenticatorId,
    });
  else await cdp.send("WebAuthn.enable");
  const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  authenticators.set(page, { cdp, authenticatorId });
  await page.goto("https://id.example.test/enroll");
  await page.click("#enroll");
  await expect(page.locator("#status")).toHaveText(/verified|failed/);
  return page.locator("#status").textContent();
}
export async function result(page: Page) {
  return JSON.parse((await page.locator("#result").textContent()) ?? "");
}
/** Starts a sign-in that needs nothing from the person, and returns how it ended. */
export async function start(page: Page, query = "") {
  await page.goto(`${DEMO}/start${query}`);
  return result(page);
}
export async function signIn(
  page: Page,
  query = "",
): Promise<{ claims: Claims; codeReused: boolean; provider: Provider }> {
  await page.goto(`${DEMO}/start${query}`);
  await page.click("#signin");
  await page.waitForURL(`${DEMO}/callback**`);
  return result(page);
}
