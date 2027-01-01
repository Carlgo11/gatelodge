import { readFileSync } from "node:fs";
import { expect, type Page, test } from "@playwright/test";
import { newcomer, OTHER, passkey, shoot, steward } from "../sso/helpers.ts";

const EXAMPLE = "/repo/examples/policies/application.yaml";
const button = (page: Page, name: string | RegExp) =>
  page.getByRole("button", { name, exact: true });
/** In the workspace, with a passkey. */
async function open(page: Page) {
  const me = await newcomer(page);
  await page.goto(OTHER);
  await page.getByRole("link", { name: "Sign in" }).click();
  await passkey(page).click();
  await expect(page.getByText("Import your policy files")).toBeVisible();
  return me;
}
const upload = (
  page: Page,
  files: Parameters<ReturnType<Page["locator"]>["setInputFiles"]>[0],
  id = "files",
) => page.locator(`#${id}`).setInputFiles(files);
const file = (name: string, text: string) => ({
  name,
  mimeType: "text/plain",
  buffer: Buffer.from(text),
});
const save = async (page: Page) => {
  await button(page, "Save rule").click();
  await expect(page.getByRole("dialog")).toBeHidden();
};

test("P3-2 someone without a grant gets no further than the sign-in", async ({ page }) => {
  const me = await newcomer(page);
  await steward("revoke", {
    groupId: me.otherGroup ?? "",
    version: me.otherVersion ?? "",
    grantId: me.otherGrant ?? "",
  });
  await page.goto(`${OTHER}/auth/login`);
  await passkey(page).click();
  await expect(page.getByText(/no access|not have access|may not/i).first()).toBeVisible();
  await page.goto(OTHER);
  await expect(page.getByRole("link", { name: "Sign in" })).toBeVisible();
  expect((await page.request.get(`${OTHER}/api/catalog`)).status()).toBe(401);
});

test("P3-3 the example is built from nothing, and decides the same as the file", async ({
  page,
}) => {
  test.slow();
  await open(page);
  await button(page, "Add rule: open, application").click();
  const dialog = page.getByRole("dialog");
  const about = (at: number) => dialog.getByLabel("What it is about").nth(at);
  const add = async (at: number, name: string, scope = dialog) => {
    await scope.getByRole("button", { name: "Add condition" }).last().click();
    await about(at).selectOption({ label: name });
  };
  await about(0).selectOption({ label: "Country" });
  await dialog.getByLabel("Country, comparison").selectOption({ label: "is one of" });
  for (const code of ["SE", "NO"]) {
    await dialog.getByLabel("Country, add a value").fill(code);
    await dialog.getByLabel("Country, add a value").press("Enter");
  }
  await add(1, "Managed device");
  await dialog.getByRole("button", { name: "Add alternatives" }).last().click();
  // The first alternative is a group of its own, the second one condition.
  const any = dialog.locator("li.group").first();
  await any.getByRole("button", { name: "Remove Sign-in method" }).first().click();
  await any.locator("select").first().selectOption({ label: "Passkey check" });
  await any.getByRole("button", { name: "Add a group" }).click();
  const all = any.locator("li.group");
  await all.getByLabel("What it is about").nth(0).selectOption({ label: "Weekday" });
  await all.getByLabel("What it is about").nth(1).selectOption({ label: "Time" });
  await save(page);
  for (const words of [
    "Country is Sweden or Norway",
    "Monday to Friday",
    "From 07:00 to 18:00",
    "Passkey check within the last 5 minutes",
  ])
    await expect(page.getByText(words)).toBeVisible();

  await upload(page, EXAMPLE, "others");
  await expect(dialog.getByText(/No difference in the \d+ cases/)).toBeVisible();
  await button(page, "Close").click();

  // What was built, tried by hand.
  const side = page.getByRole("complementary");
  await side.getByLabel("Signed in with").selectOption({ label: "Passkey" });
  await side.getByLabel("Time, UTC").fill("22:00");
  await side.getByLabel("Country").fill("SE");
  await side.getByLabel("Managed device").selectOption({ label: "Yes" });
  await button(page, "Try").click();
  await expect(side.getByText("Login service: Asks for the passkey")).toBeVisible();
  // An answer goes as soon as it is about something else.
  await side.getByLabel("Time, UTC").fill("21:00");
  await expect(side.getByText(/Login service:/)).toBeHidden();
  await button(page, "Try").click();
  await expect(side.getByText("Login service: Asks for the passkey")).toBeVisible();
  await side.getByRole("button", { name: "Keep as a test case" }).click();
  await dialog.getByLabel("Name").fill("late in the evening");
  await button(page, "Keep").click();
  await button(page, "Run all cases").click();
  await expect(side.getByText(/and 1 of your own/)).toBeVisible();
  await expect(side.getByText("Nothing wrong in the cases that were run")).toBeVisible();
  await shoot(page, "workspace");

  await button(page, "Export").click();
  const download = page.waitForEvent("download");
  await button(page, "Check and pack").click();
  const packed = await download;
  expect(packed.suggestedFilename()).toMatch(/^office_1_[0-9a-f]{64}\.zip$/);
  const bytes = readFileSync(await packed.path(), "latin1");
  for (const name of ["application.yaml", "generated_test.yaml", "cases_test.yaml"])
    expect(bytes).toContain(name);
});

test("P3-4 what was imported is exported with the same bytes, and a refusal changes nothing", async ({
  page,
}) => {
  await open(page);
  await upload(page, EXAMPLE);
  await expect(page.getByText("Country is Sweden or Norway")).toBeVisible();
  const draft = async () => {
    await button(page, "Export").click();
    const download = page.waitForEvent("download");
    await button(page, "Draft as it is").click();
    return readFileSync(await (await download).path());
  };
  expect((await draft()).includes(readFileSync(EXAMPLE))).toBe(true);

  await page.getByRole("button", { name: /^Edit: open/ }).click();
  const dialog = page.getByRole("dialog");
  for (const name of ["Remove Sweden", "Remove Norway"])
    await dialog.getByRole("button", { name }).click();
  await button(page, "Save rule").click();
  await expect(dialog.getByRole("alert")).toContainText("Give 1 to 300 values");
  await button(page, "Cancel").click();
  expect((await draft()).includes(readFileSync(EXAMPLE))).toBe(true);

  await page.getByRole("button", { name: /^Edit: open/ }).click();
  await dialog.getByRole("button", { name: "Remove Norway" }).click();
  await save(page);
  await expect(page.getByText("Country is Sweden", { exact: true })).toBeVisible();
  await expect(page.getByText("Changed in this page")).toBeVisible();
  await expect(page.getByRole("heading", { name: "Rules" })).toBeFocused();
  const side = page.getByRole("complementary");
  await button(page, "Try").click();
  await expect(side.getByText(/Login service:/)).toBeVisible();
  await button(page, "Undo").click();
  await expect(page.getByText("Country is Sweden or Norway")).toBeVisible();
  await expect(side.getByText(/Login service:/)).toBeHidden();
  await expect(button(page, "Undo")).toBeHidden();
  await expect(page.getByRole("heading", { name: "Rules" })).toBeFocused();

  // What can't be kept byte for byte is not taken.
  const odd = { name: "odd.yaml", mimeType: "text/plain", buffer: Buffer.from([0x61, 0xff]) };
  await upload(page, [odd]);
  await expect(page.getByText("odd.yaml is no text in UTF-8")).toBeVisible();
  await expect(page.getByText("Country is Sweden or Norway")).toBeVisible();

  // Nothing can be typed while a rule is being saved, because it would not be in it.
  await page.route("**/api/change", async (route) => {
    await new Promise((go) => setTimeout(go, 800));
    await route.continue();
  });
  await page.getByRole("button", { name: /^Edit: open/ }).click();
  await dialog.getByRole("button", { name: "Remove Norway" }).click();
  const fields = dialog.locator(".fields");
  await button(page, "Save rule").click();
  await expect(fields).toHaveAttribute("inert", "");
  await expect(dialog).toBeHidden();
  await page.unroute("**/api/change");
  await button(page, "Undo").click();
  await expect(page.getByText("Country is Sweden or Norway")).toBeVisible();

  // Escape does not drop what was filled in.
  await page.getByRole("button", { name: /^Edit: open/ }).click();
  await dialog.getByRole("button", { name: "Remove Norway" }).click();
  await page.keyboard.press("Escape");
  await expect(dialog.getByRole("alert")).toContainText("Not saved yet");
  await button(page, "Cancel").click();
  await expect(dialog).toBeHidden();
});

test("P3-1 a draft outlives the sign-in, and goes on after a new one", async ({
  page,
  context,
}) => {
  await open(page);
  await upload(page, EXAMPLE);
  await expect(page.getByText("Country is Sweden or Norway")).toBeVisible();
  await context.clearCookies({ domain: new URL(OTHER).host });
  const change = async () => button(page, "Allow with a grant: read, project").click();
  await change();
  await expect(page.getByText("Your draft is still here")).toBeVisible();
  const [other] = await Promise.all([
    context.waitForEvent("page"),
    page.getByRole("link", { name: "Sign in in another tab" }).click(),
  ]);
  await expect(other.getByText("Import your policy files")).toBeVisible();
  await change();
  await expect(page.getByText("An existing grant is enough.")).toBeVisible();
  await expect(page.getByText("Your draft is still here")).toBeHidden();
  await expect(page.getByText("Country is Sweden or Norway")).toBeVisible();
});

test("P3-7 what a file says never becomes part of the page", async ({ page }) => {
  await open(page);
  const text = readFileSync(EXAMPLE, "utf8")
    .replace('["SE", "NO"]', '["<img src=x onerror=canary()>"]')
    .replace("# An example", "# <script>canary()</script> An example");
  await upload(page, [file("application.yaml", text), file("odd.yaml", "<b>canary</b>: [")]);
  await expect(page.getByText('Country is "<img src=x onerror=canary()>"')).toBeVisible();
  await expect(page.getByText("This file can only be shown as it is")).toBeVisible();
  await button(page, "Source").first().click();
  await expect(page.getByRole("dialog").getByText("<script>canary()</script>")).toBeVisible();
  expect(await page.locator("img[src=x], main b, main script").count()).toBe(0);
  const headers = (await page.request.get(OTHER)).headers();
  expect(headers["content-security-policy"]).toContain("script-src 'self'");
});

test("P3-8 a rule is written with the keyboard alone, and leaving with it warns", async ({
  page,
}) => {
  await open(page);
  await button(page, "Add rule: open, application").press("Enter");
  const dialog = page.getByRole("dialog");
  await page.keyboard.press("Tab");
  await expect(dialog.getByLabel("What it is about")).toBeFocused();
  await dialog.getByLabel("What it is about").selectOption({ label: "Managed device" });
  await expect(dialog.getByLabel("What it is about")).toBeFocused();
  // Nothing outside the dialog can be reached while it is open.
  for (let i = 0; i < 12; i++) {
    await page.keyboard.press("Tab");
    expect(
      await page.evaluate(
        () =>
          ["BODY", ""].includes(document.activeElement?.tagName ?? "") ||
          Boolean(document.activeElement?.closest("dialog")),
      ),
    ).toBe(true);
  }
  await button(page, "Save rule").press("Enter");
  await expect(page.getByText("Managed device is yes")).toBeVisible();
  const asked = page.waitForEvent("dialog");
  await page.close({ runBeforeUnload: true });
  const question = await asked;
  expect(question.type()).toBe("beforeunload");
  // The browser can crash where it is closed with the question open.
  await question.accept();
});
