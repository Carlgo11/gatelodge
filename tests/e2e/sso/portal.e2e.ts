import { expect, type Page, test } from "@playwright/test";
import { openMenu } from "../enroll.ts";
import { Keys } from "../keys.ts";
import { ADMIN, DEMO, enroll, ID, newcomer, ownerIn, passkey, shoot } from "./helpers.ts";

/** Sends the open form, checks what the login site says, and confirms it there. */
async function confirm(page: Page, button: string, says: (string | RegExp)[], shot = "") {
  await page.getByRole("button", { name: button, exact: true }).click();
  await expect(page).toHaveURL(/^https:\/\/id\.example\.test\/confirm\?id=/);
  for (const text of says) await expect(page.locator("main")).toContainText(text);
  // Nothing else is offered.
  await expect(page.getByRole("button", { name: "Confirm with your passkey" })).toBeInViewport();
  await expect(page.getByRole("link", { name: "Cancel" })).toBeInViewport();
  await expect(page.getByRole("navigation")).toHaveCount(0);
  if (shot) await shoot(page, shot);
  await page.getByRole("button", { name: "Confirm with your passkey" }).click();
}

test("A03 S02 an owner invites someone, gives them access and takes it away, all in the browser", async ({
  page,
  browser,
}) => {
  test.setTimeout(120_000);
  page.setDefaultTimeout(15_000);
  const me = await ownerIn(page);
  await shoot(page, "1-people");
  const email = `kim-${crypto.randomUUID().slice(0, 8)}@example.test`;
  await page.goto(`${ADMIN}/people`);
  await page.getByRole("link", { name: "Invite someone" }).click();
  await page.getByLabel("Email address").fill(email);
  await page.getByLabel("Name", { exact: true }).fill("Kim Nyberg");
  await shoot(page, "2-invite");
  await confirm(page, "Review", [email, "Kim Nyberg"], "3-confirm-invite");
  const code = (await page.locator("#code").textContent()) ?? "";
  expect(code).toHaveLength(43);
  await expect(page).toHaveURL(/^https:\/\/admin\.example\.test\/changes\//);
  await shoot(page, "4-code");
  await page.context().grantPermissions(["clipboard-read", "clipboard-write"], { origin: ADMIN });
  await page.getByRole("button", { name: "Copy the code" }).click();
  await expect(page.getByRole("button", { name: "Copied" })).toBeVisible();
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(code);
  await page.getByRole("link", { name: "Done, go to this person" }).click();
  await expect(page.getByRole("heading", { name: "Kim Nyberg" })).toBeVisible();
  const kimPage = page.url();

  // Kim enrolls in a browser of their own, and has no access yet.
  const theirs = await (await browser.newContext()).newPage();
  await (await Keys.on(theirs)).use("kim");
  await enroll(theirs, code);
  const open = async () => {
    await theirs.goto(`${DEMO}/auth/login`);
    if (theirs.url().startsWith(ID)) await passkey(theirs).click();
    await expect(theirs).toHaveURL(new RegExp(`^${DEMO}`));
    return (await theirs.request.get(`${DEMO}/api/projects/staging`)).status();
  };
  expect(await open()).toBe(401);

  /** Reading in Demo until 2099. */
  const give = async () => {
    await page.getByRole("dialog").getByLabel("Demo, Staging: read").check();
    await page.locator("[name=validUntil]:visible").fill("2099-01-01T00:00");
    await page.locator("[name=reason]:visible").fill("Browser test");
  };
  const read = "Demo, Staging: read until 2099-01-01 00:00 UTC";
  const names = ["Readers", "Reviewers"].map(
    (name) => `${name} ${crypto.randomUUID().slice(0, 8)}`,
  );
  const [readers = "", reviewers = ""] = names;
  await page.goto(`${ADMIN}/groups`);
  await page.getByRole("button", { name: "New group" }).click();
  await page.getByLabel("Name", { exact: true }).fill(readers);
  await page.locator("#principalId").selectOption({ label: `Kim Nyberg (${email})` });
  await give();
  await shoot(page, "5-new-group");
  // Opening Demo was not ticked, and is said, because it comes along. One confirmation for all.
  const says = [readers, "Gains", "Demo until 2099-01-01 00:00 UTC", read, "Joins"];
  await confirm(page, "Review", says, "6-confirm-access");
  await expect(page.getByRole("heading", { name: readers })).toBeVisible();
  const groupPage = page.url();
  await expect(page.locator("#grants ~ ul")).toContainText("Demo, Staging: read");
  await expect(page.locator("#members ~ ul")).toContainText("Kim Nyberg");
  await shoot(page, "7-group");
  await expect.poll(open).toBe(200);
  // The same from Kim's page, which is also where it ends.
  await page.goto(kimPage);
  await page.getByRole("button", { name: "Give access" }).click();
  await give();
  await shoot(page, "7-give-access");
  // Without a group, and gone again as one thing.
  await confirm(page, "Review", ["Kim Nyberg", "Demo, Staging: read"]);
  await expect(page).toHaveURL(kimPage);
  await page.locator("summary", { hasText: "Demo" }).click();
  await expect(page.locator(".paths")).toContainText("Given directly");
  await shoot(page, "7-given-directly");
  await page.getByRole("button", { name: "End Demo, given directly" }).click();
  await page.locator("#access-end-reason").fill("Browser test");
  await confirm(page, "Review", ["End someone's access", "Demo, Staging: read"]);
  await expect(page).toHaveURL(kimPage);
  await page.locator("summary", { hasText: "Demo" }).click();
  await expect(page.locator(".paths")).not.toContainText("Given directly");
  // A group without anyone, from the application's page.
  await page.goto(`${ADMIN}/applications/demo/access`);
  await page.getByRole("button", { name: "Give a group access" }).click();
  await page.locator("#grant-group").selectOption("New group");
  await page.getByLabel("Group name").fill(reviewers);
  await give();
  await confirm(page, "Review", [reviewers, "Demo, Staging: read", "Nobody's access changes"]);
  await expect(page.locator("#groups ~ ul")).toContainText(reviewers);
  await page.goto(kimPage);
  await page.getByRole("button", { name: "Give access" }).click();
  const option = page.locator("#groupId option", { hasText: reviewers });
  await page.locator("#groupId").selectOption((await option.getAttribute("value")) ?? "");
  await expect(page.locator("#directly")).toBeHidden();
  await page.locator("[data-forever]:visible").check();
  await page.locator("#membership-reason").fill("Browser test");
  await confirm(page, "Review", ["Keeps", read, "Joins", reviewers]);
  await expect(page).toHaveURL(kimPage);

  // Taking one of two paths away changes nothing for Kim, and the page says so before and after.
  await page.goto(kimPage);
  // Everything is reached without a mouse.
  await page.locator("summary", { hasText: "Demo" }).focus();
  await page.keyboard.press("Enter");
  for (const name of names)
    await expect(page.locator(".paths").getByRole("link", { name })).toHaveCount(2);
  await shoot(page, "8-person");
  const adding = page.getByRole("button", { name: "Give access" });
  await adding.focus();
  await page.keyboard.press("Enter");
  await expect(page.getByLabel("Group", { exact: true })).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(adding).toBeFocused();
  await page.goto(groupPage);
  await page.getByRole("button", { name: "Remove Kim Nyberg" }).click();
  await expect(page.getByRole("dialog")).toContainText("Kim Nyberg");
  await page.getByRole("dialog").getByLabel("Reason").fill("Browser test");
  await page.getByRole("dialog").getByRole("button", { name: "Review", exact: true }).click();
  for (const text of ["Keeps", "Demo, Staging: read", "Leaves", readers])
    await expect(page.locator("main")).toContainText(text);
  // A passkey that does not recognize the person confirms nothing.
  const waiting = page.url();
  await me.keys.verifies(me.username, false);
  await page.getByRole("button", { name: "Confirm with your passkey" }).click();
  await expect(page.locator("#status")).not.toBeEmpty();
  await expect(page).toHaveURL(waiting);
  const unmade = await page.context().newPage();
  await unmade.goto(groupPage);
  await expect(unmade.locator("#members ~ ul")).toContainText("Kim Nyberg");
  await unmade.close();
  await me.keys.verifies(me.username, true);
  await page.getByRole("button", { name: "Confirm with your passkey" }).click();
  await expect(page).toHaveURL(groupPage);
  await expect(page.getByText("Nobody yet.")).toBeVisible();
  expect((await theirs.request.get(`${DEMO}/api/projects/staging`)).status()).toBe(200);

  await page.goto(kimPage);
  await expect(page.getByText("Open, Staging: read")).toBeVisible();
  await page.getByRole("button", { name: "Suspend", exact: true }).click();
  await page.locator('[id="person.suspend-reason"]').fill("Browser test");
  await confirm(
    page,
    "Review",
    ["Loses", "Demo, Staging: read", "once their suspension ends"],
    "9-confirm-suspension",
  );
  await expect(page).toHaveURL(kimPage);
  await expect(page.locator("main")).toContainText("Their account is suspended.");
  expect((await theirs.request.get(`${DEMO}/api/projects/staging`)).status()).toBe(401);
  await shoot(page, "10-suspended");
  await page.getByRole("button", { name: "End suspension" }).click();
  await page.locator('[id="person.resume-reason"]').fill("Browser test");
  await confirm(page, "Review", ["Gains", "Demo, Staging: read"]);
  await expect(page).toHaveURL(kimPage);
  await expect(page.getByText("Open, Staging: read")).toBeVisible();
  await expect.poll(open).toBe(200);

  await page.getByRole("button", { name: "Edit details" }).click();
  await page.getByLabel("Name", { exact: true }).fill("Kim Berg");
  await page.getByRole("dialog").getByLabel("Reason").fill("Browser test");
  await shoot(page, "10-edit");
  const renamed = ["Kim Berg, was Kim Nyberg", "Nobody's access changes"];
  await confirm(page, "Review", renamed, "10-confirm-edit");
  await expect(page.getByRole("heading", { name: "Kim Berg" })).toBeVisible();
  await expect(page.locator("#done")).toHaveText("Done: Change someone's details");
  await expect.poll(open).toBe(200);

  await page.getByRole("button", { name: "Remove for good" }).click();
  await page.locator('[id="person.remove-reason"]').fill("Browser test");
  await confirm(page, "Review", ["Loses", "Demo, Staging: read", "Leaves", reviewers]);
  await expect(page).toHaveURL(kimPage);
  // Its passkey opens nothing, and all that is left to do with this account is to erase the name.
  expect((await theirs.request.get(`${DEMO}/api/projects/staging`)).status()).toBe(401);
  await theirs.goto(`${DEMO}/auth/login`);
  await passkey(theirs).click();
  await expect(theirs.locator("#status")).not.toBeEmpty();
  await expect(theirs).toHaveURL(new RegExp(`^${ID}/login`));

  // A list too long to offer whole gets a field that searches the rest. This one is made to need it.
  await page.route(`${ADMIN}/groups`, async (route) => {
    const response = await route.fetch();
    const body = (await response.text()).replace(
      '<select id="principalId"',
      '<input id="find" type="search" data-finds="people" data-for="principalId" /><select id="principalId"',
    );
    await route.fulfill({ response, body });
  });
  await page.goto(`${ADMIN}/groups`);
  await page.getByRole("button", { name: "New group" }).click();
  await page.locator("#find").fill(me.username.toUpperCase());
  const offered = page.locator("#principalId option");
  await expect(offered).toHaveCount(2);
  await expect(offered.first()).toHaveText("Nobody yet");
  await expect(offered.last()).toContainText(me.username);
  await page.unroute(`${ADMIN}/groups`);

  await page.goto(`${ADMIN}/audit`);
  await expect(page.locator("summary", { hasText: me.username }).first()).toBeVisible();
  await expect(page.getByText("Access ended").first()).toBeVisible();
  await page.getByRole("searchbox").fill("Kim Berg");
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/q=Kim\+Berg/);
  await page.locator("summary", { hasText: "Suspended" }).first().click();
  await expect(page.locator("main details[open]")).toContainText(me.username);
  await shoot(page, "11-audit");
  // The reference of one event finds what else its request did, and days leave out the rest.
  const reference = await page
    .locator("main details[open] dl > div", { hasText: "Reference" })
    .locator("dd")
    .innerText();
  await page.getByRole("searchbox").fill(reference);
  await page.getByRole("button", { name: "Show" }).click();
  await expect(page.locator("summary", { hasText: "Suspended" })).toHaveCount(1);
  await page.goto(`${ADMIN}/audit`);
  await page.getByLabel("To", { exact: true }).fill("2020-01-01");
  await page.getByRole("button", { name: "Show" }).click();
  await expect(page.getByText("Nothing here.")).toBeVisible();
  await page.goto(`${ADMIN}/audit`);
  // What a person reads can be searched for, too.
  await page.getByRole("searchbox").fill("added to a group");
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/q=added/);
  await expect(page.locator("main summary").first()).toContainText("Added to a group");
  await page.getByLabel("Show").selectOption("Refusals");
  await expect(page).toHaveURL(/view=refusals/);

  // A refusal is said in the dialog it belongs to, not behind it.
  await page.goto(`${ADMIN}/groups`);
  await shoot(page, "12-groups");
  await page.getByRole("button", { name: "New group" }).click();
  await page.getByLabel("Name", { exact: true }).fill(readers);
  await give();
  await page.getByRole("button", { name: "Review", exact: true }).click();
  await expect(page.getByRole("dialog").getByRole("status")).toContainText("exists already");

  await page.goto(`${ADMIN}/applications`);
  await shoot(page, "13-applications");
  await page.getByRole("link", { name: "Demo", exact: true }).click();
  await shoot(page, "14-application");
  await page.getByRole("link", { name: "Access", exact: true }).click();
  await expect(page.locator("#groups ~ ul")).toContainText(readers);

  // Access can be given from here as well, and the change ends where it began.
  await page.getByRole("button", { name: "Give a group access" }).click();
  // Named with what it gives already.
  const theirGroup = page.locator("#grant-group option", { hasText: `${readers} (Demo` });
  await page.locator("#grant-group").selectOption((await theirGroup.getAttribute("value")) ?? "");
  await page.getByRole("dialog").getByLabel("Demo, Staging: deploy").check();
  await page.getByRole("dialog").getByLabel("No end date").check();
  await page.locator("#grant-reason").fill("Browser test");
  await confirm(page, "Review", [readers, "Demo, Staging: deploy"]);
  await expect(page).toHaveURL(`${ADMIN}/applications/demo/access`);
  await expect(page.locator("#groups ~ ul")).toContainText("Staging: deploy");
  const giveMe = async () => {
    await page.getByRole("button", { name: "Give someone access" }).click();
    await page
      .getByLabel("Person", { exact: true })
      .selectOption({ label: `${me.username} (${me.username}@example.test)` });
    await page.locator("#groupId").selectOption({
      label: `${readers} (Open, Staging: deploy, Staging: read; policies limit some of it)`,
    });
    await page.getByRole("dialog").getByLabel("No end date").check();
    await page.locator("#membership-reason").fill("Browser test");
  };
  await giveMe();
  await shoot(page, "15-give-someone");
  // Changing one's mind leads back here and changes nothing.
  const review = page.getByRole("button", { name: "Review", exact: true });
  await review.click();
  await page.getByRole("link", { name: "Cancel" }).click();
  await expect(page).toHaveURL(`${ADMIN}/applications/demo/access`);
  await expect(page.locator("#done")).toBeHidden();
  await giveMe();
  await confirm(page, "Review", ["Gains", "Demo, Staging: deploy"]);
  await expect(page).toHaveURL(`${ADMIN}/applications/demo/access`);

  // With that, an application can ask for a passkey for one exact deployment.
  await page.goto(`${DEMO}/auth/login`);
  await expect(page.locator("#state")).toHaveText("Signed in");
  const staging = page.locator("form[action='/projects/staging/deploy']");
  await staging.getByLabel("Version").fill("7.1");
  await staging.getByRole("button").click();
  await expect(page.getByRole("heading")).toHaveText("Confirm for Demo?");
  for (const text of ["deploy", "Staging", "7.1"])
    await expect(page.locator("main")).toContainText(text);
  await shoot(page, "16-confirm-operation");
  const id = new URL(page.url()).searchParams.get("id");
  // Going there without the confirmation deploys nothing.
  await page.goto(`${DEMO}/confirmed?operation=${id}`);
  await page.getByRole("button", { name: "Deploy now" }).click();
  await expect(page.locator("#error")).toContainText("Nothing was deployed");
  await page.goto(`${ID}/confirm?id=${id}`);
  await page.getByRole("button", { name: "Confirm with your passkey" }).click();
  await expect(page).toHaveURL(`${DEMO}/confirmed?operation=${id}`);
  await page.getByRole("button", { name: "Deploy now" }).click();
  await expect(page.getByText("Runs version 7.1")).toBeVisible();
  // PV11: what they ask for stands where access is given.
  await page.goto(`${ADMIN}/applications/demo/requirements`);
  await expect(page.locator("#requirements ~ ul")).toContainText("Only the grant");
  await expect(page.locator("#requirements ~ ul")).toContainText("Also needs A passkey check");
  await page.getByRole("link", { name: "See these policies" }).click();
  await expect(page.getByRole("main")).toContainText('Only what can apply to application "demo"');
  // PV1: the policies that just decided all this, and when the policy service last answered.
  await page.goto(`${ADMIN}/applications`);
  await page.getByRole("link", { name: "Policies" }).click();
  await expect(page).toHaveURL(`${ADMIN}/policies`);
  await expect(page.getByRole("main")).toContainText("Expected version r2");
  await expect(page.getByRole("main")).toContainText("Opening applications");
  await expect(page.getByRole("main")).not.toContainText("null");
  await expect(page.locator("main form, main button")).toHaveCount(0);
  await expect(page.getByRole("main")).toContainText("Last answered");
  // PV12: what the service was started with before.
  await page.getByText("Versions so far").click();
  await expect(page.locator(".versions li")).toHaveCount(1);
  await expect(page.locator(".versions li")).toContainText("First answered");
  await shoot(page, "19-policies");
  await page.getByText("Details").click();
  await expect(page.getByText("Not verified")).toBeVisible();
  await page.getByRole("link", { name: "project.yaml" }).click();
  await page.getByRole("button", { name: "Copy" }).click();
  await expect(page.getByRole("button", { name: "Copied" })).toBeVisible();
  const url = `${ADMIN}/policies/source/download?file=project.yaml`;
  const file = await (await page.request.get(url)).text();
  expect(file).toContain("apiVersion: api.cerbos.dev/v1");
  expect(await page.locator("#source").evaluate((code) => code.textContent)).toBe(file);
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(file);
  await shoot(page, "20-source");
  // The wizard ends in a file, and nothing else.
  await page.goto(`${ADMIN}/applications`);
  await page.getByRole("link", { name: "Connect an application" }).click();
  await page.getByLabel("Name people see").fill("Wiki");
  await page.getByLabel("Client ID").fill("Wiki");
  const callback = page.getByLabel("Where the application takes people back");
  await callback.fill("https://wiki.example.test/cb");
  await page.getByRole("button", { name: "Write the file" }).click();
  await expect(page.getByLabel("Client ID")).toHaveAttribute("aria-invalid", "true");
  await expect(callback).toHaveValue("https://wiki.example.test/cb");
  await page.getByLabel("Client ID").fill("wiki");
  await shoot(page, "21-connect");
  await page.getByRole("button", { name: "Write the file" }).click();
  await expect(page.locator(".file")).toContainText("serviceIdentity: wiki");
  await shoot(page, "22-connect-file");
  const downloading = page.waitForEvent("download");
  await page.getByRole("link", { name: "Download" }).click();
  expect((await downloading).suggestedFilename()).toBe("wiki.yaml");
  for (const view of ["configuration", "activity"]) {
    await page.goto(`${ADMIN}/applications/demo/${view}`);
    await shoot(page, `23-${view}`);
  }
  await page.goto(ADMIN);
  await shoot(page, "24-overview");
  await openMenu(page);
  await page.getByRole("link", { name: "My apps" }).click();
  await expect(page).toHaveURL(`${ID}/`);
  await expect(page.getByRole("link", { name: "Administration" })).toHaveAttribute("href", ADMIN);
  await shoot(page, "17-apps");
  await openMenu(page);
  await page.getByRole("link", { name: "My profile" }).click();
  await page.locator("[data-credential] summary").first().click();
  await shoot(page, "18-profile");
  await openMenu(page);
  await page.getByRole("link", { name: "Administration" }).first().click();
  await expect(page).toHaveURL(`${ADMIN}/overview`);
  await openMenu(page);
  await page.getByRole("button", { name: "Close administration" }).click();
  await expect(page).toHaveURL(`${ADMIN}/signed-out`);
  // It opens again without a prompt, because the login session lives.
  await page.goto(ADMIN);
  await expect(page).toHaveURL(`${ADMIN}/overview`);

  await page.goto(kimPage);
  await page.getByRole("button", { name: "Erase name and address" }).click();
  await confirm(page, "Review", ["Kim Berg", email, "can't be undone"], "11-confirm-erase");
  await expect(page).toHaveURL(kimPage);
  await expect(page.getByRole("heading", { name: /^Erased person/ })).toBeVisible();
  await expect(page.locator("main")).not.toContainText(email);
  await expect(page.getByText("Change this account")).toHaveCount(0);
  // The audit log goes on without the name.
  await page.goto(`${ADMIN}/audit?view=all&q=Kim+Berg`);
  await expect(page.locator("main")).not.toContainText("Suspended");
});

test("P05 someone who is no owner is told so, once, without a loop", async ({ page }) => {
  await newcomer(page);
  await page.goto(ADMIN);
  await passkey(page).click();
  await expect(page.getByRole("heading")).toHaveText("This account can't open Administration");
  await expect(page).toHaveURL(new RegExp(`^${ADMIN}/auth/callback`));
});

test("W1-1 W1-2 W1-3 the menu and the sections work with keys, on a phone, and up to signing out", async ({
  page,
}) => {
  page.setDefaultTimeout(15_000);
  const violations: string[] = [];
  page.on("console", (message) => {
    if (/content security policy/i.test(message.text())) violations.push(message.text());
  });
  await ownerIn(page);
  const menu = page.locator("summary[aria-label^=Account]");
  const closes = page.getByRole("button", { name: "Close administration" });
  await menu.focus();
  await page.keyboard.press("Enter");
  await expect(closes).toBeVisible();
  await shoot(page, "26-menu");
  await page.keyboard.press("Tab");
  await expect(page.getByRole("link", { name: "My profile" })).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(closes).toBeHidden();
  await expect(menu).toBeFocused();
  await menu.click();
  await page.getByRole("heading", { level: 1 }).click();
  await expect(closes).toBeHidden();
  // Leaving the menu with the keyboard closes it, or it would cover what has the focus now.
  await menu.click();
  await menu.focus();
  await page.keyboard.press("Shift+Tab");
  await expect(closes).toBeHidden();
  // The last entry can be reached on a phone held sideways.
  await page.setViewportSize({ width: 740, height: 300 });
  await menu.click();
  const last = page.getByRole("link", { name: "Sign out" });
  await last.scrollIntoViewIfNeeded();
  await expect(last).toBeInViewport({ ratio: 1 });
  await page.keyboard.press("Escape");
  await page.setViewportSize({ width: 1280, height: 720 });

  // Closing it a second time, in another tab, must not open it again.
  const second = await page.context().newPage();
  await second.goto(`${ADMIN}/people`);
  await openMenu(page);
  await closes.click();
  await expect(page).toHaveURL(`${ADMIN}/signed-out`);
  await openMenu(second);
  await second.getByRole("button", { name: "Close administration" }).click();
  await expect(second).toHaveURL(`${ADMIN}/signed-out`);
  await second.goto(`${ADMIN}/`);
  await second.close();
  await page.goto(ADMIN);

  const sections = page.getByRole("navigation", { name: "Administration" });
  await expect(sections.getByRole("link", { name: "Overview" })).toHaveAttribute(
    "aria-current",
    "page",
  );
  await sections.getByRole("link", { name: "System information" }).click();
  await expect(page.getByRole("main")).toContainText(`People sign in at${ID}`, {
    useInnerText: false,
  });
  await shoot(page, "27-system");
  await page.setViewportSize({ width: 360, height: 740 });
  await expect(sections).toHaveCount(0);
  await page.locator("summary.here").click();
  await shoot(page, "28-sections");
  await page.setViewportSize({ width: 360, height: 740 });
  await sections.getByRole("link", { name: "Groups" }).click();
  await expect(page).toHaveURL(`${ADMIN}/groups`);

  await openMenu(page);
  await page.getByRole("link", { name: "Sign out" }).click();
  await expect(page).toHaveURL(`${ID}/sign-out`);
  await shoot(page, "29-sign-out");
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page).toHaveURL(`${ID}/signed-out`);
  await shoot(page, "30-signed-out");
  // Administration is over as well, and asks for a passkey.
  await page.goto(`${ADMIN}/people`);
  await expect(page).toHaveURL(new RegExp(`^${ID}/login`));
  expect(violations).toEqual([]);
});
