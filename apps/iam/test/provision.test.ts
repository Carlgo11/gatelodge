import { expect, test } from "bun:test";
import type { Config } from "../src/config.ts";
import { MissingSecret, provisionClients } from "../src/provision.ts";

const named = (clientId: string) => ({
  clientId,
  callbacks: [`https://${clientId}.example.test/cb`],
});
const config = {
  adminOrigin: "https://admin.example.test",
  clients: ["git", "wiki", "zoo"].map(named),
} as unknown as Config;

/** An issuer that remembers what was written. */
function issuer(...before: string[]) {
  const stored = new Map<string, object>(before.map((id) => [id, { client_id: id }]));
  const call = async (method: string, path: string, body?: object) => {
    const id = path.split("/")[3];
    if (!id && method === "GET") return Response.json([...stored.values()]);
    if (body) stored.set((body as { client_id: string }).client_id, body);
    const found = stored.get(id ?? (body as { client_id: string }).client_id);
    return found ? Response.json(found) : new Response(null, { status: 404 });
  };
  return { stored, call };
}

test("U1-2 a forgotten client secret affects only its own application", async () => {
  const { stored, call } = issuer("gone");
  const secretOf = async (clientId: string) => {
    if (clientId === "git") throw new MissingSecret("no client secret");
    return "x".repeat(32);
  };
  expect(await provisionClients(config, secretOf, call)).toEqual({
    registered: ["wiki", "zoo"],
    refused: ["git: no client secret"],
    waiting: [],
    removed: [],
    strangers: ["gone"],
  });
  expect([...stored.keys()].sort()).toEqual(["gone", "wiki", "zoo"]);
});

test("any other failure still stops at once", async () => {
  const { stored, call } = issuer();
  const secretOf = () => Promise.reject(new Error("unreadable"));
  await expect(provisionClients(config, secretOf, call)).rejects.toThrow("unreadable");
  expect(stored.size).toBe(0);
});

test("U2-5 the client of a disabled application stays, and that of a removed one is left alone", async () => {
  const { stored, call } = issuer("old", "gone");
  const states = { git: "disabled", old: "removed" } as Record<string, string>;
  const clients = ["git", "wiki", "old"].map((id) => ({
    ...named(id),
    state: states[id] ?? "enabled",
  }));
  const changed = { ...config, clients } as unknown as Config;
  const secretOf = async () => "x".repeat(32);
  expect(await provisionClients(changed, secretOf, call)).toEqual({
    ...{ registered: ["git", "wiki"], refused: [], waiting: [] },
    ...{ removed: ["old"], strangers: ["gone"] },
  });
  expect(stored.get("old")).toEqual({ client_id: "old" });
  // Without its secret a disabled one stops nothing.
  const without = async (clientId: string) => {
    if (clientId === "git") throw new MissingSecret("no client secret");
    return "x".repeat(32);
  };
  expect(await provisionClients(changed, without, call)).toMatchObject({
    ...{ registered: ["wiki"], refused: [], waiting: ["git: no client secret"] },
  });
});
