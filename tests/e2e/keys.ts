import type { CDPSession, Page } from "@playwright/test";

interface Key {
  transport: "internal" | "usb";
  isUserVerified: boolean;
  /** Only while it is plugged in. */
  authenticatorId?: string;
  /** As the browser describes them. */
  credentials: {
    credentialId: string;
    isResidentCredential: boolean;
    privateKey: string;
    signCount: number;
  }[];
}

/**
 * Passkeys of one person, who plugs in only the one they use. With several plugged in, Chrome's
 * simulated keys refuse about one prompt in five by themselves, also on an empty page.
 */
export class Keys {
  private readonly keys = new Map<string, Key>();
  private constructor(private readonly cdp: CDPSession) {}
  static async on(page: Page) {
    const cdp = await page.context().newCDPSession(page);
    await cdp.send("WebAuthn.enable");
    return new Keys(cdp);
  }
  async use(name: string, transport: Key["transport"] = "usb") {
    const key = this.keys.get(name) ?? { transport, isUserVerified: true, credentials: [] };
    this.keys.set(name, key);
    for (const other of this.keys.values()) if (other !== key) await this.unplug(other);
    if (key.authenticatorId) return;
    const { authenticatorId } = await this.cdp.send("WebAuthn.addVirtualAuthenticator", {
      options: {
        protocol: "ctap2",
        transport: key.transport,
        hasResidentKey: true,
        hasUserVerification: true,
        isUserVerified: key.isUserVerified,
      },
    });
    key.authenticatorId = authenticatorId;
    for (const known of key.credentials)
      await this.cdp.send("WebAuthn.addCredential", { authenticatorId, credential: known });
  }
  private async unplug(key: Key) {
    const { authenticatorId } = key;
    if (!authenticatorId) return;
    const { credentials } = await this.cdp.send("WebAuthn.getCredentials", { authenticatorId });
    key.credentials = credentials;
    await this.cdp.send("WebAuthn.removeVirtualAuthenticator", { authenticatorId });
    delete key.authenticatorId;
  }
  /** What a key does when the person does not identify themselves to it. */
  async verifies(name: string, isUserVerified: boolean) {
    const key = this.keys.get(name);
    if (!key) throw new Error(`no passkey ${name}`);
    key.isUserVerified = isUserVerified;
    const { authenticatorId } = key;
    if (authenticatorId)
      await this.cdp.send("WebAuthn.setUserVerified", { authenticatorId, isUserVerified });
  }
}
