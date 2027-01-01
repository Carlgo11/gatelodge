// A software authenticator, so tests can produce valid ceremonies and then break one property.
import { createHash, generateKeyPairSync, type KeyObject, randomBytes, sign } from "node:crypto";
import type { AuthenticationResponseJSON, RegistrationResponseJSON } from "@simplewebauthn/server";

export const LOGIN_SITE = {
  loginOrigin: "https://id.example.test",
  rpId: "id.example.test",
  sessions: { absoluteMinutes: 480, idleMinutes: 30 },
};
const sha256 = (data: Buffer | string) => createHash("sha256").update(data).digest();

type Cbor = number | string | Buffer | Map<number | string, Cbor>;
function head(major: number, value: number): Buffer {
  if (value < 24) return Buffer.from([(major << 5) | value]);
  if (value < 256) return Buffer.from([(major << 5) | 24, value]);
  return Buffer.from([(major << 5) | 25, value >> 8, value & 255]);
}
function cbor(value: Cbor): Buffer {
  if (typeof value === "number") return value < 0 ? head(1, -1 - value) : head(0, value);
  if (typeof value === "string")
    return Buffer.concat([head(3, Buffer.byteLength(value)), Buffer.from(value)]);
  if (Buffer.isBuffer(value)) return Buffer.concat([head(2, value.length), value]);
  return Buffer.concat([
    head(5, value.size),
    ...[...value].flatMap(([k, v]) => [cbor(k), cbor(v)]),
  ]);
}

export interface Faults {
  origin?: string;
  rpId?: string;
  challenge?: string;
  type?: string;
  userVerified?: boolean;
  userHandle?: Buffer | null;
  signature?: "corrupt";
}

export class SoftAuthenticator {
  readonly id = randomBytes(32);
  private readonly privateKey: KeyObject;
  private readonly cose: Buffer;
  private handle: Buffer = randomBytes(32);

  /** Synced passkeys always report zero. Hardware keys usually count upwards. */
  constructor(
    public counter: number | null = null,
    private readonly synced = false,
  ) {
    const pair = generateKeyPairSync("ec", { namedCurve: "P-256" });
    this.privateKey = pair.privateKey;
    const { x = "", y = "" } = pair.publicKey.export({ format: "jwk" });
    this.cose = cbor(
      new Map<number, Cbor>([
        [1, 2],
        [3, -7],
        [-1, 1],
        [-2, Buffer.from(x, "base64url")],
        [-3, Buffer.from(y, "base64url")],
      ]),
    );
  }

  private data(faults: Faults, attested: boolean): Buffer {
    // The last one: it can be backed up, and is.
    const flags =
      0x01 |
      (faults.userVerified === false ? 0 : 0x04) |
      (attested ? 0x40 : 0) |
      (this.synced ? 0x18 : 0);
    const counter = Buffer.alloc(4);
    counter.writeUInt32BE(this.counter ?? 0);
    const length = Buffer.from([this.id.length >> 8, this.id.length & 255]);
    return Buffer.concat([
      sha256(faults.rpId ?? LOGIN_SITE.rpId),
      Buffer.from([flags]),
      counter,
      ...(attested ? [Buffer.alloc(16), length, this.id, this.cose] : []),
    ]);
  }
  private client(type: string, challenge: string, faults: Faults): Buffer {
    return Buffer.from(
      JSON.stringify({
        type: faults.type ?? type,
        challenge: faults.challenge ?? challenge,
        origin: faults.origin ?? LOGIN_SITE.loginOrigin,
        crossOrigin: false,
      }),
    );
  }

  private credential<Answer>(response: Answer) {
    const id = this.id.toString("base64url");
    return {
      id,
      rawId: id,
      type: "public-key" as const,
      clientExtensionResults: {},
      response,
    };
  }

  register(
    options: { challenge: string; user: { id: string } },
    faults: Faults = {},
  ): RegistrationResponseJSON {
    this.handle = Buffer.from(options.user.id, "base64url");
    const attestation = cbor(
      new Map<string, Cbor>([
        ["fmt", "none"],
        ["attStmt", new Map()],
        ["authData", this.data(faults, true)],
      ]),
    );
    return this.credential({
      clientDataJSON: this.client("webauthn.create", options.challenge, faults).toString(
        "base64url",
      ),
      attestationObject: attestation.toString("base64url"),
      transports: ["internal"],
    });
  }

  authenticate(options: { challenge: string }, faults: Faults = {}): AuthenticationResponseJSON {
    if (this.counter !== null) this.counter += 1;
    const data = this.data(faults, false);
    const client = this.client("webauthn.get", options.challenge, faults);
    const signature = sign("sha256", Buffer.concat([data, sha256(client)]), this.privateKey);
    if (faults.signature === "corrupt")
      signature[signature.length - 1] = (signature.at(-1) ?? 0) ^ 1;
    const handle = faults.userHandle === undefined ? this.handle : faults.userHandle;
    return this.credential({
      clientDataJSON: client.toString("base64url"),
      authenticatorData: data.toString("base64url"),
      signature: signature.toString("base64url"),
      ...(handle ? { userHandle: handle.toString("base64url") } : {}),
    });
  }
}
