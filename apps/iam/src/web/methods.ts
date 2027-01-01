import { METHOD_IDS, type MethodId } from "../authentication.ts";

/** How the login page describes a method. The server decides separately what it accepts. */
interface Row {
  id: string;
  label: string;
  description: string;
}
export interface OfferedMethod extends Row {
  usable: boolean;
}

/** client.ts has the matching action for each. */
const ROWS: Record<MethodId, Omit<Row, "id">> = {
  passkey: { label: "Passkey", description: "Use this device, your phone or a security key" },
  password: { label: "Password and code", description: "Use a code from your authenticator app" },
};
const known: Row[] = METHOD_IDS.map((id) => ({ id, ...ROWS[id] }));

/** All methods, with those the destination does not accept marked as unusable. */
export const offered = (
  accepted: readonly string[],
  enabled: readonly string[] = METHOD_IDS,
  rows = known,
): OfferedMethod[] =>
  rows
    .filter((row) => enabled.includes(row.id))
    .map((row) => ({ ...row, usable: accepted.includes(row.id) }));
