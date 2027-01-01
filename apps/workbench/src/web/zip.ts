const TABLE = Uint32Array.from({ length: 256 }, (_, at) => {
  let value = at;
  for (let bit = 0; bit < 8; bit++) value = value & 1 ? (value >>> 1) ^ 0xedb88320 : value >>> 1;
  return value;
});
const crc32 = (bytes: Uint8Array) => {
  let sum = ~0;
  for (const byte of bytes) sum = (sum >>> 8) ^ (TABLE[(sum ^ byte) & 255] ?? 0);
  return ~sum >>> 0;
};
const numbers = (...fields: [value: number, size: 2 | 4][]) =>
  fields.flatMap(([value, size]) =>
    Array.from({ length: size }, (_, at) => (value >>> (at * 8)) & 255),
  );

/** Files in one archive, as they are. The same files always give the same bytes. */
export function zip(files: readonly { name: string; text: string }[]): Uint8Array<ArrayBuffer> {
  const encode = new TextEncoder();
  const parts: Uint8Array[] = [];
  const index: Uint8Array[] = [];
  let at = 0;
  for (const file of files) {
    const [name, body] = [encode.encode(file.name), encode.encode(file.text)];
    // Version, names in UTF-8, stored, 1 January 1980, check sum, sizes.
    const about = numbers(
      [20, 2],
      [0x800, 2],
      [0, 2],
      [0, 2],
      [33, 2],
      [crc32(body), 4],
      [body.length, 4],
      [body.length, 4],
      [name.length, 2],
      [0, 2],
    );
    parts.push(Uint8Array.from([...numbers([0x04034b50, 4]), ...about]), name, body);
    index.push(
      Uint8Array.from([
        ...numbers([0x02014b50, 4], [20, 2]),
        ...about,
        ...numbers([0, 2], [0, 2], [0, 2], [0, 4], [at, 4]),
      ]),
      name,
    );
    at += 30 + name.length + body.length;
  }
  const size = index.reduce((sum, { length }) => sum + length, 0);
  const end = numbers(
    [0x06054b50, 4],
    [0, 2],
    [0, 2],
    [files.length, 2],
    [files.length, 2],
    [size, 4],
    [at, 4],
    [0, 2],
  );
  const all = [...parts, ...index, Uint8Array.from(end)];
  const whole = new Uint8Array(all.reduce((sum, { length }) => sum + length, 0));
  let to = 0;
  for (const part of all) {
    whole.set(part, to);
    to += part.length;
  }
  return whole;
}
