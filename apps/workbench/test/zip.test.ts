import { expect, test } from "bun:test";
import { zip } from "../src/web/zip.ts";

test("P3-4 an archive holds each file as it is, where its index says", () => {
  const files = [
    { name: "a.yaml", text: "name: å\r\n" },
    { name: "b.yaml", text: "" },
  ];
  const bytes = zip(files);
  const view = new DataView(bytes.buffer);
  const end = bytes.length - 22;
  expect(view.getUint32(end, true)).toBe(0x06054b50);
  let at = view.getUint32(end + 16, true);
  for (const { name, text } of files) {
    expect(view.getUint32(at, true)).toBe(0x02014b50);
    const [sum, size, length] = [
      view.getUint32(at + 16, true),
      view.getUint32(at + 24, true),
      view.getUint16(at + 28, true),
    ];
    const start = view.getUint32(at + 42, true) + 30 + length;
    const body = bytes.slice(start, start + size);
    expect(new TextDecoder().decode(bytes.slice(start - length, start))).toBe(name);
    expect(new TextDecoder().decode(body)).toBe(text);
    expect(sum).toBe(Bun.hash.crc32(body));
    at += 46 + length;
  }
  expect(at).toBe(end);
});
