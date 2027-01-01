import { expect, test } from "bun:test";
import { sourceKey } from "../src/web/limits.ts";

test("IPv6 sources count per /64 and IPv4 sources per address", () => {
  const same = ["2001:db8:1:2::1", "2001:DB8:1:2:ffff::9", "2001:db8:0001:0002:1:2:3:4"];
  expect(new Set(same.map(sourceKey))).toEqual(new Set(["2001:db8:1:2"]));
  expect(sourceKey("2001:db8::1")).toBe("2001:db8:0:0");
  expect(sourceKey("::1")).toBe("0:0:0:0");
  expect(sourceKey("64:ff9b::192.0.2.1")).toBe("64:ff9b:0:0");
  expect(sourceKey("1:2:3:4:5:6:192.0.2.1")).toBe("1:2:3:4");
  expect(sourceKey("198.51.100.7")).toBe("198.51.100.7");
  expect(sourceKey("::ffff:198.51.100.7")).toBe("198.51.100.7");
  expect(sourceKey("::FFFF:c633:6407")).toBe("198.51.100.7");
});
