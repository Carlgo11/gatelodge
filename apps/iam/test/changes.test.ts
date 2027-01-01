import { expect, test } from "bun:test";
import { type Period, split } from "../src/changes.ts";

const DAYS = 10;
const day = (n: number) => new Date(Date.UTC(2030, 0, 1 + n)).toISOString();
/** Which days are covered. The first stands for now and the last for everything after. */
const periodsOf = (covered: boolean[]): Period[] => {
  const periods: Period[] = [];
  covered.forEach((on, n) => {
    if (on && !covered[n - 1]) periods.push([n === 0 ? null : day(n), null]);
    const open = periods.at(-1);
    if (!on && covered[n - 1] && open) open[1] = day(n);
  });
  return periods;
};

test("A03 splitting access into what stays and what goes loses no day", () => {
  for (let i = 0; i < 5000; i++) {
    const random = () => Array.from({ length: DAYS }, () => Math.random() < 0.5);
    const [had, has] = [random(), random()];
    const { inside, outside } = split(periodsOf(had), periodsOf(has));
    const covers = (periods: Period[], n: number) =>
      periods.some(([from, until]) => (!from || from <= day(n)) && (!until || until > day(n)));
    for (let n = 0; n < DAYS; n++) {
      const both = [covers(inside, n), covers(outside, n)];
      expect(both).toEqual([!!had[n] && !!has[n], !!had[n] && !has[n]]);
    }
  }
});
