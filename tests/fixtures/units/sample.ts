// A comment line
import { thing } from "./thing";

/* A block
   comment */
export class Basket {
  constructor(private items: number[], readonly owner: string) {}

  total(discount: number, tax?: number): number {
    let sum = 0;
    for (const item of this.items) {
      sum += item > 10 ? item : item * 2;
    }
    return (sum - discount) * (tax ?? 1);
  }
}

export function pick(values: string[]): string | undefined {
  return values.find((value) => value.length > 3 && value !== "skip");
}
