export function cx(...c: (string | false | null | undefined | 0)[]): string {
  return c.filter(Boolean).join(" ");
}
