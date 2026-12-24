/** Weeks (ISO 8601), as telemetry counts them (SPEC.md § 5.10): `2026-W52`. */

const DAY_MS = 86_400_000;

/** Midnight, in UTC, of a day of the calendar; `month` from 1. */
export function dayAt(year: number, month: number, day: number): Date {
  const at = new Date(0);
  at.setUTCFullYear(year, month - 1, day); // not Date.UTC(), which reads 0 to 99 as 1900 to 1999
  return at;
}

/** The ISO 8601 week of a day in UTC. */
export function weekOfUtc(day: Date): string {
  // The week is that of its Thursday, and so is its year.
  const thursday = dayAt(day.getUTCFullYear(), day.getUTCMonth() + 1, day.getUTCDate());
  thursday.setUTCDate(thursday.getUTCDate() + 4 - (thursday.getUTCDay() || 7));
  const year = thursday.getUTCFullYear();
  const week = Math.floor((thursday.getTime() - dayAt(year, 1, 1).getTime()) / DAY_MS / 7) + 1;
  return `${String(year).padStart(4, "0")}-W${String(week).padStart(2, "0")}`;
}

/** The ISO 8601 week of a day, `2026-W52`, in this device's own time zone: `weekOf(new Date())` is the current one. */
export function weekOf(day: Date): string {
  return weekOfUtc(dayAt(day.getFullYear(), day.getMonth() + 1, day.getDate()));
}
