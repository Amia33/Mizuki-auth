export type LogLevel = "info" | "warn" | "error";

export type LogScalar = string | number | boolean | null;

export type LogFields = Record<string, LogScalar>;

export function logEvent(
  level: LogLevel,
  event: string,
  fields: LogFields = {},
): void {
  const record: LogFields = { level, event };
  for (const [key, value] of Object.entries(fields)) {
    if (key === "level" || key === "event") continue;
    if (
      typeof value === "string" ||
      typeof value === "number" ||
      typeof value === "boolean" ||
      value === null
    ) {
      record[key] = value;
    }
  }
  const line = JSON.stringify(record);
  if (level === "error") {
    console.error(line);
  } else if (level === "warn") {
    console.warn(line);
  } else {
    console.info(line);
  }
}
