/** Prefix spreadsheet formulas so Excel and Sheets treat the cell as text. */
const FORMULA_PREFIX = /^[=+\-@]/;
const LEADING_IGNORABLE = /^[\u0000-\u0020\u007F\u00A0\uFEFF]+/;
const PLAIN_NUMBER = /^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?$/;
const PHONE_LIKE = /^\+?[\d().\s-]{7,}$/;

function digitCount(value: string): number {
  return (value.match(/\d/g) ?? []).length;
}

/** Negative numbers and phone numbers stay readable in a normal export. */
export function isHarmlessSpreadsheetValue(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed) return false;
  if (PLAIN_NUMBER.test(trimmed)) return true;
  return PHONE_LIKE.test(trimmed) && digitCount(trimmed) >= 7;
}

function firstSignificantChar(value: string): string {
  return value.replace(LEADING_IGNORABLE, "").charAt(0);
}

export function neutralizeSpreadsheetText(value: string): string {
  if (!value || isHarmlessSpreadsheetValue(value)) return value;
  const significant = firstSignificantChar(value);
  if (FORMULA_PREFIX.test(significant) || FORMULA_PREFIX.test(value.charAt(0))) return `'${value}`;
  return value;
}

/** Undo a neutralization prefix so a CSV export can be imported again. */
export function restoreSpreadsheetText(value: string): string {
  if (!value.startsWith("'")) return value;
  const rest = value.slice(1);
  return neutralizeSpreadsheetText(rest) === value ? rest : value;
}

export function csvEscape(value: string): string {
  const safe = neutralizeSpreadsheetText(value);
  if (/[",\r\n]/.test(safe)) return `"${safe.replace(/"/g, '""')}"`;
  return safe;
}

export function xmlEscape(value: string): string {
  return value
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/g, "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

/** Excel cell text limit is 32,767 characters. */
export function clampCell(value: string): string {
  const safe = neutralizeSpreadsheetText(value);
  if (safe.length <= 32767) return safe;
  return `${safe.slice(0, 32750)} [truncated]`;
}
