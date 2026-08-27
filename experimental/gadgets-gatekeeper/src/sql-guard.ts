/**
 * SQL guards for tool-supplied statements.
 *
 * `SqlStorage.exec()` runs every semicolon-separated statement in the string
 * it is given, so a prefix check such as `startsWith("SELECT")` is not a
 * read-only guard: `SELECT 1; UPDATE customers SET tier = 'Gold'` passes it
 * and writes. These helpers tokenize the statement — string literals, quoted
 * identifiers and comments are masked out — so that statement boundaries and
 * keywords are recognised for what they are, then enforce a single statement
 * of the expected kind.
 */

const READ_STARTS = ["SELECT", "WITH"];
const WRITE_STARTS = ["INSERT", "UPDATE", "DELETE"];

// Anything that can change data, schema or storage. Rejected outright in read
// statements, and (except for the leading verb) in write statements too.
const FORBIDDEN_IN_READS = [
  "INSERT",
  "UPDATE",
  "DELETE",
  "REPLACE",
  "CREATE",
  "DROP",
  "ALTER",
  "TRUNCATE",
  "ATTACH",
  "DETACH",
  "PRAGMA",
  "VACUUM",
  "REINDEX",
  "ANALYZE",
  "BEGIN",
  "COMMIT",
  "ROLLBACK",
  "SAVEPOINT",
  "RELEASE",
  "RETURNING"
];

export class SqlGuardError extends Error {}

/**
 * Returns a copy of `sqlText` with the contents of string literals, quoted
 * identifiers and comments replaced by spaces, preserving offsets. Throws when
 * a literal or block comment is left unterminated, since the remainder of such
 * a string cannot be reasoned about.
 */
function maskLiteralsAndComments(sqlText: string): string {
  const out = sqlText.split("");
  let i = 0;
  while (i < sqlText.length) {
    const ch = sqlText[i];
    const next = sqlText[i + 1];

    if (ch === "-" && next === "-") {
      while (i < sqlText.length && sqlText[i] !== "\n") {
        out[i] = " ";
        i++;
      }
      continue;
    }

    if (ch === "/" && next === "*") {
      const end = sqlText.indexOf("*/", i + 2);
      if (end === -1) throw new SqlGuardError("Unterminated block comment.");
      for (let j = i; j < end + 2; j++) out[j] = " ";
      i = end + 2;
      continue;
    }

    if (ch === "'" || ch === '"' || ch === "`") {
      const quote = ch;
      let j = i + 1;
      let closed = false;
      while (j < sqlText.length) {
        if (sqlText[j] === quote) {
          // Doubled quote is an escaped quote, not a terminator.
          if (sqlText[j + 1] === quote) {
            out[j] = " ";
            out[j + 1] = " ";
            j += 2;
            continue;
          }
          closed = true;
          break;
        }
        out[j] = " ";
        j++;
      }
      if (!closed) throw new SqlGuardError("Unterminated string literal.");
      i = j + 1;
      continue;
    }

    if (ch === "[") {
      const end = sqlText.indexOf("]", i + 1);
      if (end === -1) {
        throw new SqlGuardError("Unterminated quoted identifier.");
      }
      for (let j = i + 1; j < end; j++) out[j] = " ";
      i = end + 1;
      continue;
    }

    i++;
  }
  return out.join("");
}

function assertSingleStatement(sqlText: string, masked: string) {
  const lastMeaningful = masked.replace(/\s+$/, "").length;
  for (let i = 0; i < masked.length; i++) {
    if (masked[i] !== ";") continue;
    // A single trailing semicolon is fine; anything after it is a second
    // statement.
    if (i !== lastMeaningful - 1) {
      throw new SqlGuardError(
        "Only one SQL statement is allowed — remove the ';' and " +
          "anything after it."
      );
    }
  }
  if (sqlText.trim().length === 0) {
    throw new SqlGuardError("Empty SQL statement.");
  }
}

function keywords(masked: string): string[] {
  return masked.toUpperCase().match(/[A-Z_][A-Z0-9_]*/g) ?? [];
}

function firstKeyword(masked: string): string {
  return keywords(masked)[0] ?? "";
}

/**
 * Validates a statement that must only read: exactly one statement, starting
 * with SELECT (or a WITH ... SELECT), containing no write keywords anywhere.
 * Returns the statement without its trailing semicolon.
 */
export function assertReadOnlyStatement(sqlText: string): string {
  const masked = maskLiteralsAndComments(sqlText);
  assertSingleStatement(sqlText, masked);

  const start = firstKeyword(masked);
  if (!READ_STARTS.includes(start)) {
    throw new SqlGuardError("Only SELECT statements are allowed.");
  }
  const found = keywords(masked).find((word) =>
    FORBIDDEN_IN_READS.includes(word)
  );
  if (found !== undefined) {
    throw new SqlGuardError(`Read-only query may not contain '${found}'.`);
  }
  return sqlText.trim().replace(/;$/, "").trim();
}

/**
 * Validates a statement that will be queued for approval and later executed:
 * exactly one INSERT/UPDATE/DELETE, with no smuggled second statement and no
 * schema or transaction control. Returns the statement without its trailing
 * semicolon.
 */
export function assertSingleMutationStatement(sqlText: string): string {
  const masked = maskLiteralsAndComments(sqlText);
  assertSingleStatement(sqlText, masked);

  const words = keywords(masked);
  const start = words[0] ?? "";
  if (!WRITE_STARTS.includes(start)) {
    throw new SqlGuardError(
      "Only a single INSERT, UPDATE or DELETE statement is allowed."
    );
  }
  const found = words
    .slice(1)
    .find(
      (word) =>
        FORBIDDEN_IN_READS.includes(word) && !WRITE_STARTS.includes(word)
    );
  if (found !== undefined) {
    throw new SqlGuardError(`Mutation may not contain '${found}'.`);
  }
  return sqlText.trim().replace(/;$/, "").trim();
}
