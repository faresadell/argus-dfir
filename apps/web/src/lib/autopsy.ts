// Advisory structural checks only. Preserve the exact input, even on a failed check.
function csvRows(text: string) {
  let width = 0,
    columns = 1,
    records = 0;
  let quoted = false,
    afterQuote = false,
    start = true;
  for (let i = 0; i <= text.length; i++) {
    const c = text[i];
    if (quoted) {
      if (c === '"') {
        if (text[i + 1] === '"') i++;
        else {
          quoted = false;
          afterQuote = true;
        }
      }
      continue;
    }
    if (c === "," || c === "\n" || c === "\r" || c === undefined) {
      if (c === ",") {
        if (++columns > 1024) throw Error("CSV exceeds 1024 columns.");
      } else if (!start || columns > 1) {
        if (!records) width = columns;
        if (width < 2 || columns !== width)
          throw Error(
            "Unexpected column count at CSV record " + (records + 1) + ".",
          );
        records++;
        columns = 1;
      }
      start = true;
      afterQuote = false;
    } else {
      if (afterQuote || (!start && c === '"'))
        throw Error("Invalid quote at CSV record " + (records + 1) + ".");
      quoted = c === '"';
      start = false;
    }
  }
  if (quoted) throw Error("Unclosed quoted CSV field.");
  if (records < 2) throw Error("Expected a CSV header and data.");
  return (
    records -
    1 +
    (records === 2 ? " data row · " : " data rows · ") +
    width +
    " columns"
  );
}

function bodyRows(text: string) {
  let count = 0;
  for (const line of text.split(/\r?\n/)) {
    if (!line.trim() || line.startsWith("#")) continue;
    const fields = line.split("|", 12);
    count++;
    if (
      fields.length !== 11 ||
      !fields[1] ||
      !fields[2] ||
      !fields[3] ||
      !/^(0|[a-f0-9]{32})$/i.test(fields[0] ?? "") ||
      !fields.slice(4, 7).every((v) => /^\d+$/.test(v)) ||
      !fields.slice(7).every((v) => /^-?\d+(\.\d+)?$/.test(v))
    )
      throw Error("Unexpected body file structure at record " + count + ".");
  }
  if (!count) throw Error("No body file records.");
  return (
    count +
    (count === 1 ? " body record · 11 fields" : " body records · 11 fields")
  );
}

export async function inspectExport(file: File, format: string) {
  if (file.size > 4 * 1024 * 1024) return "Structure not checked above 4 MiB.";
  try {
    const text = new TextDecoder("utf-8", { fatal: true }).decode(
      await file.arrayBuffer(),
    );
    if (text.includes("\0")) return "Structure not checked for binary text.";
    return (
      "Structure checked locally · " +
      (format === "CSV" ? csvRows(text) : bodyRows(text))
    );
  } catch (e) {
    return e instanceof Error && e.constructor === Error
      ? e.message
      : "Cannot read this export as UTF-8.";
  }
}
