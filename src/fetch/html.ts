// Everything inside these elements is not page text.
const DROP_BLOCKS = ["head", "script", "style", "noscript", "template", "iframe", "svg"];

const BLOCK_TAGS = new Set([
  "address", "article", "aside", "blockquote", "br", "dd", "div", "dl", "dt", "fieldset", "figcaption", "figure",
  "footer", "form", "h1", "h2", "h3", "h4", "h5", "h6", "header", "hr", "li", "main", "nav", "ol", "p", "pre",
  "section", "table", "tbody", "td", "tfoot", "th", "thead", "tr", "ul",
]);

const NAMED_ENTITIES: Record<string, string> = {
  amp: "&",
  lt: "<",
  gt: ">",
  quot: '"',
  apos: "'",
  nbsp: " ",
  copy: "©",
  reg: "®",
  trade: "™",
  hellip: "…",
  mdash: "—",
  ndash: "–",
  lsquo: "‘",
  rsquo: "’",
  ldquo: "“",
  rdquo: "”",
  laquo: "«",
  raquo: "»",
  deg: "°",
  middot: "·",
  bull: "•",
  euro: "€",
  pound: "£",
  yen: "¥",
  times: "×",
  divide: "÷",
};

const ENTITY = /&(?:#(\d{1,7})|#x([0-9a-fA-F]{1,6})|([a-z][a-z0-9]{1,31}));/gi;

function decodeEntities(text: string): string {
  return text.replace(new RegExp(ENTITY.source, ENTITY.flags), (whole, decimal: string | undefined, hex: string | undefined, name: string | undefined) => {
    if (decimal !== undefined) {
      return safeFromCodePoint(Number(decimal));
    }
    if (hex !== undefined) {
      return safeFromCodePoint(Number.parseInt(hex, 16));
    }
    const decoded = name !== undefined ? NAMED_ENTITIES[name.toLowerCase()] : undefined;
    return decoded ?? whole;
  });
}

function safeFromCodePoint(codePoint: number): string {
  // Lone surrogates and out-of-range values would produce broken text.
  if (!Number.isFinite(codePoint) || codePoint > 0x10ffff || (codePoint >= 0xd800 && codePoint <= 0xdfff)) {
    return "\uFFFD";
  }
  return String.fromCodePoint(codePoint);
}

/** Removes `<tag ...>…</tag>` for one element name. Only ever scans forward. */
function stripBlock(html: string, tag: string): string {
  const opening = new RegExp(`<${tag}(?=[\\s/>])`, "gi");
  const closing = new RegExp(`</${tag}\\s*>`, "gi");
  let out = "";
  let position = 0;
  for (;;) {
    opening.lastIndex = position;
    const open = opening.exec(html);
    if (!open) {
      return out + html.slice(position);
    }
    out += html.slice(position, open.index);
    closing.lastIndex = open.index + open[0].length;
    const close = closing.exec(html);
    if (!close) {
      // Unterminated: everything that follows is element content, not page text.
      return out;
    }
    position = close.index + close[0].length;
  }
}

function stripComments(html: string): string {
  let out = "";
  let position = 0;
  for (;;) {
    const start = html.indexOf("<!--", position);
    if (start < 0) {
      return out + html.slice(position);
    }
    out += html.slice(position, start);
    const end = html.indexOf("-->", start + 4);
    if (end < 0) {
      return out;
    }
    position = end + 3;
  }
}

function tagNameAt(html: string, start: number): { name: string; end: number } | null {
  // `start` points at the character after "<".
  let i = start;
  if (html[i] === "/") {
    i += 1;
  }
  if (!/[a-zA-Z]/.test(html[i] ?? "")) {
    return null;
  }
  const nameStart = i;
  while (i < html.length && /[a-zA-Z0-9-]/.test(html[i] ?? "")) {
    i += 1;
  }
  const name = html.slice(nameStart, i).toLowerCase();

  // Find the tag's ">" while skipping quoted attribute values.
  let quote: string | null = null;
  for (let j = i; j < html.length; j += 1) {
    const ch = html[j];
    if (quote !== null) {
      if (ch === quote) {
        quote = null;
      }
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === ">") {
      return { name, end: j + 1 };
    }
  }
  // Unterminated tag: the rest of the input is treated as that tag.
  return { name, end: html.length };
}

/** Replaces tags by a line break or a space, depending on the element. */
function stripTags(html: string): string {
  let out = "";
  let position = 0;
  for (;;) {
    const start = html.indexOf("<", position);
    if (start < 0) {
      return out + html.slice(position);
    }
    const next = html[start + 1];
    if (next === undefined) {
      return out + html.slice(position);
    }
    if (next === "!") {
      out += html.slice(position, start);
      const end = html.indexOf(">", start + 2);
      if (end < 0) {
        return out;
      }
      position = end + 1;
      continue;
    }
    if (next === "?") {
      out += html.slice(position, start);
      const end = html.indexOf("?>", start + 2);
      if (end < 0) {
        return out;
      }
      position = end + 2;
      continue;
    }
    const tag = /[a-zA-Z/]/.test(next) ? tagNameAt(html, start + 1) : null;
    if (!tag) {
      // A "<" that does not open a tag, as in "a < b", is ordinary text.
      out += `${html.slice(position, start + 1)}`;
      position = start + 1;
      continue;
    }
    out += html.slice(position, start);
    out += BLOCK_TAGS.has(tag.name) ? "\n" : " ";
    position = tag.end;
  }
}

/**
 * Turns an HTML document into the text a reader would see. The scan is linear in the
 * input and uses no backtracking patterns, which matters because the input is
 * third-party. The result is cut to `maxChars`.
 */
export function htmlToText(html: string, maxChars: number): string {
  let text = html;
  for (const tag of DROP_BLOCKS) {
    text = stripBlock(text, tag);
  }
  text = stripComments(text);
  text = stripTags(text);
  text = decodeEntities(text);

  const lines = text
    .split("\n")
    .map((line) => line.replace(/\s+/g, " ").trim())
    .filter((line) => line.length > 0);

  return lines.join("\n").slice(0, Math.max(0, maxChars));
}

/** Collapses whitespace in text that is not markup (plain-text responses). */
export function plainToText(text: string, maxChars: number): string {
  return text
    .split(/\r?\n/)
    .map((line) => line.replace(/\s+/g, " ").trim())
    .filter((line) => line.length > 0)
    .join("\n")
    .slice(0, Math.max(0, maxChars));
}
