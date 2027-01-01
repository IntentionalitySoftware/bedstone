/**
 * Characters that can move the cursor, restyle, hide, or visually reorder terminal text, or that do not show at all:
 * C0 and C1 controls, DEL, line and paragraph separators, and every Unicode format character, such as
 * bidirectional controls, zero-width characters, and tags.
 */
const TERMINAL_UNSAFE_RE = /[\p{Cc}\p{Cf}\p{Bidi_Control}\u2028\u2029]/gu;

const SHORT_ESCAPES: Readonly<Record<string, string>> = {
  "\t": "\\t",
  "\n": "\\n",
  "\r": "\\r",
};

/** Makes one line of untrusted text safe to print by showing each unsafe character as a visible escape. */
export function escapeTerminalLine(text: string): string {
  return text.replace(TERMINAL_UNSAFE_RE, (ch) => {
    const code = ch.codePointAt(0)!;
    const hex = code.toString(16);
    return SHORT_ESCAPES[ch] ?? (code <= 0xff ? `\\x${hex.padStart(2, "0")}` : code <= 0xffff ? `\\u${hex.padStart(4, "0")}` : `\\u{${hex}}`);
  });
}

/** Like `escapeTerminalLine`, but keeps the line breaks of multi-line output. */
export function escapeTerminalText(text: string): string {
  return text.split("\n").map(escapeTerminalLine).join("\n");
}
