/**
 * Characters that can move the cursor, restyle, hide, or visually reorder terminal text:
 * C0 and C1 controls, DEL, Unicode bidirectional controls, and line/paragraph separators.
 */
const TERMINAL_UNSAFE_RE = /[\p{Cc}\p{Bidi_Control}\u2028\u2029]/gu;

const SHORT_ESCAPES: Readonly<Record<string, string>> = {
  "\t": "\\t",
  "\n": "\\n",
  "\r": "\\r",
};

/** Makes one line of untrusted text safe to print by showing each unsafe character as a visible escape. */
export function escapeTerminalLine(text: string): string {
  return text.replace(TERMINAL_UNSAFE_RE, (ch) => {
    const code = ch.charCodeAt(0);
    return (
      SHORT_ESCAPES[ch] ??
      (code <= 0xff
        ? `\\x${code.toString(16).padStart(2, "0")}`
        : `\\u${code.toString(16).padStart(4, "0")}`)
    );
  });
}

/** Like `escapeTerminalLine`, but keeps the line breaks of multi-line output. */
export function escapeTerminalText(text: string): string {
  return text.split("\n").map(escapeTerminalLine).join("\n");
}
