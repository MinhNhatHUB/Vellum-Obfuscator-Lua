'use strict';

/**
 * Vellum v4.0 Lua (5.1 - 5.4 / LuaJIT) & Roblox Luau-safe Minifier / Lexer.
 *
 * Design guarantees:
 *   - Full token-level lexing of strings, escapes (\z, \x.., \u{..}, line continuations),
 *     long bracket strings/comments ([=[...]=], --[=[...]=]), Luau backtick interpolated
 *     strings (with nested `{...}` expressions & nested backticks), hex/binary/underscore
 *     numbers, Lua 5.1-5.4 & Luau multi-char operators, and leading `#!` shebangs.
 *   - Never touches bytes inside string literals or interpolated text segments.
 *   - Never merges adjacent tokens into a different token (e.g. `1 ..`, `a- -b`, `t[ [=[x]=]]`,
 *     `return x`, `= =`, `< =`, `/ /`, `. .`, `.. .`, `.. =`).
 *   - Preserves `;` inside `{ ... }` table constructors (field separators) and before `(`
 *     (preventing Lua 5.1 / Luau ambiguous-syntax call-vs-statement bugs).
 *   - Supports optional safe line wrapping (`maxLineLen > 0`) for editor/Roblox friendliness,
 *     never breaking immediately before `(`.
 */

const KEYWORDS = new Set([
  'and', 'break', 'do', 'else', 'elseif', 'end', 'false', 'for', 'function',
  'goto', 'if', 'in', 'local', 'nil', 'not', 'or', 'repeat', 'return', 'then',
  'true', 'until', 'while'
]);

const OPS_3 = new Set(['...', '..=', '//=']);
const OPS_2 = new Set([
  '..', '//', '==', '~=', '<=', '>=', '::', '->',
  '+=', '-=', '*=', '/=', '%=', '^=', '<<', '>>'
]);

// All 2-char and 3-char sequences that could accidentally fuse across token boundaries.
const FUSE_2 = new Set([
  '--', '[[', '[=', '..', '//', '==', '~=', '<=', '>=', '::', '->',
  '+=', '-=', '*=', '/=', '%=', '^=', '<<', '>>'
]);

function isIdentStart(cc) {
  return (cc >= 65 && cc <= 90) || (cc >= 97 && cc <= 122) || cc === 95 || cc >= 128;
}

function isIdentPart(cc) {
  return isIdentStart(cc) || (cc >= 48 && cc <= 57);
}

function isDecDigit(cc) {
  return cc >= 48 && cc <= 57;
}

function isHexDigit(cc) {
  return (cc >= 48 && cc <= 57) || (cc >= 65 && cc <= 70) || (cc >= 97 && cc <= 102);
}

function isBinDigit(cc) {
  return cc === 48 || cc === 49;
}

function isWs(cc) {
  return cc === 32 || cc === 9 || cc === 11 || cc === 12 || cc === 13 || cc === 10;
}

/**
 * If `src` has a long bracket opener `[=*[` at `pos`, return the `=` count (>= 0); else -1.
 */
function longBracketLevel(src, pos) {
  if (src.charCodeAt(pos) !== 91) return -1; // '['
  let i = pos + 1;
  const len = src.length;
  while (i < len && src.charCodeAt(i) === 61) i++; // '='
  if (i < len && src.charCodeAt(i) === 91) return i - pos - 1;
  return -1;
}

/**
 * Given opener at `pos` with `eq` equals signs, return index immediately after closing `]=*]`.
 */
function scanLongBracket(src, pos, eq) {
  const len = src.length;
  const close = ']' + '='.repeat(eq) + ']';
  const endIdx = src.indexOf(close, pos + 2 + eq);
  if (endIdx < 0) throw new Error('minifyLua: unterminated long bracket');
  return endIdx + close.length;
}

function scanShortString(src, pos) {
  const quote = src.charCodeAt(pos);
  const len = src.length;
  let i = pos + 1;
  while (i < len) {
    const cc = src.charCodeAt(i++);
    if (cc === quote) return i;
    if (cc === 92) { // '\\'
      if (i >= len) throw new Error('minifyLua: unterminated string escape');
      const nx = src.charCodeAt(i++);
      // Handle CRLF / LFCR line continuations cleanly
      if (nx === 13 && i < len && src.charCodeAt(i) === 10) i++;
      else if (nx === 10 && i < len && src.charCodeAt(i) === 13) i++;
      continue;
    }
    if (cc === 10 || cc === 13) {
      throw new Error('minifyLua: unfinished short string');
    }
  }
  throw new Error('minifyLua: unfinished short string');
}

function scanNumber(src, pos) {
  const len = src.length;
  let i = pos;

  if (src.charCodeAt(i) === 48 && i + 1 < len) { // '0'
    const c1 = src.charCodeAt(i + 1);
    if (c1 === 120 || c1 === 88) { // 0x / 0X
      i += 2;
      while (i < len && (isHexDigit(src.charCodeAt(i)) || src.charCodeAt(i) === 95)) i++;
      if (i < len && src.charCodeAt(i) === 46 && !(i + 1 < len && src.charCodeAt(i + 1) === 46)) {
        i++;
        while (i < len && (isHexDigit(src.charCodeAt(i)) || src.charCodeAt(i) === 95)) i++;
      }
      if (i < len && (src.charCodeAt(i) === 112 || src.charCodeAt(i) === 80)) {
        i++;
        if (i < len && (src.charCodeAt(i) === 43 || src.charCodeAt(i) === 45)) i++;
        while (i < len && (isDecDigit(src.charCodeAt(i)) || src.charCodeAt(i) === 95)) i++;
      }
      i = consumeNumSuffix(src, i);
      return i;
    }
    if (c1 === 98 || c1 === 66) { // 0b / 0B (Luau)
      i += 2;
      while (i < len && (isBinDigit(src.charCodeAt(i)) || src.charCodeAt(i) === 95)) i++;
      return i;
    }
  }

  // Leading dot float (.5)
  if (src.charCodeAt(i) === 46) {
    i++;
    while (i < len && (isDecDigit(src.charCodeAt(i)) || src.charCodeAt(i) === 95)) i++;
  } else {
    while (i < len && (isDecDigit(src.charCodeAt(i)) || src.charCodeAt(i) === 95)) i++;
    // Only consume '.' if it is NOT the start of '..' or '...' or '..='
    if (i < len && src.charCodeAt(i) === 46 && !(i + 1 < len && src.charCodeAt(i + 1) === 46)) {
      i++;
      while (i < len && (isDecDigit(src.charCodeAt(i)) || src.charCodeAt(i) === 95)) i++;
    }
  }

  if (i < len && (src.charCodeAt(i) === 101 || src.charCodeAt(i) === 69)) { // e / E
    let j = i + 1;
    if (j < len && (src.charCodeAt(j) === 43 || src.charCodeAt(j) === 45)) j++;
    if (j < len && (isDecDigit(src.charCodeAt(j)) || src.charCodeAt(j) === 95)) {
      i = j;
      while (i < len && (isDecDigit(src.charCodeAt(i)) || src.charCodeAt(i) === 95)) i++;
    }
  }

  return consumeNumSuffix(src, i);
}

// LuaJIT cdata suffixes: LL / ULL / ll / ull / i / I
function consumeNumSuffix(src, i) {
  const len = src.length;
  const two = src.slice(i, i + 2).toLowerCase();
  const three = src.slice(i, i + 3).toLowerCase();
  if (three === 'ull') return i + 3;
  if (two === 'll') return i + 2;
  if (i < len && (src.charCodeAt(i) === 105 || src.charCodeAt(i) === 73)) {
    if (i + 1 >= len || !isIdentPart(src.charCodeAt(i + 1))) return i + 1;
  }
  return i;
}

/**
 * Scan a Luau backtick interpolated string starting at `pos`.
 * Returns `{ end, value, parts }` where `parts` alternates raw text slices and
 * nested expression token lists (so inner expressions are safely minified too).
 */
function scanInterpolatedString(src, pos) {
  const len = src.length;
  let i = pos + 1; // skip opening '`'
  const parts = [];
  let textStart = i;

  while (i < len) {
    const cc = src.charCodeAt(i);
    if (cc === 96) { // closing '`'
      if (i > textStart) parts.push({ kind: 'text', value: src.slice(textStart, i) });
      return { end: i + 1, value: src.slice(pos, i + 1), parts };
    }
    if (cc === 92) { // '\\'
      i++;
      if (i >= len) throw new Error('minifyLua: unterminated escape in interpolated string');
      const nx = src.charCodeAt(i++);
      if (nx === 13 && i < len && src.charCodeAt(i) === 10) i++;
      else if (nx === 10 && i < len && src.charCodeAt(i) === 13) i++;
      continue;
    }
    if (cc === 123) { // '{' interpolation start
      if (i > textStart) parts.push({ kind: 'text', value: src.slice(textStart, i) });
      i++; // skip '{'
      const exprRes = lexRange(src, i, true);
      parts.push({ kind: 'expr', tokens: exprRes.tokens });
      i = exprRes.end; // index right after matching '}'
      textStart = i;
      continue;
    }
    if (cc === 10 || cc === 13) {
      throw new Error('minifyLua: unfinished interpolated string');
    }
    i++;
  }
  throw new Error('minifyLua: unfinished interpolated string');
}

/**
 * Core lexer. When `stopAtBrace` is true, stops when unmatched `}` is encountered
 * (used for Luau backtick interpolation `{ expr }`).
 */
function lexRange(src, startPos, stopAtBrace) {
  const len = src.length;
  const tokens = [];
  let i = startPos;
  let braceDepth = 0;
  let hadNewline = false;
  let shebang = null;
  const leadingComments = [];
  let seenCode = false;

  if (!stopAtBrace && startPos === 0 && src.startsWith('#!')) {
    let nl = src.indexOf('\n', 0);
    if (nl < 0) nl = len;
    shebang = src.slice(0, nl).replace(/\r$/, '');
    i = nl < len ? nl + 1 : len;
    hadNewline = true;
  }

  while (i < len) {
    const cc = src.charCodeAt(i);

    if (isWs(cc)) {
      if (cc === 10 || cc === 13) hadNewline = true;
      i++;
      continue;
    }

    // Comment: -- ... or --[=[ ... ]=]
    if (cc === 45 && i + 1 < len && src.charCodeAt(i + 1) === 45) {
      const cStart = i;
      const eq = longBracketLevel(src, i + 2);
      if (eq >= 0) {
        i = scanLongBracket(src, i + 2, eq);
        if (!seenCode && !stopAtBrace) leadingComments.push({ text: src.slice(cStart, i), isLong: true });
      } else {
        i += 2;
        while (i < len && src.charCodeAt(i) !== 10 && src.charCodeAt(i) !== 13) i++;
        if (!seenCode && !stopAtBrace) leadingComments.push({ text: src.slice(cStart, i), isLong: false });
      }
      continue;
    }

    // Stop at closing '}' of an interpolation expression
    if (stopAtBrace && cc === 125 && braceDepth === 0) {
      return { tokens, end: i + 1 };
    }

    seenCode = true;

    // Long bracket string: [=[ ... ]=]
    if (cc === 91) {
      const eq = longBracketLevel(src, i);
      if (eq >= 0) {
        const end = scanLongBracket(src, i, eq);
        tokens.push({ type: 'longstr', value: src.slice(i, end), nl: hadNewline });
        hadNewline = false;
        i = end;
        continue;
      }
    }

    // Short quoted string
    if (cc === 34 || cc === 39) {
      const end = scanShortString(src, i);
      tokens.push({ type: 'string', value: src.slice(i, end), nl: hadNewline });
      hadNewline = false;
      i = end;
      continue;
    }

    // Luau backtick interpolated string
    if (cc === 96) {
      const res = scanInterpolatedString(src, i);
      tokens.push({ type: 'interp', value: res.value, parts: res.parts, nl: hadNewline });
      hadNewline = false;
      i = res.end;
      continue;
    }

    // Number (including leading dot .5)
    if (isDecDigit(cc) || (cc === 46 && i + 1 < len && isDecDigit(src.charCodeAt(i + 1)))) {
      const end = scanNumber(src, i);
      tokens.push({ type: 'number', value: src.slice(i, end), nl: hadNewline });
      hadNewline = false;
      i = end;
      continue;
    }

    // Identifier / Keyword
    if (isIdentStart(cc)) {
      const s = i;
      i++;
      while (i < len && isIdentPart(src.charCodeAt(i))) i++;
      const word = src.slice(s, i);
      tokens.push({
        type: KEYWORDS.has(word) ? 'keyword' : 'ident',
        value: word,
        nl: hadNewline
      });
      hadNewline = false;
      continue;
    }

    // Multi-character operators / punctuators
    const three = src.slice(i, i + 3);
    if (OPS_3.has(three)) {
      tokens.push({ type: 'punct', value: three, nl: hadNewline });
      hadNewline = false;
      i += 3;
      continue;
    }
    const two = src.slice(i, i + 2);
    if (OPS_2.has(two)) {
      tokens.push({ type: 'punct', value: two, nl: hadNewline });
      hadNewline = false;
      i += 2;
      continue;
    }

    const ch = src[i];
    if (ch === '{') braceDepth++;
    else if (ch === '}' && braceDepth > 0) braceDepth--;
    tokens.push({ type: 'punct', value: ch, nl: hadNewline });
    hadNewline = false;
    i++;
  }

  if (stopAtBrace) throw new Error('minifyLua: unterminated interpolation expression');
  return { tokens, end: i, shebang, leadingComments };
}

function lexLua(source) {
  return lexRange(String(source), 0, false);
}

function isWordType(t) {
  return t === 'ident' || t === 'keyword';
}

/**
 * Determine whether a single space is required between `prev` and `curr`
 * so the Lua/Luau lexer cannot merge them or change tokenization.
 */
function needsSpace(prev, curr) {
  if (!prev || !curr) return false;
  const pt = prev.type;
  const ct = curr.type;
  const pv = prev.value;
  const cv = curr.value;

  // Adjacent words or word + number -> would merge into one identifier/keyword
  if (isWordType(pt) && (isWordType(ct) || ct === 'number')) return true;

  // Number followed by word, number, or dot/ellipsis/..= (e.g. `1 ..`, `1 .5`, `1 e2`)
  if (pt === 'number' && (isWordType(ct) || ct === 'number' || cv[0] === '.')) return true;

  // Check exact multi-char token fusion hazards on punctuation / string boundaries
  if (pv === '-' && (cv[0] === '-' || cv[0] === '=' || cv[0] === '>')) return true;
  if (pv === '[' && (cv[0] === '[' || cv[0] === '=')) return true;
  if (pv === '.' && (cv[0] === '.' || ct === 'number')) return true;
  if (pv === '..' && (cv[0] === '.' || cv[0] === '=')) return true;
  if (pv === '//' && cv[0] === '=') return true;

  // Guard any remaining 2-char operator fusion across punctuation pairs
  if (pt === 'punct' && (ct === 'punct' || ct === 'longstr')) {
    const pair = pv[pv.length - 1] + cv[0];
    if (FUSE_2.has(pair)) {
      // Only guard when `pair` isn't already benign (e.g. `a==b` is one token, here prev is `=` and curr is `=`)
      if (pv.length === 1) return true;
      if (pair === '..' || pair === '--' || pair === '[[' || pair === '[=') return true;
    }
  }

  return false;
}

function renderInterpolated(tok, opts) {
  let out = '`';
  for (const part of tok.parts) {
    if (part.kind === 'text') {
      out += part.value;
    } else {
      out += '{' + emitTokens(part.tokens, { removeSemicolons: opts.removeSemicolons, maxLineLen: 0 }) + '}';
    }
  }
  return out + '`';
}

function emitTokens(tokens, opts) {
  const removeSemicolons = opts.removeSemicolons !== false;
  const maxLineLen = opts.maxLineLen > 0 ? opts.maxLineLen : 0;

  let out = '';
  let lineLen = 0;
  let prev = null;
  let braceDepth = 0;
  let pendingSemi = false;
  let prevHadNewline = false;

  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i];

    if (tok.value === ';') {
      if (braceDepth > 0) {
        // Inside `{ ... }` table constructors `;` is a field separator — keep it!
        const sep = needsSpace(prev, tok) ? ' ' : '';
        if (maxLineLen > 0 && lineLen + sep.length + 1 > maxLineLen) {
          out += '\n;';
          lineLen = 1;
        } else {
          out += sep + ';';
          lineLen += sep.length + 1;
        }
        prev = tok;
        pendingSemi = false;
        continue;
      }
      if (removeSemicolons) {
        pendingSemi = true;
        if (tok.nl) prevHadNewline = true;
        continue;
      }
    }

    const tokText = tok.type === 'interp' ? renderInterpolated(tok, opts) : tok.value;

    // Preserve `;` right before `(` outside tables to prevent Lua 5.1/Luau ambiguous syntax
    if (pendingSemi) {
      pendingSemi = false;
      if (tok.value === '(' && prev && prev.value !== ';' && prev.value !== '{' && prev.value !== ',') {
        out += ';';
        lineLen += 1;
        prev = { type: 'punct', value: ';', nl: false };
      }
    }

    const sp = needsSpace(prev, tok);
    const sep = sp ? ' ' : '';
    const needNL = maxLineLen > 0 && prev !== null && tok.value !== '(' &&
      (lineLen + sep.length + tokText.length > maxLineLen);

    if (needNL) {
      out += '\n' + tokText;
      // Handle multi-line long strings when tracking column width
      const lastNl = tokText.lastIndexOf('\n');
      lineLen = lastNl >= 0 ? tokText.length - lastNl - 1 : tokText.length;
    } else {
      out += sep + tokText;
      const lastNl = tokText.lastIndexOf('\n');
      lineLen = lastNl >= 0 ? tokText.length - lastNl - 1 : lineLen + sep.length + tokText.length;
    }

    if (tok.value === '{') braceDepth++;
    else if (tok.value === '}' && braceDepth > 0) braceDepth--;

    prev = tok;
    prevHadNewline = false;
    void prevHadNewline;
  }

  return out;
}

/**
 * Minify Lua / Luau source safely.
 * @param {string} source
 * @param {object} [opts] { maxLineLen?: number, preserveLeadingComments?: boolean, removeSemicolons?: boolean }
 * @returns {string}
 */
function minifyLua(source, opts) {
  const o = opts || {};
  const src = String(source);
  if (!src) return '';

  const lexed = lexLua(src);
  const parts = [];
  if (lexed.shebang) parts.push(lexed.shebang);
  if (o.preserveLeadingComments && lexed.leadingComments && lexed.leadingComments.length) {
    for (const c of lexed.leadingComments) parts.push(c.text);
  }
  const body = emitTokens(lexed.tokens, {
    removeSemicolons: o.removeSemicolons !== false,
    maxLineLen: o.maxLineLen || 0
  });
  if (body) parts.push(body);
  return parts.join('\n');
}

function countStats(before, after) {
  const bStr = String(before || '');
  const aStr = String(after || '');
  const beforeBytes = Buffer.byteLength(bStr, 'utf8');
  const afterBytes = Buffer.byteLength(aStr, 'utf8');
  const beforeLines = bStr ? bStr.split(/\r\n|\r|\n/).length : 0;
  const afterLines = aStr ? aStr.split(/\r\n|\r|\n/).length : 0;
  return {
    beforeBytes,
    afterBytes,
    savedBytes: beforeBytes - afterBytes,
    ratio: beforeBytes > 0 ? +(afterBytes / beforeBytes).toFixed(3) : 1,
    beforeLines,
    afterLines
  };
}

/**
 * Verify minified Lua/Luau still parses cleanly via vendored luaparse.
 */
function formatCheck(source, luaVersion) {
  const luaparse = require('./vendor/luaparse');
  const order = luaVersion ? [luaVersion, 'Luau', '5.4', '5.3', '5.1', 'LuaJIT'] : ['Luau', '5.4', '5.3', '5.1', 'LuaJIT'];
  const seen = new Set();
  let lastErr = null;
  for (const v of order) {
    if (seen.has(v)) continue;
    seen.add(v);
    try {
      luaparse.parse(source, { luaVersion: v, comments: false, scope: false, locations: false, ranges: false, extendedIdentifiers: true });
      return { ok: true, luaVersion: v, error: null };
    } catch (e) {
      lastErr = e;
    }
  }
  return { ok: false, luaVersion: null, error: lastErr ? lastErr.message : 'parse failed' };
}

module.exports = { minifyLua, lexLua, countStats, formatCheck };
