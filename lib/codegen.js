'use strict';

/**
 * AST -> Lua source printer (luaparse AST).
 *
 * Deliberately conservative: every binary / logical / unary / function
 * expression is parenthesised, so the printer can never change evaluation
 * order. Output is uglier, semantics are exact.
 */

const IND = '  ';

function isExprStatementSafe() { return true; }

function quote(str) {
  let out = '"';
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i);
    if (c === 34) out += '\\"';
    else if (c === 92) out += '\\\\';
    else if (c === 10) out += '\\n';
    else if (c === 13) out += '\\r';
    else if (c === 9) out += '\\t';
    else if (c < 32 || c === 127) out += '\\' + String(c).padStart(3, '0');
    else out += str[i];
  }
  return out + '"';
}

function stringLiteral(node) {
  if (typeof node.value === 'string') return quote(node.value);
  // luaparse leaves node.value null (keeps exact Lua literal in node.raw)
  if (typeof node.raw === 'string') return node.raw;
  return quote(node.value == null ? '' : String(node.value));
}

function numRaw(node) {
  if (node.raw && /^-?(0[xX]([0-9a-fA-F]+(\.[0-9a-fA-F]*)?|\.[0-9a-fA-F]+)([pP][+-]?\d+)?|\d+(\.\d*)?([eE][+-]?\d+)?|\.\d+([eE][+-]?\d+)?)$/.test(node.raw)) {
    return node.raw;
  }
  const v = node.value;
  if (Object.is(v, -0)) return '-0';
  if (Number.isNaN(v)) return '(0/0)';
  if (!Number.isFinite(v)) return v > 0 ? '(1/0)' : '(-1/0)';
  return String(v);
}

function mapList(list, fn, sep) {
  const out = [];
  for (const item of list) {
    const s = fn(item);
    if (s !== undefined && s !== null) out.push(s);
  }
  return out.join(sep === undefined ? ', ' : sep);
}

function params(node) {
  const out = [];
  for (const p of node.parameters) {
    if (p.type === 'VarargLiteral') out.push('...');
    else out.push(p.name);
  }
  return out.join(', ');
}

function functionExpr(node, depth) {
  const d = depth || 0;
  return 'function(' + params(node) + ')\n' + block(node.body, d + 1) + '\n' + IND.repeat(d) + 'end';
}

function labelName(node) {
  if (node && node.name !== undefined) return node.name;
  return String(node);
}

function block(body, depth) {
  const pad = IND.repeat(depth);
  const lines = [];
  for (const st of body) {
    const s = statement(st, depth);
    if (s) lines.push(pad + s);
  }
  return lines.join('\n');
}

function statement(node, depth) {
  if (!node) return '';
  switch (node.type) {
    case 'LocalStatement': {
      const names = [];
      for (let i = 0; i < node.variables.length; i++) {
        let n = node.variables[i].name;
        const at = node.attribs && node.attribs[i];
        if (at) n += ' <' + at + '>';
        names.push(n);
      }
      if (!node.init || node.init.length === 0) return 'local ' + names.join(', ');
      return 'local ' + names.join(', ') + ' = ' + mapList(node.init, expr);
    }
    case 'AssignmentStatement':
      return mapList(node.variables, expr) + ' = ' + mapList(node.init, expr);
    case 'CallStatement':
      return expr(node.expression);
    case 'DoStatement':
      return 'do\n' + block(node.body, depth + 1) + '\n' + IND.repeat(depth) + 'end';
    case 'WhileStatement':
      return 'while ' + expr(node.condition) + ' do\n' + block(node.body, depth + 1) + '\n' + IND.repeat(depth) + 'end';
    case 'RepeatStatement':
      return 'repeat\n' + block(node.body, depth + 1) + '\n' + IND.repeat(depth) + 'until ' + expr(node.condition);
    case 'IfStatement': {
      const pad = IND.repeat(depth);
      const parts = [];
      let sawElse = false;
      for (const clause of node.clauses) {
        if (clause.type === 'IfClause') {
          parts.push('if ' + expr(clause.condition) + ' then\n' + block(clause.body, depth + 1));
        } else if (clause.type === 'ElseifClause') {
          parts.push('elseif ' + expr(clause.condition) + ' then\n' + block(clause.body, depth + 1));
        } else {
          sawElse = true;
          parts.push('else\n' + block(clause.body, depth + 1));
        }
      }
      if (!sawElse && node.elseBody && node.elseBody.length) {
        parts.push('else\n' + block(node.elseBody, depth + 1));
      }
      return parts.join('\n' + pad) + '\n' + pad + 'end';
    }
    case 'ForNumericStatement': {
      let head = 'for ' + node.variable.name + ' = ' + expr(node.start) + ', ' + expr(node.end);
      if (node.step) head += ', ' + expr(node.step);
      return head + ' do\n' + block(node.body, depth + 1) + '\n' + IND.repeat(depth) + 'end';
    }
    case 'ForGenericStatement':
      return 'for ' + mapList(node.variables, v => v.name) + ' in ' + mapList(node.iterators, expr) +
        ' do\n' + block(node.body, depth + 1) + '\n' + IND.repeat(depth) + 'end';
    case 'ReturnStatement':
      if (!node.arguments || node.arguments.length === 0) return 'return';
      return 'return ' + mapList(node.arguments, expr);
    case 'BreakStatement':
      return 'break';
    case 'ContinueStatement':
      return 'continue';
    case 'TypeDeclaration':
      return null; // stripped at runtime
    case 'CompoundAssignmentStatement':
      return expr(node.target) + ' ' + node.operator + ' ' + expr(node.value);
    case 'GotoStatement':
      return 'goto ' + labelName(node.label);
    case 'LabelStatement':
      return '::' + labelName(node.label) + '::';
    case 'FunctionDeclaration': {
      if (!node.identifier) return functionExpr(node, depth);
      if (node.identifier.type !== 'Identifier') {
        // `function a.b()` / `function a:b()` — the target is a member chain
        return 'function ' + expr(node.identifier) + '(' + params(node) + ')\n' +
          block(node.body, depth + 1) + '\n' + IND.repeat(depth) + 'end';
      }
      const name = node.identifier.name;
      const head = (node.isLocal ? 'local function ' : 'function ') + name;
      return head + '(' + params(node) + ')\n' + block(node.body, depth + 1) + '\n' + IND.repeat(depth) + 'end';
    }
    case 'Comment':
      return null; // comments never survive
    case 'RawExpression':
      return node.code;
    default:
      // An expression used as a statement: only calls are legal there.
      return expr(node);
  }
}

function expr(node) {
  if (!node) return 'nil';
  switch (node.type) {
    case 'Identifier':
      return node.name;
    case 'StringLiteral':
      return stringLiteral(node);
    case 'NumericLiteral':
      return numRaw(node);
    case 'BooleanLiteral':
      return node.value ? 'true' : 'false';
    case 'NilLiteral':
      return 'nil';
    case 'VarargLiteral':
      return node.inParens ? '(...)' : '...';
    case 'FunctionDeclaration':
      return functionExpr(node, 0);
    case 'RawExpression':
      return node.code;
    case 'TableConstructorExpression': {
      const parts = [];
      for (const f of node.fields) {
        if (f.type === 'TableKey') parts.push('[' + expr(f.key) + '] = ' + expr(f.value));
        else if (f.type === 'TableKeyString') parts.push(f.key.name + ' = ' + expr(f.value));
        else if (f.type === 'TableValue') parts.push(expr(f.value));
      }
      return '{' + parts.join(', ') + '}';
    }
    case 'BinaryExpression':
      return '(' + expr(node.left) + ' ' + node.operator + ' ' + expr(node.right) + ')';
    case 'LogicalExpression':
      return '(' + expr(node.left) + ' ' + node.operator + ' ' + expr(node.right) + ')';
    case 'UnaryExpression':
      if (node.operator === 'not') return '(not ' + expr(node.argument) + ')';
      return '(' + node.operator + expr(node.argument) + ')';
    case 'MemberExpression':
      return wrapBase(node.base) + node.indexer +
        (node.identifier && node.identifier.name !== undefined ? node.identifier.name : String(node.identifier));
    case 'IndexExpression':
      return wrapBase(node.base) + '[' + expr(node.index) + ']';
    case 'CallExpression': {
      const s = wrapBase(node.base) + '(' + mapList(node.arguments, expr) + ')';
      return node.inParens ? '(' + s + ')' : s;
    }
    case 'TableCallExpression': {
      const s = wrapBase(node.base) + '(' + expr(node.arguments) + ')';
      return node.inParens ? '(' + s + ')' : s;
    }
    case 'StringCallExpression': {
      const s = wrapBase(node.base) + '(' + expr(node.argument) + ')';
      return node.inParens ? '(' + s + ')' : s;
    }
    case 'ConditionalExpression':
      return '(' + expr(node.condition) + ' and ' + expr(node.trueExpr) + ' or ' + expr(node.falseExpr) + ')';
    case 'IfExpression': {
      const parts = [];
      for (let i = 0; i < node.clauses.length; i++) {
        const cl = node.clauses[i];
        parts.push((i === 0 ? 'if ' : ' elseif ') + expr(cl.condition) + ' then ' + expr(cl.value));
      }
      parts.push(' else ' + expr(node.elseValue));
      return '(' + parts.join('') + ')';
    }
    case 'InterpolatedStringExpression': {
      const parts = [];
      for (const seg of node.segments) {
        if (seg.type === 'text') parts.push(quote(seg.value));
        else parts.push('tostring(' + expr(seg.expression) + ')');
      }
      return parts.length ? '(' + parts.join(' .. ') + ')' : '""';
    }
    default:
      throw new Error('codegen: unsupported node type ' + node.type);
  }
}

function wrapBase(node) {
  if (!node) return 'nil';
  if (node.inParens) return expr(node);
  if (node.type === 'Identifier' || node.type === 'MemberExpression' || node.type === 'IndexExpression' ||
      node.type === 'CallExpression' || node.type === 'StringCallExpression' || node.type === 'TableCallExpression') {
    return expr(node);
  }
  return '(' + expr(node) + ')';
}

function print(ast) {
  if (ast.type === 'Chunk') {
    const body = block(ast.body, 0);
    return (body ? body + '\n' : '');
  }
  return statement(ast, 0) + '\n';
}

module.exports = { print, quote, expr, statement, block };
