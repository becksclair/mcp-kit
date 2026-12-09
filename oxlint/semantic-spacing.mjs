// Shared Oxlint JS plugin for semantic spacing across MCP projects.
//
// Rules:
// - `spacing/guard-gap`: one blank line after a guard clause (`if (...) return|throw|break|continue`)
//   before the non-guard code it protects.
// - `spacing/assertion-gap`: one blank line separating test assertion groups (`expect(...)` or
//   imported `node:assert` / `node:assert/strict` bindings) from surrounding setup/action steps.
// - `spacing/jsx-region-spacing`: one blank line at semantic JSX region and feedback boundaries
//   inside block containers.
//
// Each rule only inserts a missing blank line at its boundary and never deletes discretionary gaps.

const EXITS = new Set(["ReturnStatement", "ThrowStatement", "BreakStatement", "ContinueStatement"]);

const ASSERT_MODULES = new Set(["node:assert", "node:assert/strict", "assert", "assert/strict"]);

const STATEMENT_LISTS = {
  Program: "body",
  BlockStatement: "body",
  StaticBlock: "body",
  SwitchCase: "consequent",
  TSModuleBlock: "body",
};

const BLOCK_CONTAINERS = new Set([
  "article",
  "aside",
  "dialog",
  "div",
  "fieldset",
  "footer",
  "form",
  "header",
  "main",
  "nav",
  "section",
]);

const REGION_TAGS = new Set([
  "article",
  "aside",
  "footer",
  "form",
  "header",
  "hr",
  "main",
  "nav",
  "ol",
  "section",
  "ul",
]);

const FEEDBACK_ROLES = new Set(["alert", "status"]);

function exits(node) {
  if (EXITS.has(node.type)) return true;

  return node.type === "BlockStatement" && EXITS.has(node.body.at(-1)?.type);
}

/** An `if` without `else` whose branch leaves the enclosing block. */
function isGuard(statement) {
  return statement.type === "IfStatement" && !statement.alternate && exits(statement.consequent);
}

/** `expect(...)...;` or `assert.*(...)...;` (including awaited assertions). */
function isAssertion(statement, assertNames) {
  if (statement.type !== "ExpressionStatement") return false;

  let node = statement.expression;
  if (node.type === "AwaitExpression") node = node.argument;

  if (node.type !== "CallExpression" && node.type !== "MemberExpression") return false;

  while (node.type === "CallExpression" || node.type === "MemberExpression") {
    node = node.type === "CallExpression" ? node.callee : node.object;
  }

  return node.type === "Identifier" && (node.name === "expect" || assertNames.has(node.name));
}

/** A `disable-next-line` directive belongs to the statement below it, not the one it trails. */
const isTrailingComment = (token) =>
  (token.type === "Line" || token.type === "Block") &&
  !/^\s*[a-z]+-disable-next-line\b/.test(token.value);

/** `statement` plus any trailing comment on its final line. */
function lineEnd(sourceCode, statement) {
  let end = statement;
  let next = sourceCode.getTokenAfter(end, { includeComments: true });

  while (next && isTrailingComment(next) && next.loc.start.line === statement.loc.end.line) {
    end = next;
    next = sourceCode.getTokenAfter(end, { includeComments: true });
  }

  return { end, next };
}

/** Whether any blank line separates `end` from `following`, including around comments between them. */
function hasBlankLine(sourceCode, end, following) {
  let previous = end;
  let item = sourceCode.getTokenAfter(end, { includeComments: true });

  while (item) {
    if (item.loc.start.line - previous.loc.end.line > 1) return true;
    if (item.range[0] >= following.range[0]) return false;

    previous = item;
    item = sourceCode.getTokenAfter(item, { includeComments: true });
  }

  return false;
}

function reportMissingGap(context, current, following, message) {
  const sourceCode = context.sourceCode;
  const { end, next } = lineEnd(sourceCode, current);
  if (hasBlankLine(sourceCode, end, following)) return;

  const gap = next && next.loc.start.line === end.loc.end.line ? "\n\n" : "\n";
  context.report({
    node: following,
    message,
    fix: (fixer) => fixer.insertTextAfter(end, gap),
  });
}

function statementListVisitors(check) {
  return Object.fromEntries(
    Object.entries(STATEMENT_LISTS).map(([type, key]) => [type, (node) => check(node[key])]),
  );
}

const guardGapRule = {
  meta: {
    type: "layout",
    fixable: "whitespace",
    docs: { description: "Separate a guard clause from the code it protects with one blank line." },
  },
  create(context) {
    return statementListVisitors((statements) => {
      for (let index = 0; index + 1 < statements.length; index++) {
        const current = statements[index];
        const following = statements[index + 1];
        if (!isGuard(current) || isGuard(following)) continue;

        reportMissingGap(
          context,
          current,
          following,
          "Add a blank line between this guard and the code it protects.",
        );
      }
    });
  },
};

const assertionGapRule = {
  meta: {
    type: "layout",
    fixable: "whitespace",
    docs: {
      description:
        "Separate test assertions from the setup/action before them and any next step after them.",
    },
  },
  create(context) {
    const assertNames = new Set();
    const lists = [];

    return {
      ImportDeclaration(node) {
        if (!ASSERT_MODULES.has(node.source.value)) return;

        for (const specifier of node.specifiers) {
          assertNames.add(specifier.local.name);
        }
      },
      ...statementListVisitors((statements) => lists.push(statements)),
      "Program:exit"() {
        for (const statements of lists) {
          for (let index = 0; index + 1 < statements.length; index++) {
            const current = statements[index];
            const following = statements[index + 1];
            const currentIsAssert = isAssertion(current, assertNames);
            const followingIsAssert = isAssertion(following, assertNames);

            if (followingIsAssert && !currentIsAssert && !isGuard(current)) {
              reportMissingGap(
                context,
                current,
                following,
                "Add a blank line before the first assertion in this group.",
              );
              continue;
            }

            if (currentIsAssert && !followingIsAssert) {
              reportMissingGap(
                context,
                current,
                following,
                "Add a blank line between these assertions and the next step.",
              );
            }
          }
        }
      },
    };
  },
};

function jsxTagName(node) {
  if (!node || node.type !== "JSXElement") return null;

  const { name } = node.openingElement;

  return name.type === "JSXIdentifier" ? name.name : null;
}

function hasFeedbackRole(node) {
  if (!node || node.type !== "JSXElement") return false;

  for (const attr of node.openingElement.attributes) {
    if (
      attr.type !== "JSXAttribute" ||
      attr.name.type !== "JSXIdentifier" ||
      attr.name.name !== "role"
    ) {
      continue;
    }

    if (
      attr.value?.type === "Literal" &&
      typeof attr.value.value === "string" &&
      FEEDBACK_ROLES.has(attr.value.value)
    ) {
      return true;
    }

    if (
      attr.value?.type === "JSXExpressionContainer" &&
      attr.value.expression.type === "Literal" &&
      typeof attr.value.expression.value === "string" &&
      FEEDBACK_ROLES.has(attr.value.expression.value)
    ) {
      return true;
    }
  }

  return false;
}

function isMultiline(node) {
  return Boolean(node?.loc && node.loc.end.line > node.loc.start.line);
}

function unwrapParens(node) {
  let current = node;

  while (current && current.type === "ParenthesizedExpression") {
    current = current.expression;
  }

  return current;
}

function conditionalRendersRegion(expr) {
  const node = unwrapParens(expr);
  if (!node) return false;

  if (node.type === "JSXElement") {
    const tag = jsxTagName(node);
    if (tag && REGION_TAGS.has(tag)) return true;
    if (hasFeedbackRole(node)) return true;

    return Boolean(tag && BLOCK_CONTAINERS.has(tag) && isMultiline(node));
  }

  if (node.type === "JSXFragment") {
    return isMultiline(node) && node.children.some((child) => isRegionChild(child));
  }

  if (node.type === "ConditionalExpression") {
    return conditionalRendersRegion(node.consequent) || conditionalRendersRegion(node.alternate);
  }

  if (node.type === "LogicalExpression") {
    return conditionalRendersRegion(node.right);
  }

  return false;
}

function isRegionChild(child) {
  if (child.type === "JSXElement") {
    const tag = jsxTagName(child);

    return Boolean((tag && REGION_TAGS.has(tag)) || hasFeedbackRole(child));
  }

  if (child.type === "JSXExpressionContainer") {
    const expr = unwrapParens(child.expression);
    if (!expr) return false;

    if (expr.type === "ConditionalExpression" || expr.type === "LogicalExpression") {
      return conditionalRendersRegion(expr);
    }
  }

  return false;
}

function isFormattingWhitespace(child) {
  return child.type === "JSXText" && /^\s*$/.test(child.value) && /[\r\n]/.test(child.value);
}

function isJsxComment(child) {
  return child.type === "JSXExpressionContainer" && child.expression.type === "JSXEmptyExpression";
}

function hasBlankLineBetween(sourceCode, startLine, endLine) {
  for (let line = startLine + 1; line < endLine; line += 1) {
    if (sourceCode.lines[line - 1]?.trim() === "") {
      return true;
    }
  }

  return false;
}

const jsxRegionSpacingRule = {
  meta: {
    type: "layout",
    fixable: "whitespace",
    docs: {
      description:
        "Require a blank line at semantic JSX region and feedback boundaries inside block containers.",
    },
  },
  create(context) {
    const sourceCode = context.sourceCode;

    function checkChildren(children) {
      const entries = [];
      let pendingComment = null;

      for (const child of children) {
        if (isFormattingWhitespace(child)) continue;

        if (isJsxComment(child)) {
          if (!pendingComment) pendingComment = child;
          continue;
        }

        entries.push({ node: child, leadingComment: pendingComment });
        pendingComment = null;
      }

      for (let index = 1; index < entries.length; index += 1) {
        const prev = entries[index - 1].node;
        const curr = entries[index].node;
        const target = entries[index].leadingComment ?? curr;

        // Never insert blank lines next to inline text nodes.
        if (prev.type === "JSXText" || curr.type === "JSXText") continue;
        if (!isRegionChild(prev) && !isRegionChild(curr)) continue;
        if (!prev.loc || !target.loc) continue;
        if (hasBlankLineBetween(sourceCode, prev.loc.end.line, target.loc.start.line)) continue;

        context.report({
          node: target,
          message: "Add a blank line separating distinct JSX regions or feedback blocks.",
          fix(fixer) {
            return fixer.insertTextAfter(
              prev,
              prev.loc.end.line === target.loc.start.line ? "\n\n" : "\n",
            );
          },
        });
      }
    }

    return {
      JSXElement(node) {
        const tag = jsxTagName(node);
        if (!tag || !BLOCK_CONTAINERS.has(tag)) return;

        checkChildren(node.children);
      },
    };
  },
};

export default {
  meta: { name: "spacing" },
  rules: {
    "guard-gap": guardGapRule,
    "assertion-gap": assertionGapRule,
    "jsx-region-spacing": jsxRegionSpacingRule,
  },
};
