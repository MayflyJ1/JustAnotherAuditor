/**
 * Default route model, shared by entrypoints.ql and taintpaths.ql so both use the same
 * definition of a route.
 *
 * - Express-style routers modelled by the CodeQL library (`app.get('/x', h)`,
 *   `router.post(...)`): the last handler of each setup. Earlier handlers and
 *   `use` calls are middleware, not routes.
 * - Any other handler the library models as an HTTP route handler outside
 *   Express (Koa, Fastify, Hapi, ...), with method `any` and no path.
 *
 * Both have guard "".
 *
 * A target with its own registration style (e.g. a controller base class) passes its model with
 * `--routes-query FILE`. That file replaces this one and must define
 * `routeHandler(Function f, string method, string route, string guard)` and
 * `routeParameter(DataFlow::Node n)`. This default is then available as `DefaultRoutes`, so the
 * file can extend it: `import DefaultRoutes as D` and `D::routeHandler(f, method, route, guard) or ...`.
 */

import javascript

/**
 * Gets the text of a route path expression: string literals, `+` and template
 * literals of them, and `const` variables initialized with them (followed
 * recursively). A part that cannot be resolved stays as `${name}` (variable or
 * property name, `${?}` otherwise) so the gap is visible.
 *
 * Only computed for route path arguments and their parts (`pathPart`). Over every
 * expression the concatenations multiply each iteration and fill the disk on a
 * large codebase.
 */
string pathText(Expr e) {
  pathPart(e) and
  (
    result = e.(StringLiteral).getValue()
    or
    result = pathText(e.(AddExpr).getLeftOperand()) + pathText(e.(AddExpr).getRightOperand())
    or
    exists(TemplateLiteral t | t = e |
      t.getNumElement() = 0 and result = ""
      or
      result = templatePrefix(t, t.getNumElement() - 1)
    )
    or
    e instanceof ParExpr and result = pathText(e.(ParExpr).getExpression())
    or
    // `cond ? '' : '/:projectId/context'`: one row per branch
    result = pathText(e.(ConditionalExpr).getABranch())
    or
    exists(VarAccess v | v = e |
      result = pathText(constInit(v))
      or
      not exists(constInit(v)) and result = "${" + v.getName() + "}"
    )
    or
    result = "${" + e.(PropAccess).getPropertyName() + "}"
    or
    not e instanceof StringLiteral and
    not e instanceof AddExpr and
    not e instanceof TemplateLiteral and
    not e instanceof ParExpr and
    not e instanceof ConditionalExpr and
    not e instanceof VarAccess and
    not exists(e.(PropAccess).getPropertyName()) and
    result = "${?}"
  )
}

/** Holds if `e` is the path argument of an Express route setup the library gives no path for, or a part of one. */
private predicate pathPart(Expr e) {
  exists(Express::RouteSetup s | not exists(s.getPath()) and e = s.getArgument(0).asExpr())
  or
  exists(Expr p | pathPart(p) |
    e = p.(AddExpr).getAnOperand() or
    e = p.(TemplateLiteral).getAnElement() or
    e = p.(ParExpr).getExpression() or
    e = p.(ConditionalExpr).getABranch() or
    e = constInit(p)
  )
}

/** Gets the initializer of the `const` variable `v` refers to, when it has exactly one declaration. */
private Expr constInit(VarAccess v) {
  exists(VariableDeclarator d |
    d.getBindingPattern().(VarDecl).getVariable() = v.getVariable() and
    d.getDeclStmt() instanceof ConstDeclStmt and
    result = d.getInit() and
    strictcount(v.getVariable().getADeclaration()) = 1
  )
}

/** Gets the text of elements 0..i of template literal `t`. */
private string templatePrefix(TemplateLiteral t, int i) {
  i = 0 and result = templatePart(t.getElement(0))
  or
  i > 0 and result = templatePrefix(t, i - 1) + templatePart(t.getElement(i))
}

private string templatePart(Expr part) {
  result = part.(TemplateElement).getValue()
  or
  not part instanceof TemplateElement and result = pathText(part)
}

private predicate expressHandler(Function f, string method, string route) {
  exists(Express::RouteHandlerNode n, Express::RouteSetup s |
    n.isLastHandler() and
    s = n.getSetup() and
    f = n.getBody().(DataFlow::FunctionNode).getFunction() and
    method = s.getMethodName().toLowerCase() and
    (
      route = s.getPath()
      or
      not exists(s.getPath()) and route = pathText(s.getArgument(0).asExpr())
    )
  )
}

/**
 * Holds if `f` handles requests for `method` on `route` ("" when the path is unknown), with the
 * access requirement `guard` declared at registration ("" when none was found).
 */
predicate routeHandler(Function f, string method, string route, string guard) {
  expressHandler(f, method, route) and guard = ""
  or
  exists(Http::RouteHandler h |
    not h instanceof Express::RouteHandler and
    f = h.(DataFlow::FunctionNode).getFunction() and
    not expressHandler(f, _, _) and
    method = "any" and
    route = "" and
    guard = ""
  )
}

/** Request fields read from the first parameter (`req`) of a route handler. */
predicate routeParameter(DataFlow::Node n) {
  exists(Function f, DataFlow::PropRead r |
    routeHandler(f, _, _, _) and
    r.getBase().getALocalSource() = DataFlow::parameterNode(f.getParameter(0)) and
    r.getPropertyName() = ["params", "query", "body", "headers", "cookies"] and
    n = r
  )
}
