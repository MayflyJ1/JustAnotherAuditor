/**
 * HTTP route handlers, shared by entrypoints.ql and taintpaths.ql so both use
 * the same definition of a route.
 *
 * - Controller-style registration inside a class, as Unleash's Controller base
 *   class does: `this.route({ method, path, handler })`, the verb helpers
 *   `this.get/post/put/patch/delete(path, handler, ...)` and
 *   `this.fileupload(path, filehandler, handler, ...)`, with sub-controllers
 *   mounted by `this.use(prefix, new X(...).router)`. The route is the mount
 *   prefixes plus the path; `handler: this.foo` is the class (or superclass)
 *   member `foo`. The guard is the `permission` written at registration, or
 *   the helper parameter's default (`permission = NONE`) when none is passed.
 * - Express-style routers modelled by the CodeQL library (`app.get('/x', h)`,
 *   `router.post(...)`): the last handler of each setup. Earlier handlers and
 *   `use` calls are middleware, not routes. Skipped for handlers already found
 *   above: the library also sees the base class's dynamic
 *   `this.app[options.method](options.path, ...)`, without method or path.
 * - Any other handler the library models as an HTTP route handler outside
 *   Express (Koa, Fastify, Hapi, ...), with method `any` and no path.
 *
 * Express and other-framework routes have guard "".
 */

import javascript

/**
 * Gets the text of a route path expression: string literals, `+` and template
 * literals of them, and `const` variables initialized with them (followed
 * recursively). A part that cannot be resolved stays as `${name}` (variable or
 * property name, `${?}` otherwise) so the gap is visible.
 */
string pathText(Expr e) {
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

/** Gets the text of one guard value: a name, `a.b`, or a quoted string; `?` otherwise. */
private string guardAtom(Expr e) {
  result = e.(VarAccess).getName()
  or
  result = guardAtom(e.(PropAccess).getBase()) + "." + e.(PropAccess).getPropertyName()
  or
  result = "'" + e.(StringLiteral).getValue() + "'"
  or
  not e instanceof VarAccess and
  not e instanceof PropAccess and
  not e instanceof StringLiteral and
  result = "?"
}

/**
 * Gets the text of a guard expression: an atom, `[a, b]` for an array of atoms, or `(a | b)` for
 * `cond ? a : b` (one of the two depending on a condition, e.g. global or project mode).
 */
private string guardText(Expr e) {
  result = guardAtom(e.getUnderlyingValue()) and
  not e.getUnderlyingValue() instanceof ArrayExpr and
  not e.getUnderlyingValue() instanceof ConditionalExpr
  or
  exists(ConditionalExpr c | c = e.getUnderlyingValue() |
    result = "(" + guardText(c.getConsequent()) + " | " + guardText(c.getAlternate()) + ")"
  )
  or
  exists(ArrayExpr a | a = e.getUnderlyingValue() |
    result = "[" + concat(int i | exists(a.getElement(i)) | guardAtom(a.getElement(i)), ", " order by i) + "]"
  )
}

/**
 * Gets the guard passed as argument `i` of the helper call `call` in class `c`, or, when the call
 * has no such argument, the default of that parameter in the helper's own definition.
 */
bindingset[i]
private string helperGuard(MethodCallExpr call, ClassDefinition c, int i) {
  result = guardText(call.getArgument(i))
  or
  not exists(call.getArgument(i)) and
  (
    result =
      guardText(lookupMember(c, call.getMethodName()).getInit().(Function).getParameter(i).getDefault())
    or
    not exists(lookupMember(c, call.getMethodName()).getInit().(Function).getParameter(i).getDefault()) and
    result = ""
  )
}

/** Gets the class whose member (method, constructor, field) contains `e`, at any nesting depth. */
private ClassDefinition enclosingClass(Expr e) {
  exists(MemberDeclaration m |
    m.getDeclaringClass() = result and
    m.getInit() = e.getContainer().getEnclosingContainer*()
  )
}

/** Gets the member `name` of `c` or, if `c` has none, of its nearest superclass that has one. */
private MemberDeclaration lookupMember(ClassDefinition c, string name) {
  result = c.getMember(name) and not result instanceof ConstructorDeclaration
  or
  not exists(MemberDeclaration m | m = c.getMember(name) and not m instanceof ConstructorDeclaration) and
  result = lookupMember(c.getSuperClassDefinition(), name)
}

/**
 * Gets the function a handler argument `h` written in class `c` denotes: inline, `this.foo`,
 * a static `C.foo` of the same class, or `x.bind(...)`.
 */
private Function handlerFunction(Expr h, ClassDefinition c) {
  c = enclosingClass(h) and
  (
    result = h.getUnderlyingValue()
    or
    exists(PropAccess p | p = h.getUnderlyingValue() |
      (p.getBase() instanceof ThisExpr or p.getBase().(VarAccess).getName() = c.getName()) and
      result = lookupMember(c, p.getPropertyName()).getInit()
    )
    or
    exists(MethodCallExpr b | b = h.getUnderlyingValue() |
      b.getMethodName() = "bind" and result = handlerFunction(b.getReceiver(), c)
    )
  )
}

/**
 * Holds if `call`, in class `c`, registers `handler` for `method` on the path written as `pathExpr`
 * (relative to the mount prefixes of `c`), declaring access requirement `guard` ("" if none).
 */
private predicate controllerRoute(MethodCallExpr call, ClassDefinition c, string method, Expr pathExpr,
  Function handler, string guard) {
  c = enclosingClass(call) and
  (
    exists(ObjectExpr o |
      call.getMethodName() = "route" and
      o = call.getArgument(0) and
      pathExpr = o.getPropertyByName("path").getInit() and
      method = o.getPropertyByName("method").getInit().getStringValue().toLowerCase() and
      handler = handlerFunction(o.getPropertyByName("handler").getInit(), c) and
      (
        guard = guardText(o.getPropertyByName("permission").getInit())
        or
        not exists(o.getPropertyByName("permission")) and guard = ""
      )
    )
    or
    call.getReceiver() instanceof ThisExpr and
    method = call.getMethodName() and
    method = ["get", "post", "put", "patch", "delete"] and
    pathExpr = call.getArgument(0) and
    handler = handlerFunction(call.getArgument(1), c) and
    guard = helperGuard(call, c, 2)
    or
    // Unleash Controller.fileupload(path, filehandler, handler, permission): POST
    call.getReceiver() instanceof ThisExpr and
    call.getMethodName() = "fileupload" and
    method = "post" and
    pathExpr = call.getArgument(0) and
    handler = handlerFunction(call.getArgument(2), c) and
    guard = helperGuard(call, c, 3)
  )
}

/**
 * Holds if class `parent` mounts `child`'s router at `prefix`: `this.use(prefix, new Child(...).router)`,
 * or the same on the class's own Express app (`this.app.use(...)`, as Unleash's AdminApi does).
 */
private predicate mount(ClassDefinition parent, string prefix, ClassDefinition child) {
  exists(MethodCallExpr u, PropAccess r, NewExpr n |
    (u.getReceiver() instanceof ThisExpr or u.getReceiver().(PropAccess).getBase() instanceof ThisExpr) and
    u.getMethodName() = ["use", "useWithMiddleware"] and
    parent = enclosingClass(u) and
    prefix = pathText(u.getArgument(0)) and
    r = u.getArgument(1).getUnderlyingValue() and
    r.getPropertyName() = "router" and
    n = r.getBase().getUnderlyingValue() and
    exists(DataFlow::ClassNode cn |
      cn.getAClassReference().getAnInstantiation().asExpr() = n and
      child = cn.getAstNode()
    )
  )
}

/** Gets a full mount prefix of `c`: "" for a class nobody mounts. `depth` bounds mount cycles. */
private string mountPrefix(ClassDefinition c, int depth) {
  depth = 0 and not mount(_, _, c) and result = ""
  or
  depth in [1 .. 10] and
  exists(ClassDefinition parent, string prefix |
    mount(parent, prefix, c) and result = mountPrefix(parent, depth - 1) + "/" + prefix
  )
  or
  depth in [1 .. 10] and not mount(_, _, c) and result = mountPrefix(c, depth - 1)
}

/** Joins path pieces: one slash between pieces, none at the end (except the root "/"). */
bindingset[p]
private string normalizePath(string p) {
  exists(string s | s = ("/" + p).regexpReplaceAll("/+", "/") |
    if s.length() > 1 and s.matches("%/") then result = s.prefix(s.length() - 1) else result = s
  )
}

private predicate controllerHandler(Function f, string method, string route, string guard) {
  exists(MethodCallExpr call, ClassDefinition c, Expr pathExpr |
    controllerRoute(call, c, method, pathExpr, f, guard) and
    route = normalizePath(mountPrefix(c, 10) + "/" + pathText(pathExpr))
  )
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
  controllerHandler(f, method, route, guard)
  or
  expressHandler(f, method, route) and not controllerHandler(f, _, _, _) and guard = ""
  or
  exists(Http::RouteHandler h |
    not h instanceof Express::RouteHandler and
    f = h.(DataFlow::FunctionNode).getFunction() and
    not controllerHandler(f, _, _, _) and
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
