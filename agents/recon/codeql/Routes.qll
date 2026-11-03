/**
 * HTTP route handlers found syntactically from decorators (FastAPI/Flask style)
 * and from class registrations (Flask-RESTful add_resource, Flask add_url_rule
 * with as_view), whether or not CodeQL models the framework. Shared by entrypoints.ql and
 * taintpaths.ql so both use the same definition of a route.
 *
 * Purely syntactic on purpose: false positives (e.g. `@cache.get`) are accepted,
 * missed routes are not.
 */

import python
import semmle.python.dataflow.new.DataFlow

/** A method name that registers a route when called on a router or app. */
private string routeMethod() {
  result in [
      "get", "post", "put", "delete", "patch", "head", "options", "route", "websocket",
      "api_route", "add_api_route"
    ]
}

/** Gets the literal text of `e`, or "" if `e` is not a string literal. */
private string routeText(Expr e) {
  result = e.(StringLiteral).getText()
  or
  not e instanceof StringLiteral and result = ""
}

/**
 * Holds if `f` is decorated with `<x>.<method>(...)`; `route` is the literal first argument, or "".
 * Also a wrapper decorator `<wrap>(<x>.<method>, "/path", ...)` that registers the route itself
 * (e.g. romm `protected_route(router.get, "/roms", scopes)`); `route` is then the second argument.
 */
predicate routeHandler(Function f, string method, string route) {
  classRouteHandler(f, method, route)
  or
  exists(Call deco, Attribute meth |
    deco = f.getADecorator() and
    meth = deco.getFunc() and
    method = meth.getName() and
    method = routeMethod() and
    route = routeText(deco.getArg(0))
  )
  or
  exists(Call deco, Attribute meth |
    deco = f.getADecorator() and
    meth = deco.getArg(0) and
    method = meth.getName() and
    method = routeMethod() and
    route = routeText(deco.getArg(1))
  )
}

/** Gets the value passed as keyword argument `name` in `call`. */
private Expr keywordValue(Call call, string name) {
  exists(Keyword k | k = call.getAKeyword() and k.getArg() = name and result = k.getValue())
}

/** Holds if `n` names class `c`: a class of that name in the same module, else any class of that name. */
private predicate namesClass(Name n, Class c) {
  c.getName() = n.getId() and
  (
    c.getEnclosingModule() = n.getEnclosingModule()
    or
    not exists(Class local | local.getName() = n.getId() and local.getEnclosingModule() = n.getEnclosingModule())
  )
}

/**
 * Holds if class `c` is registered at the literal URL `route`:
 * `<x>.add_resource(C, "/a", "/b", ...)` (Flask-RESTful, one route per literal URL), or
 * `<x>.add_url_rule("/a", ..., view_func=C.as_view(...))` (Flask, view passed directly or through a local variable).
 */
private predicate registeredClass(Class c, string route) {
  exists(Call reg, Attribute a |
    a = reg.getFunc() and
    a.getName() = "add_resource" and
    namesClass(reg.getArg(0), c) and
    route = reg.getArg([1 .. count(reg.getAnArg())]).(StringLiteral).getText()
  )
  or
  exists(Call reg, Attribute a, Call asView, Attribute av, Expr view |
    a = reg.getFunc() and
    a.getName() = "add_url_rule" and
    route = [reg.getArg(0), keywordValue(reg, "rule")].(StringLiteral).getText() and
    view = [reg.getArg(2), keywordValue(reg, "view_func")] and
    av = asView.getFunc() and
    av.getName() = "as_view" and
    namesClass(av.getObject(), c) and
    DataFlow::localFlow(DataFlow::exprNode(asView), DataFlow::exprNode(view))
  )
}

/** Holds if `f` is an HTTP method defined directly in a registered class (inherited methods are not followed). */
predicate classRouteHandler(Function f, string method, string route) {
  exists(Class c |
    registeredClass(c, route) and
    f = c.getAMethod() and
    method = f.getName() and
    method in ["get", "post", "put", "delete", "patch", "head", "options"]
  )
}

/** A parameter of a route handler: user input enters here. */
predicate routeParameter(DataFlow::ParameterNode p) {
  // every parameter kind: positional, *args, keyword-only, **kwargs. `self` of a class handler is not input
  exists(Function f, Parameter a | routeHandler(f, _, _) and a = p.getParameter() |
    (
      a = f.getAnArg() or
      a = f.getVararg() or
      a = f.getAKeywordOnlyArg() or
      a = f.getKwarg()
    ) and
    not (classRouteHandler(f, _, _) and a = f.getArg(0))
  )
}
