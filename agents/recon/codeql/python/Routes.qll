/**
 * HTTP route handlers found syntactically from decorators (FastAPI/Flask style)
 * and from class registrations (Flask-RESTful add_resource, Flask add_url_rule
 * with as_view, add_url_rule with the class itself as the view as indico's
 * IndicoBlueprint does), Flask add_url_rule with a function view, Django URL
 * patterns (path, re_path, url) and DRF router.register,
 * whether or not CodeQL models the framework. Shared by entrypoints.ql and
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
  // Django `path("<route>", <view function>)`: function views, @api_view included
  exists(Call reg, Expr view |
    djangoPath(reg, route, view) and
    refersToFunction(view, f) and
    method = "route"
  )
  or
  // Flask `<x>.add_url_rule("<rule>", <endpoint>, <function>)` (or `view_func=`)
  refersToFunction(addUrlRule(_, route), f) and
  method = "route"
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

/**
 * Holds if module `mod` is module `m` or one of its submodules. `m` may be a dotted suffix of the name CodeQL
 * gives `mod` (source root spelled differently, e.g. `src.app.views` for `app.views`).
 */
bindingset[m]
private predicate inModule(Module mod, string m) {
  exists(string n | n = mod.getName() |
    n = m or n.matches(m + ".%") or n.matches("%." + m) or n.matches("%." + m + ".%")
  )
}

/**
 * Gets the module that `n` is imported from by `from <module> import <n>` (or `... import X as <n>`) in its module.
 * Relative imports are resolved (`from .views import C` gives "<package>.views").
 */
private string importedFrom(Name n) {
  exists(Alias al, ImportMember im |
    al.getAsname().(Name).getId() = n.getId() and
    al.getAsname().getEnclosingModule() = n.getEnclosingModule() and
    im = al.getValue() and
    result = im.getModule().(ImportExpr).getImportedModuleName()
  )
}

/**
 * Gets the name that `n` has in the module it is imported from: `handler` for `from m import handler as api_handler`
 * (indico), else the name of `n` itself.
 */
private string sourceName(Name n) {
  exists(Alias al, ImportMember im |
    al.getAsname().(Name).getId() = n.getId() and
    al.getAsname().getEnclosingModule() = n.getEnclosingModule() and
    im = al.getValue() and
    result = im.getName()
  )
  or
  not exists(Alias al |
    al.getAsname().(Name).getId() = n.getId() and
    al.getAsname().getEnclosingModule() = n.getEnclosingModule() and
    al.getValue() instanceof ImportMember
  ) and
  result = n.getId()
}

/**
 * Holds if `n` names class `c`: a class of that name in the same module; else, if `n` is imported
 * with `from <module> import`, the class in that module or its submodules (so `from django.views.generic
 * import ListView` names no source class, not every source class called `ListView`); else any class of that name.
 */
private predicate namesClass(Name n, Class c) {
  c.getName() = n.getId() and c.getEnclosingModule() = n.getEnclosingModule()
  or
  c.getName() = sourceName(n) and
  not exists(Class local | local.getName() = n.getId() and local.getEnclosingModule() = n.getEnclosingModule()) and
  (
    inModule(c.getEnclosingModule(), importedFrom(n))
    or
    not exists(importedFrom(n))
  )
}

/**
 * Gets the view of `<x>.add_url_rule(<rule>, <endpoint>, <view>)` (or `rule=`, `view_func=`); `route` is the literal
 * rule, or "" when it is built at runtime (indico `prefix + '/attachments'` in a loop).
 */
private Expr addUrlRule(Call reg, string route) {
  exists(Attribute a |
    a = reg.getFunc() and
    a.getName() = "add_url_rule" and
    route = routeText([reg.getArg(0), keywordValue(reg, "rule")]) and
    result = [reg.getArg(2), keywordValue(reg, "view_func")]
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

/**
 * Gets the dotted module name that `n` is bound to by an import in its module:
 * `from a.b import m` / `from . import m` gives "a.b.m", `import a.b as m` gives "a.b".
 */
private string importedModule(Name n) {
  exists(Alias al |
    al.getAsname().(Name).getId() = n.getId() and
    al.getAsname().getEnclosingModule() = n.getEnclosingModule()
  |
    exists(ImportMember im | im = al.getValue() |
      result = im.getModule().(ImportExpr).getImportedModuleName() + "." + im.getName()
    )
    or
    result = al.getValue().(ImportExpr).getImportedModuleName()
  )
}

/**
 * Holds if `<module>.<name>` in `a` resolves to a definition in `m`: `<module>` is imported from `m`.
 * Exact module, or `<module>`'s import path is a dotted suffix of the module name. Same-name classes or functions
 * in other modules (wger `admin_notes.ListView`, `contract.ListView`) are not mixed.
 */
private predicate attributeModule(Attribute a, Module m) {
  exists(string name | name = importedModule(a.getObject()) |
    m.getName() = name or m.getName().matches("%." + name)
  )
}

/**
 * Holds if `e` names class `c`: a `Name` (see `namesClass`) or `<module>.<Class>`.
 * `<module>.<Class>` is the class in the imported module. If `<module>` is imported from a library
 * (`from django.views import generic`), it names no source class. Only a `<module>` not bound by an
 * import falls back to any class of that name.
 */
private predicate refersToClass(Expr e, Class c) {
  namesClass(e.(Name), c)
  or
  exists(Attribute a | a = e and c.getName() = a.getName() |
    attributeModule(a, c.getEnclosingModule())
    or
    not exists(importedModule(a.getObject()))
  )
}

/** Holds if `e` names module-level function `f`: a `Name` (same module first, else any) or `<module>.<function>` (see below). */
private predicate refersToFunction(Expr e, Function f) {
  f.getScope() instanceof Module and
  (
    exists(Name n | n = e |
      f.getName() = n.getId() and f.getEnclosingModule() = n.getEnclosingModule()
      or
      // `from <module> import f` (or `... import f as g`): only that module or its submodules
      // (library imports name no source function)
      f.getName() = sourceName(n) and
      not exists(Function local |
        local.getScope() = n.getEnclosingModule() and local.getName() = n.getId()
      ) and
      (
        inModule(f.getEnclosingModule(), importedFrom(n))
        or
        not exists(importedFrom(n))
      )
    )
    or
    // `<module>.<function>`: the function in the imported module (same rule as refersToClass)
    exists(Attribute a | a = e and f.getName() = a.getName() |
      attributeModule(a, f.getEnclosingModule())
      or
      not exists(importedModule(a.getObject()))
    )
  )
}

/**
 * Holds if class `c` itself is the view of `<x>.add_url_rule(...)`: blueprints that turn the class into a view
 * (indico `IndicoBlueprint` with its `RH` request handlers). Not plain Flask, which needs `as_view`.
 * Also a class passed to a call that builds the view (indico `_dispatch(RHEventX, RHCategoryX)` picks one per request).
 */
private predicate directClass(Class c, string route) {
  refersToClass([addUrlRule(_, route), addUrlRule(_, route).(Call).getAnArg()], c)
}

/**
 * indico `RH` request handler hooks, called in this order for each request (`RH._do_process`): `_process_args`
 * loads objects from the URL and request, `_check_access` checks permission, `_process` (or `_process_<VERB>`) acts.
 */
private string rhMethod() {
  result in [
      "_process_args", "_check_access", "_process", "_process_GET", "_process_POST", "_process_PUT",
      "_process_PATCH", "_process_DELETE"
    ]
}

/** Holds if `reg` is Django `path`/`re_path`/`url("<route>", view, ...)`; `view` is the second argument or `view=`. */
private predicate djangoPath(Call reg, string route, Expr view) {
  [reg.getFunc().(Name).getId(), reg.getFunc().(Attribute).getName()] in ["path", "re_path", "url"] and
  route = reg.getArg(0).(StringLiteral).getText() and
  view = [reg.getArg(1), keywordValue(reg, "view")]
}

/**
 * Holds if class `c` is a Django/DRF view registered at the literal URL `route`:
 * `<router>.register("<prefix>", C)` (DRF, also `prefix=`, `viewset=`), or `path("<route>", C.as_view(...))`.
 * The literal prefix is required, so `admin.site.register(Model, ...)` is not a route.
 */
private predicate djangoClass(Class c, string route) {
  exists(Call reg, Attribute a |
    a = reg.getFunc() and
    a.getName() = "register" and
    route = [reg.getArg(0), keywordValue(reg, "prefix")].(StringLiteral).getText() and
    refersToClass([reg.getArg(1), keywordValue(reg, "viewset")], c) and
    // a router is an instance; `<Class>.register("json", JSONSerializer)` is a class-level registry (indico)
    not refersToClass(a.getObject(), _)
  )
  or
  exists(Call reg, Call asView, Attribute av |
    djangoPath(reg, route, asView) and
    av = asView.getFunc() and
    av.getName() = "as_view" and
    refersToClass(av.getObject(), c)
  )
}

/** Holds if `a` is `c` or a base class of `c` defined in the source (DRF access control often lives in project mixins). */
private predicate ancestorOrSelf(Class c, Class a) {
  a = c
  or
  exists(Class b | refersToClass(c.getABase(), b) and b != c and ancestorOrSelf(b, a))
}

/**
 * DRF/Django view methods that handle a request or scope its objects (`get_queryset`, `get_object`, `perform_*`),
 * and Django class-based view hooks that run per request (`dispatch` holds the permission checks of many
 * projects, wger gym views; `form_valid` saves, `get_form`/`get_initial`/`get_context_data` read objects).
 */
private string djangoViewMethod() {
  result in [
      "get", "post", "put", "delete", "patch", "head", "options", "list", "create", "retrieve",
      "update", "partial_update", "destroy", "get_queryset", "get_object", "perform_create",
      "perform_update", "perform_destroy", "dispatch", "form_valid", "get_form", "get_form_kwargs",
      "get_initial", "get_context_data", "test_func", "has_permission"
    ]
}

/** Holds if `f` is a DRF extra action: decorated with `@action(...)` or `@action`. */
private predicate isDrfAction(Function f) {
  exists(Expr d | d = f.getADecorator() |
    d.(Call).getFunc().(Name).getId() = "action" or
    d.(Call).getFunc().(Attribute).getName() = "action" or
    d.(Name).getId() = "action"
  )
}

/**
 * Holds if `f` is an HTTP method defined directly in a registered Flask class (inherited methods are not followed),
 * or a view method of a Django/DRF view class or of its base classes in the source.
 */
predicate classRouteHandler(Function f, string method, string route) {
  exists(Class c |
    registeredClass(c, route) and
    f = c.getAMethod() and
    method = f.getName() and
    method in ["get", "post", "put", "delete", "patch", "head", "options"]
  )
  or
  exists(Class c, Class a |
    djangoClass(c, route) and
    ancestorOrSelf(c, a) and
    f = a.getAMethod() and
    method = f.getName() and
    (method = djangoViewMethod() or isDrfAction(f))
  )
  or
  // the hook that runs: defined in the class or its nearest source base defining it (access checks live in
  // shared bases such as `RHManageEventBase`; overridden hooks of further bases, e.g. the empty `RH._check_access`, do not run)
  exists(Class c, Class a |
    directClass(c, route) and
    ancestorOrSelf(c, a) and
    f = a.getAMethod() and
    method = f.getName() and
    method = rhMethod() and
    not exists(Class b |
      ancestorOrSelf(c, b) and ancestorOrSelf(b, a) and b != a and b.getAMethod().getName() = method
    )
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
