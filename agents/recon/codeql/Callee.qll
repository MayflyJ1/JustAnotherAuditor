/**
 * Names for the function a call invokes, shared by sinkable.ql and defense.ql.
 *
 * `apiName` keeps the dotted form when the leftmost name is bound by an import
 * in the same module (`subprocess.run`, `os.path.normpath`). Otherwise the base
 * is a local object whose type we do not know, so it is replaced by `*`
 * (`cursor.execute` -> `*.execute`). This keeps one name per API so rows can be
 * grouped by it.
 */

import python
import semmle.python.dataflow.new.DataFlow

private predicate importedName(Name n) {
  exists(Import imp |
    imp.getEnclosingModule() = n.getEnclosingModule() and
    imp.getAName().getAsname().(Name).getId() = n.getId()
  )
}

private string dotted(Expr e) {
  result = e.(Name).getId() and importedName(e)
  or
  result = "*" and e instanceof Name and not importedName(e)
  or
  result = "*" and not e instanceof Name and not e instanceof Attribute
  or
  result = dotted(e.(Attribute).getObject()) + "." + e.(Attribute).getName()
}

/** Gets the API-style name of the function called by `c`. */
string apiName(Call c) {
  exists(Expr f | f = c.getFunc() |
    result = f.(Name).getId()
    or
    result = dotted(f.(Attribute).getObject()) + "." + f.(Attribute).getName()
    or
    not f instanceof Name and not f instanceof Attribute and result = "*"
  )
}

/** Gets the syntactic callee name of `c`, same rule as calls.ql. */
string calleeName(Call c) {
  result = c.getFunc().(Name).getId()
  or
  result = c.getFunc().(Attribute).getName()
}

/** Gets the API-style name of the operation node `n`, or its string form when it is not a call. */
string opName(DataFlow::Node n) {
  result = apiName(n.asExpr())
  or
  not n.asExpr() instanceof Call and result = n.toString()
}

/** Gets the syntactic callee name of the operation node `n`, or "" when it is not a call. */
string opCallee(DataFlow::Node n) {
  result = calleeName(n.asExpr())
  or
  not exists(calleeName(n.asExpr())) and result = ""
}
