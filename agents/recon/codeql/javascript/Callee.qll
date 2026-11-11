/**
 * Names for the function a call invokes, shared by sinkable.ql and defense.ql.
 *
 * `apiName` keeps the dotted form when the leftmost name is bound by an import
 * or a `require` (`fs.readFile`, `child_process.exec`). Otherwise the base is a
 * local object whose type we do not know, so it is replaced by `*`
 * (`pool.query` -> `*.query`). Same rule as the Python pack.
 */

import javascript

/** Holds if `v` is declared by an import specifier or by a `require(...)` declarator. */
private predicate importedVar(Variable v) {
  exists(ImportSpecifier s | s.getLocal().getVariable() = v)
  or
  exists(VariableDeclarator d, VarDecl decl |
    decl.getVariable() = v and
    decl.getParent*() = d.getBindingPattern() and
    d.getInit().(CallExpr).getCalleeName() = "require"
  )
}

private string dotted(Expr e) {
  result = e.(VarAccess).getName() and importedVar(e.(VarAccess).getVariable())
  or
  result = "*" and e instanceof VarAccess and not importedVar(e.(VarAccess).getVariable())
  or
  result = "*" and not e instanceof VarAccess and not e instanceof PropAccess
  or
  result = dotted(e.(PropAccess).getBase()) + "." + e.(PropAccess).getPropertyName()
}

/** Gets the API-style name of the function called by `c`. */
string apiName(InvokeExpr c) {
  exists(Expr f | f = c.getCallee().getUnderlyingValue() |
    result = f.(VarAccess).getName()
    or
    not f instanceof VarAccess and result = dotted(f)
    or
    f instanceof PropAccess and not exists(f.(PropAccess).getPropertyName()) and result = "*"
  )
}

/** Gets the API-style name of the operation node `n`, or its string form when it is not a call. */
string opName(DataFlow::Node n) {
  result = apiName(n.asExpr())
  or
  not n.asExpr() instanceof InvokeExpr and result = n.toString()
}

/** Gets the syntactic callee name of the operation node `n`, or "" when it has none. */
string opCallee(DataFlow::Node n) {
  result = n.asExpr().(InvokeExpr).getCalleeName()
  or
  not exists(n.asExpr().(InvokeExpr).getCalleeName()) and result = ""
}
