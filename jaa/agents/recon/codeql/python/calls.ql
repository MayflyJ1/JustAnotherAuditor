/**
 * @name AutoCVE call sites
 * @description Every call site with its syntactic callee name. Resolution to a
 *              concrete function is left to the ingest step and the LLM pass,
 *              so that unresolved calls stay visible instead of being dropped.
 *              Calls outside any function are kept: the caller is then the
 *              enclosing class or module (`caller_kind`); a module caller is
 *              named by its relative file path.
 * @kind table
 * @id autocve/calls
 */

import python

string scopeKind(Scope s) {
  s instanceof Function and result = "function"
  or
  s instanceof Class and result = "class"
  or
  s instanceof Module and result = "module"
}

string scopeName(Scope s) {
  result = s.(Function).getQualifiedName()
  or
  result = s.(Class).getQualifiedName()
  or
  // Module.getName() is not always populated, so a module is named by its file
  result = s.(Module).getFile().getRelativePath()
}

// Module has no location of its own, so its start line is 1.
int scopeStartLine(Scope s) {
  result = s.(Function).getLocation().getStartLine()
  or
  result = s.(Class).getLocation().getStartLine()
  or
  s instanceof Module and result = 1
}

from Call c, Scope caller, string calleeName, Location loc
where
  loc = c.getLocation() and
  exists(loc.getFile().getRelativePath()) and
  caller = c.getScope() and
  (
    calleeName = c.getFunc().(Name).getId()
    or
    calleeName = c.getFunc().(Attribute).getName()
  )
select
  loc.getFile().getRelativePath() as path,
  scopeKind(caller) as caller_kind,
  scopeName(caller) as caller_qualname,
  scopeStartLine(caller) as caller_start_line,
  calleeName as callee_name,
  loc.getStartLine() as line
