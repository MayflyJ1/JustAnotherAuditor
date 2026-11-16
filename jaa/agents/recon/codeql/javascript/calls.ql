/**
 * @name AutoCVE call sites
 * @description Every call and `new` with its syntactic callee name. Resolution
 *              to a concrete function is left to the ingest step and the LLM
 *              pass. Calls outside any function have the module as caller,
 *              named by its relative file path.
 * @kind table
 * @id autocve/calls
 */

import javascript
import Common

from InvokeExpr c, StmtContainer caller, string kind, string qualname, int start, Location loc
where
  loc = c.getLocation() and
  analyzed(loc.getFile()) and
  caller = c.getContainer() and
  (
    kind = "function" and
    qualname = funcQualname(caller) and
    start = caller.(Function).getLocation().getStartLine()
    or
    caller instanceof TopLevel and
    kind = "module" and
    qualname = loc.getFile().getRelativePath() and
    start = 1
  )
select
  loc.getFile().getRelativePath() as path,
  kind as caller_kind,
  qualname as caller_qualname,
  start as caller_start_line,
  c.getCalleeName() as callee_name,
  loc.getStartLine() as line
