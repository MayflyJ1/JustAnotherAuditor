/**
 * @name AutoCVE function map
 * @description Every function definition in the target, with its full body span.
 *              Function.getLocation() only covers the `def` header, so the end
 *              line is taken as the last line of any AST node scoped under the
 *              function (transitively, so nested defs are included).
 * @kind table
 * @id autocve/functions
 */

import python

from Function f, Location loc, int endLine
where
  loc = f.getLocation() and
  exists(loc.getFile().getRelativePath()) and
  endLine =
    max(AstNode n |
      n.getScope+() = f and n.getLocation().getFile() = loc.getFile()
    |
      n.getLocation().getEndLine()
    )
select
  loc.getFile().getRelativePath() as path,
  f.getName() as name,
  f.getQualifiedName() as qualname,
  loc.getStartLine() as start_line,
  endLine.maximum(loc.getEndLine()) as end_line
