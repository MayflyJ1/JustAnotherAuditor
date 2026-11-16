/**
 * @name AutoCVE function map
 * @description Every function in the target (declarations, expressions,
 *              arrows, methods), with its full body span. Names follow
 *              Common.qll: anonymous functions take the name of what they are
 *              bound to, or `<anonymous>`.
 * @kind table
 * @id autocve/functions
 */

import javascript
import Common

from Function f, Location loc
where
  loc = f.getLocation() and
  analyzed(loc.getFile()) and
  // implicit constructor CodeQL adds to a class without one (no source of its own)
  not exists(ConstructorDeclaration c | c.getBody() = f and c.isSynthetic())
select
  loc.getFile().getRelativePath() as path,
  funcName(f) as name,
  funcQualname(f) as qualname,
  loc.getStartLine() as start_line,
  loc.getEndLine() as end_line
