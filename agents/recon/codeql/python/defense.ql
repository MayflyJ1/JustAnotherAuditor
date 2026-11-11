/**
 * @name AutoCVE defenses
 * @description Defense candidates. Two roles:
 *              - `site`: a call the CodeQL standard library models as a defense
 *                concept (path normalization, safe access check, escaping, NoSQL
 *                sanitizer). `descr` is the API name (see Callee.qll); the API
 *                itself has no definition in the target.
 *              - `def`: a project function whose name looks like a defense
 *                (`kind = name_heuristic`). `descr` is its qualified name. Noisy
 *                by design; the LLM pass filters it.
 * @kind table
 * @id autocve/defense
 */

import python
import semmle.python.Concepts
import semmle.python.dataflow.new.DataFlow
import Callee

predicate defenseSite(AstNode n, string kind, string descr) {
  exists(Path::PathNormalization p |
    n = p.asExpr() and kind = "path_normalization" and descr = opName(p)
  )
  or
  exists(Path::SafeAccessCheck::Range g |
    n = g.getNode() and kind = "safe_access_check" and descr = apiName(n)
  )
  or
  exists(Escaping e |
    n = e.asExpr() and kind = "escaping:" + e.getKind() and descr = opName(e)
  )
  or
  exists(NoSqlSanitizer s |
    n = s.asExpr() and kind = "nosql_sanitizer" and descr = opName(s)
  )
}

predicate defenseName(Function f) {
  f.getName()
      .regexpMatch("(?i).*(saniti[sz]|escape|valid|check|safe|allow|block|clean|normali[sz]|is_in|verify|quote|permi|authori[sz]|authenticat).*")
}

from string path, string role, string kind, string descr, int line
where
  exists(AstNode n, Location loc |
    defenseSite(n, kind, descr) and
    loc = n.getLocation() and
    path = loc.getFile().getRelativePath() and
    line = loc.getStartLine() and
    role = "site"
  )
  or
  exists(Function f, Location loc |
    defenseName(f) and
    loc = f.getLocation() and
    path = loc.getFile().getRelativePath() and
    line = loc.getStartLine() and
    role = "def" and
    kind = "name_heuristic" and
    descr = f.getQualifiedName()
  )
select path, role, kind, descr, line
