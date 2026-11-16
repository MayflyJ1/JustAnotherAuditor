/**
 * @name AutoCVE defenses
 * @description Defense candidates. Two roles:
 *              - `site`: a node the CodeQL library models as a defense (HTML
 *                sanitizer call, path normalization, path barrier guard).
 *                `descr` is the API name (Callee.qll) or the node text.
 *              - `def`: a project function whose name looks like a defense
 *                (`kind = name_heuristic`, same pattern as the Python pack).
 *                `descr` is its qualified name. Noisy by design; the LLM pass
 *                filters it.
 * @kind table
 * @id autocve/defense
 */

import javascript
import semmle.javascript.security.dataflow.TaintedPathCustomizations
import Callee
import Common

predicate defenseSite(DataFlow::Node n, string kind, string descr) {
  exists(HtmlSanitizerCall c | n = c and kind = "escaping:html" and descr = opName(c))
  or
  exists(DataFlow::CallNode c |
    c = DataFlow::moduleMember("path", ["normalize", "resolve", "relative"]).getACall() and
    n = c and
    kind = "path_normalization" and
    descr = opName(c)
  )
  or
  n instanceof TaintedPath::BarrierGuard and kind = "safe_access_check" and descr = opName(n)
}

predicate defenseName(Function f) {
  funcName(f)
      .regexpMatch("(?i).*(saniti[sz]|escape|valid|check|safe|allow|block|clean|normali[sz]|is_in|verify|quote|permi|authori[sz]|authenticat).*")
}

from string path, string role, string kind, string descr, int line
where
  exists(DataFlow::Node n, Location loc |
    defenseSite(n, kind, descr) and
    loc = n.getAstNode().getLocation() and
    analyzed(loc.getFile()) and
    path = loc.getFile().getRelativePath() and
    line = loc.getStartLine() and
    role = "site"
  )
  or
  exists(Function f, Location loc |
    defenseName(f) and
    loc = f.getLocation() and
    analyzed(loc.getFile()) and
    path = loc.getFile().getRelativePath() and
    line = loc.getStartLine() and
    role = "def" and
    kind = "name_heuristic" and
    descr = funcQualname(f)
  )
select path, role, kind, descr, line
