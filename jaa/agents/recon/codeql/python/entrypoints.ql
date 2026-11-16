/**
 * @name AutoCVE entrypoints
 * @description Places where user input actually enters the program. Two kinds:
 *              nodes the CodeQL standard library already models as remote flow
 *              sources, and HTTP route declarations found syntactically from
 *              decorators (covers FastAPI/Flask-style routing regardless of
 *              whether the framework is modelled). See Routes.qll. `guard`
 *              (access requirement declared at registration) is not
 *              extracted for Python yet and is always "".
 * @kind table
 * @id autocve/entrypoints
 */

import python
import semmle.python.dataflow.new.RemoteFlowSources
import Routes

from string path, string kind, string route, int line
where
  exists(RemoteFlowSource src, Location loc |
    loc = src.getLocation() and
    exists(loc.getFile().getRelativePath()) and
    path = loc.getFile().getRelativePath() and
    line = loc.getStartLine() and
    kind = "remote_flow_source:" + src.getSourceType() and
    route = ""
  )
  or
  exists(Function f, string method, Location loc |
    routeHandler(f, method, route) and
    loc = f.getLocation() and
    exists(loc.getFile().getRelativePath()) and
    path = loc.getFile().getRelativePath() and
    line = loc.getStartLine() and
    kind = "http_route:" + method
  )
select path, kind, route, "" as guard, line
