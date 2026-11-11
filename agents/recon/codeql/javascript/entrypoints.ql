/**
 * @name AutoCVE entrypoints
 * @description Places where user input actually enters the program. Two kinds:
 *              nodes the CodeQL standard library already models as remote flow
 *              sources, and HTTP route handlers (Routes.qll). A route row's
 *              line is the handler function's first line, and `guard` the
 *              access requirement declared at registration ("" if none).
 * @kind table
 * @id autocve/entrypoints
 */

import javascript
import Common
import Routes

from string path, string kind, string route, string guard, int line
where
  exists(RemoteFlowSource src, Location loc |
    loc = src.getAstNode().getLocation() and
    analyzed(loc.getFile()) and
    path = loc.getFile().getRelativePath() and
    line = loc.getStartLine() and
    kind = "remote_flow_source:" + src.getSourceType() and
    route = "" and
    guard = ""
  )
  or
  exists(Function f, string method, Location loc |
    routeHandler(f, method, route, guard) and
    loc = f.getLocation() and
    analyzed(loc.getFile()) and
    path = loc.getFile().getRelativePath() and
    line = loc.getStartLine() and
    kind = "http_route:" + method
  )
select path, kind, route, guard, line
