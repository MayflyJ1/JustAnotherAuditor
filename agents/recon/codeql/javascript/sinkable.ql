/**
 * @name AutoCVE sinkable operations
 * @description Every operation that *could* be used in a vulnerability. This is
 *              not a verdict: it is the set of places where attacker-controlled
 *              data would matter (Sinkable.qll). `line` is the line of the sink
 *              node, the same location taintpaths.ql reports as the sink.
 *              `sink_poss` is the API-style name of the operation (Callee.qll).
 * @kind table
 * @id autocve/sinkable
 */

import javascript
import Sinkable
import Callee

from DataFlow::Node sink, DataFlow::Node op, string kind, Location loc
where
  sinkable(sink, op, kind) and
  loc = sink.getAstNode().getLocation()
select loc.getFile().getRelativePath() as path, kind,
  opCallee(op) as callee_name, opName(op) as sink_poss, loc.getStartLine() as line
