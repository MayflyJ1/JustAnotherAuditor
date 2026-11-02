/**
 * @name AutoCVE taint paths
 * @description Taint flow from user input to sinkable operations. Sources are
 *              CodeQL remote flow sources plus parameters of decorator-declared
 *              route handlers (Routes.qll), the same two kinds as
 *              entrypoints.ql. No barriers or sanitizers on purpose: whether a
 *              defense holds is decided in Lv2, so Lv1 must not cut paths early.
 * @kind path-problem
 * @problem.severity warning
 * @id autocve/taintpaths
 */

import python
import semmle.python.dataflow.new.DataFlow
import semmle.python.dataflow.new.TaintTracking
import semmle.python.dataflow.new.RemoteFlowSources
import Sinkable
import Routes

module Config implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) {
    n instanceof RemoteFlowSource
    or
    routeParameter(n)
  }

  predicate isSink(DataFlow::Node n) { sinkable(n, _, _) }
}

module Flow = TaintTracking::Global<Config>;

import Flow::PathGraph

from Flow::PathNode source, Flow::PathNode sink, string kind
where
  Flow::flowPath(source, sink) and
  sinkable(sink.getNode(), _, kind)
select sink.getNode(), source, sink, "$@ reaches " + kind + " sink.", source.getNode(),
  "remote input"
