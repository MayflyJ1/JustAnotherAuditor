/**
 * The set of sinkable operations, shared by sinkable.ql and taintpaths.ql so
 * both see exactly the same sinks. `sink` is the node that matters, `op` is the
 * call it is passed to (the sink itself when it is not a call argument).
 * Taken from the sink classes of the CodeQL security queries, since the
 * JavaScript library has no concept classes for most of these operations.
 *
 * Exception: the prototype-pollution sink class is the base of every property
 * assignment (`this.x = v` included), thousands per project. Only the bases
 * CodeQL's own two-state analysis (a key chosen by the attacker yields
 * `Object.prototype`, which then reaches the assignment) reaches are kept,
 * minus the library-input flows its query also drops.
 */

import javascript
import semmle.javascript.security.dataflow.SqlInjectionCustomizations
import semmle.javascript.security.dataflow.NosqlInjectionCustomizations
import semmle.javascript.security.dataflow.CommandInjectionCustomizations
import semmle.javascript.security.dataflow.CodeInjectionCustomizations
import semmle.javascript.security.dataflow.TaintedPathCustomizations
import semmle.javascript.security.dataflow.RequestForgeryCustomizations
import semmle.javascript.security.dataflow.UnsafeDeserializationCustomizations
import semmle.javascript.security.dataflow.XxeCustomizations
import semmle.javascript.security.dataflow.XpathInjectionCustomizations
import semmle.javascript.security.dataflow.TemplateObjectInjectionCustomizations
import semmle.javascript.security.dataflow.RegExpInjectionCustomizations
import semmle.javascript.security.dataflow.PrototypePollutingAssignmentQuery as ProtoPollution
import semmle.javascript.security.dataflow.ServerSideUrlRedirectCustomizations
import semmle.javascript.security.dataflow.ReflectedXssCustomizations
import Common

private predicate sinkKind(DataFlow::Node sink, string kind) {
  sink instanceof SqlInjection::Sink and kind = "sql_execution"
  or
  sink instanceof NosqlInjection::Sink and kind = "nosql_execution"
  or
  sink instanceof CommandInjection::Sink and kind = "command_execution"
  or
  sink instanceof CodeInjection::Sink and kind = "code_execution"
  or
  sink instanceof TaintedPath::Sink and kind = "filesystem_access"
  or
  sink = any(FileSystemWriteAccess w).getADataNode() and kind = "filesystem_write"
  or
  sink instanceof RequestForgery::Sink and kind = "http_client_request"
  or
  sink instanceof UnsafeDeserialization::Sink and kind = "decoding"
  or
  sink instanceof Xxe::Sink and kind = "decoding"
  or
  sink instanceof XpathInjection::Sink and kind = "xpath_execution"
  or
  sink instanceof TemplateObjectInjection::Sink and kind = "template_construction"
  or
  sink instanceof RegExpInjection::Sink and kind = "regex_execution"
  or
  exists(DataFlow::Node src |
    ProtoPollution::PrototypePollutingAssignmentFlow::flow(src, sink) and
    not ProtoPollution::isIgnoredLibraryFlow(src, sink)
  ) and
  kind = "prototype_pollution"
  or
  sink instanceof ServerSideUrlRedirect::Sink and kind = "url_redirect"
  or
  sink instanceof ReflectedXss::Sink and kind = "reflected_xss"
}

predicate sinkable(DataFlow::Node sink, DataFlow::Node op, string kind) {
  sinkKind(sink, kind) and
  analyzed(sink.getFile()) and
  (
    exists(DataFlow::InvokeNode call | sink = call.getAnArgument() and op = call)
    or
    not exists(DataFlow::InvokeNode call | sink = call.getAnArgument()) and op = sink
  )
}
