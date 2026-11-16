/**
 * The set of sinkable operations, shared by sinkable.ql and taintpaths.ql so
 * both see exactly the same sinks. `sink` is the argument that matters, `op` is
 * the operation it is passed to.
 */

import python
import semmle.python.Concepts
import semmle.python.dataflow.new.DataFlow

predicate sinkable(DataFlow::Node sink, DataFlow::Node op, string kind) {
  sink = op.(CodeExecution).getCode() and kind = "code_execution"
  or
  sink = op.(SqlExecution).getSql() and kind = "sql_execution"
  or
  sink = op.(NoSqlExecution).getQuery() and kind = "nosql_execution"
  or
  sink = op.(SystemCommandExecution).getCommand() and kind = "command_execution"
  or
  sink = op.(Decoding).getAnInput() and kind = "decoding"
  or
  sink = op.(FileSystemAccess).getAPathArgument() and kind = "filesystem_access"
  or
  sink = op.(FileSystemWriteAccess).getADataNode() and kind = "filesystem_write"
  or
  sink = op.(Http::Client::Request).getAUrlPart() and kind = "http_client_request"
  or
  sink = op.(XML::XPathExecution).getXPath() and kind = "xpath_execution"
  or
  sink = op.(Ldap::LdapExecution).getFilter() and kind = "ldap_filter"
  or
  sink = op.(Ldap::LdapExecution).getBaseDn() and kind = "ldap_basedn"
  or
  sink = op.(TemplateConstruction).getSourceArg() and kind = "template_construction"
  or
  sink = op.(RegexExecution).getRegex() and kind = "regex_execution"
}
