/**
 * Shared helpers for the JavaScript/TypeScript recon queries: which files are
 * analyzed, and the names given to functions (same roles as Python's
 * Function.getName() / getQualifiedName()).
 */

import javascript

/**
 * Holds if `f` is part of the analyzed code: inside the source root, not a
 * test file and not a type declaration file. Tests often sit next to the code
 * (`foo.test.ts`), so `--exclude-dir DIR` cannot remove them (`--exclude-file` patterns can).
 */
predicate analyzed(File f) {
  exists(f.getRelativePath()) and
  not f.getRelativePath()
      .regexpMatch("(.*/)?(__tests__|__mocks__)/.*|.*\\.(test|spec|e2e)\\.[cm]?[jt]sx?|.*\\.d\\.[cm]?ts")
}

/** Gets the name `f` is known by: its own name, or the method, field, variable or property it is bound to. */
string funcName(Function f) {
  result = f.getName()
  or
  not exists(f.getName()) and
  (
    result = any(MemberDeclaration m | m.getInit() = f).getName()
    or
    result = any(VariableDeclarator d | d.getInit() = f).getBindingPattern().(VarDecl).getName()
    or
    result = any(ValueProperty p | p.getInit() = f).getName()
    or
    not exists(MemberDeclaration m | m.getInit() = f) and
    not exists(VariableDeclarator d | d.getInit() = f and d.getBindingPattern() instanceof VarDecl) and
    not exists(ValueProperty p | p.getInit() = f and exists(p.getName())) and
    result = "<anonymous>"
  )
}

/** Gets the class that declares `f` as a method or field, if any. */
private ClassDefinition declaringClass(Function f) {
  exists(MemberDeclaration m | m.getInit() = f and result = m.getDeclaringClass())
}

/**
 * Gets the dotted name of `f`: `Class.method` for class members, `outer.inner`
 * for nested functions, otherwise the name.
 */
string funcQualname(Function f) {
  exists(string prefix |
    (
      prefix = declaringClass(f).getName() + "."
      or
      not exists(declaringClass(f)) and
      prefix = funcQualname(f.getEnclosingContainer()) + "."
      or
      not exists(declaringClass(f)) and
      not f.getEnclosingContainer() instanceof Function and
      prefix = ""
    ) and
    result = prefix + funcName(f)
  )
}
