# Express authorization idioms

Sources:
- Routing: https://expressjs.com/en/guide/routing.html
- Using middleware: https://expressjs.com/en/guide/using-middleware.html
- Error handling: https://expressjs.com/en/guide/error-handling.html
- API reference (Router, req.params, app.use): https://expressjs.com/en/5x/api.html
- Migrating to Express 5: https://expressjs.com/en/guide/migrating-5.html

Express has no built-in authorization. Checks are middleware functions `(req, res, next)` that either end the
response (401, 403) or call `next()`. A middleware that calls `next()` on failure, or only sets `req.user` to
`null`, is not a check.

## Where a check can live

Look at all levels. The handler body often shows nothing.

1. The route's own middleware: `router.put('/items/:id', requireAuth, requireRole('admin'), handler)`. Every
   function before the last one runs first, in order.
2. Router-level middleware: `router.use(fn)` runs for the routes of that router registered after it.
3. Mount-level middleware: `app.use('/admin', requireAdmin, adminRouter)` applies to everything mounted under
   that prefix.
4. Application-level middleware: `app.use(fn)` runs for every request that reaches routes registered after it.

Order matters: middleware only covers routes registered after it on the same app or router. A route defined
before `app.use(requireAuth)` is not covered by it. Search for every `use(` on the app and on each router in the
chain from the app to the handler, and note the registration order.

## Reading a middleware

- Find the failure branch. It must return a response (or call `next(err)`) and not continue to `next()`.
- Path conditions: middleware that skips some paths (`if (req.path.startsWith('/public')) return next()`, an
  `unless(...)` wrapper, an allow list) compares strings itself. The router matches paths case-insensitively and
  ignores a trailing slash by default; a hand-written comparison may not. Compare the skip condition with how the
  router would match the same request.
- `req.params` only holds the parameters of the route that matched at that level. A router mounted at
  `/projects/:projectId` does not see `projectId` unless created with `Router({ mergeParams: true })`. A check in
  one router may read a parameter the handler in another never uses, or the reverse.
- Express 4 does not catch a rejected promise from an `async` middleware; the request hangs or the process logs
  an unhandled rejection. Express 5 passes it to the error handler. Neither lets the request through, but a
  `try { ... } catch { next() }` around a check does.

## Input and binding

- Query strings: with the extended parser (Express 4 default, `qs`), `?id[]=1&id[]=2` is an array and
  `?user[role]=admin` an object. A check written for a string may compare an array or object.
- Bodies: `express.json()` accepts any JSON shape unless a schema validator runs. Look for the validator
  (OpenAPI, zod, joi, ajv, class-validator) and whether it rejects unknown fields or only logs.
- Copying the body into a stored object (`{ ...existing, ...req.body }`, `Object.assign(obj, req.body)`, ORM
  `update(req.body)`) lets the caller set any field, including owner, project or role fields.
- Recursive merge of request data into an object can write `__proto__` keys into `Object.prototype`
  (prototype pollution), which changes default values everywhere in the process.

## Common gaps

- A route registered before the authentication middleware, or on a router mounted outside the protected prefix.
- A sibling route on the same resource with a weaker middleware list.
- An object loaded by an id from the path or body with no comparison to the current user, tenant or URL parent.
- The same data reachable through a second route (export, bulk, search, WebSocket, server-sent events) that skips
  the middleware the main route uses.
