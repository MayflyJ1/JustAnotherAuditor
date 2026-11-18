# Class-based controllers with a route table

Applies to apps that subclass a controller base class and register routes through it, for example:

```ts
this.route({ method: 'put', path: '/:projectId/features/:featureName', permission: UPDATE_FEATURE,
             handler: this.updateFeature, middleware: [validate(...)] });
this.get('/:projectId/features', this.getFeatures, READ_FEATURE);
this.use('/projects', new ProjectController(config, services).router);
```

The base class turns each entry into Express routes (see `express.md`), usually as
`this.app[method](path, ...builtInMiddleware, checkPermission(permission), ...middleware, handler.bind(this))`.
The map's `guard` column holds the declared `permission` (or the helper's default when none is passed) only when
the run used a route model for this base class (`--routes-query`); with the default model these routes are not in the map
and `guard` is empty, so read the registration call itself.

## Read the base class first

1. Open the base class `route`, `get`, `post`, `put`, `patch`, `delete`, `use` methods. List the middleware they
   add to every route and their order.
2. Read the permission middleware:
   - What does the "no permission" constant (often `NONE`) do? Usually it skips the check entirely, so the
     route is open to anyone who reaches it (after authentication, if authentication runs earlier).
   - An array of permissions: any of them, or all of them?
   - Scope: does it evaluate the permission globally, or in a project or environment? Where does it take the
     project from: `req.params.projectId`, `req.body.project`, a query parameter, or a lookup from another id?
     If it reads a different place than the handler uses, the caller can pass a project they control to the
     check and another project to the handler.
3. Find where authentication runs: app-level middleware for path prefixes (`/api/admin`, `/api/client`), token
   type checks (admin token vs client token vs personal token), and which prefixes are exempt.

## Per route

- `guard` names a permission: confirm the middleware enforces it, then check object binding (below).
- `guard` is the "no permission" constant: the handler or the service it calls must check access itself.
  Look for explicit checks inside the handler (`checkPermission`, `hasPermission`, `isAdmin`, ownership
  comparisons) and compare with sibling routes on the same resource.
- `guard` differs between methods of the same path: compare what each method lets the caller change.

## Object binding in nested routes

For `/:projectId/features/:featureName/...` with a project-scoped permission, the permission proves the caller
may act in `projectId`. Then check, in the handler and the service it calls:

- The child is loaded with both ids (`WHERE project = ? AND name = ?`), or loaded and then compared with the
  URL project. Loading by `featureName` alone and acting on it is a cross-project access.
- Body ids: bulk routes and routes that reference other objects (`parent`, `dependency`, `linkId`,
  `strategyId`, `segmentId`, `environment`) must check each referenced object against the URL project too.
- Sub-resource ids (`/link/:linkId`, `/comments/:id`): the sub-resource must belong to the parent in the path,
  not just exist.
- Services: a service method taking `(projectId, featureName, ...)` may ignore `projectId` in its query. Read the
  store or query code it calls.

## Common gaps

- A newer controller for a sub-resource whose handlers load the object by its own id only.
- A bulk or batch route next to a single-item route with full binding.
- A route with the "no permission" constant whose handler checks a weaker permission than its siblings, or checks
  it in a different project than the one it modifies.
- Admin-token-only operations reachable with a lower token type because the authentication middleware for that
  prefix accepts several token types.
