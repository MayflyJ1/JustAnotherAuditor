# FastAPI authorization idioms

Sources:
- Dependencies in path operation decorators: https://fastapi.tiangolo.com/tutorial/dependencies/dependencies-in-path-operation-decorators/
- Bigger applications (router and global dependencies): https://fastapi.tiangolo.com/tutorial/bigger-applications/
- Security first steps (OAuth2PasswordBearer): https://fastapi.tiangolo.com/tutorial/security/first-steps/
- Sub applications (mount): https://fastapi.tiangolo.com/advanced/sub-applications/

FastAPI has no built-in authorization. Checks are dependencies (functions run by the framework) that raise
`HTTPException` when they fail. A dependency that only returns a value and never raises is not a check.

## Where a check can live

Look at all four levels. The handler body often shows nothing.

1. Handler parameters: `user = Depends(get_current_user)` or `Security(...)`, possibly written as
   `Annotated[User, Depends(...)]` or through a type alias defined elsewhere. The dependency runs before the
   handler; its return value is passed in.
2. The path operation decorator: `@app.get("/items/", dependencies=[Depends(verify_token)])`. These run the same
   way, but their return value is not passed to the handler.
3. The router: `APIRouter(prefix=..., dependencies=[Depends(...)])` applies to every path operation in that
   router.
4. Where the router is included: `app.include_router(router, prefix="/admin", dependencies=[Depends(...)])`
   applies to that router's operations in this app, without appearing in the router's own file. Global
   dependencies: `FastAPI(dependencies=[Depends(...)])` apply to every operation.

Router dependencies run first, then decorator dependencies, then parameter dependencies. Search for
`include_router` and `FastAPI(` before deciding a handler has no check.

## Reading a dependency

- Read the dependency function and every dependency it depends on (`Depends` can be nested).
- Extracting a token is not verifying it. `OAuth2PasswordBearer(...)` as a dependency only checks that an
  `Authorization: Bearer <token>` header exists (401 otherwise) and returns the token string. It does not check
  that the token is valid; the dependency that uses it must decode and validate the token and load the user.
- A dependency that returns `None` for a missing or invalid token (an "optional user") lets anonymous requests
  through. The handler must then check for `None` itself.
- Separate login dependencies (return the current user) from role dependencies (compare the user's role or
  permission and raise 403). Dependency names are hints only; read the code to see what they compare.
- A login or role dependency does not check ownership unless its code loads the requested object and compares
  it. Look for a comparison of the object's owner, tenant, or access list with the current user before the action.

## Outside the dependency system

- Middleware (`app.add_middleware`, `@app.middleware("http")`) can enforce checks for whole path prefixes, or
  skip them for listed paths. Read its path conditions.
- `app.mount("/sub", subapp)` adds an independent application with its own path operations. Read the
  sub-application's own dependencies; do not assume the parent's router or decorator dependencies reach it.
- WebSocket routes (`@app.websocket`) and server-sent-event or streaming endpoints are separate handlers; check
  that they apply the same dependency as the HTTP routes for the same data.
- Background tasks and scheduled jobs run without a request. Check that the data they touch was authorized when
  the task was created.

## Common gaps

- A handler that takes the user dependency (login) where its siblings take an admin dependency (role).
- A router with an admin dependency, plus one handler for the same resource defined on a different router
  without it.
- An object fetched by an id from the path, query or body with no ownership comparison.
- The same data reachable through a second route (WebSocket, streaming, export, bulk) that skips the
  dependency the main route uses.
