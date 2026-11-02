# Flask authorization idioms

Sources:
- Flask hooks: https://flask.palletsprojects.com/en/stable/api/ (Flask.before_request, preprocess_request)
- Flask class-based views: https://flask.palletsprojects.com/en/stable/views/
- Flask-Login: https://flask-login.readthedocs.io/en/latest/
- Flask-Principal: https://pythonhosted.org/Flask-Principal/
- Flask-RESTful: https://flask-restful.readthedocs.io/en/latest/extending.html
- Flask-JWT-Extended: https://flask-jwt-extended.readthedocs.io/en/stable/api.html

Flask itself has no authorization. Every check is either code in the handler, a decorator, a request hook, or an
extension. Look at all of these places before deciding a handler has no check.

## Where a check can live

1. In the handler body. Session checks such as `if "user" in session:` or `if g.user is None: abort(401)`. These
   prove only that someone is logged in. A role check reads a role or permission and compares it, for example
   `if user.role != "admin": abort(403)`.
2. Decorators on the function, between `@app.route` / `@bp.route` and `def`. Read every decorator; custom ones
   are defined somewhere in the repository and must be read to know what they check.
3. Request hooks:
   - `@app.before_request` runs before every request.
   - `@bp.before_request` runs only before requests handled by that blueprint.
   - `@bp.before_app_request` runs before every request, even ones the blueprint does not handle.
   A hook that returns a non-`None` value stops the request and that value becomes the response. A hook that only
   loads the user (sets `g.user`) and returns `None` is not a check.
4. Class-based views (`View`, `MethodView`): decorators go in the class attribute `decorators = [...]` and are
   applied to the function `as_view()` returns, or are applied manually to that function. Decorating the class
   itself does not work.
5. Extensions, below.

## Flask-Login

- `@login_required` lets the view run only if `current_user.is_authenticated`; otherwise it calls
  `LoginManager.unauthorized` (redirect to the login view, or 401 if none is set).
- HTTP `OPTIONS` requests are exempt from the login check.
- `@fresh_login_required` additionally rejects sessions restored from a remember-me cookie.
- Flask-Login does not handle roles or permissions; its documentation lists "permissions beyond logged in or
  not" as out of scope. `@login_required` on an admin or per-object action is a login check only.
- `current_user` for an anonymous visitor is an anonymous user object, not `None`: `is_authenticated` is
  `False` and `get_id()` returns `None`.

## Flask-Principal

- A `Permission` is built from needs such as `RoleNeed("admin")`, `UserNeed(id)` or an `ItemNeed`. A permission
  passes if any one of its needs is provided by the current identity.
- Needs are added to `identity.provides` in a handler connected to `identity_loaded`. A permission can only pass
  if that handler adds a matching need, so read it to learn which needs a user really has.
- `permission.require()` works as a decorator or a `with` block. On denial it raises `PermissionDenied`, or
  aborts with the given code if called as `require(http_exception=403)`.
- `permission.can()` only returns `True` or `False`. It does not stop the request. The caller must act on the
  result (for example `if not permission.can(): abort(403)`). A `can()` whose result is ignored, or whose
  `False` branch still performs the action, is not a check.
- `Permission.allows(identity)` and `identity.can(permission)` are the same kind of boolean test.
- Per-object permissions are built from needs that name the object (for example a need carrying an object id).
  Check that the permission object the handler tests is built from the object the request names, not from a
  different id or from none.

## Flask-RESTful

- Handlers are methods (`get`, `post`, `put`, `delete`, ...) on a `Resource` subclass, registered with
  `api.add_resource(ResourceClass, "/path")`.
- `method_decorators` on a `Resource` (or on a base class it inherits from) applies decorators to its methods:
  - a list, for example `method_decorators = [authenticate]`, applies to every method;
  - a dict, for example `method_decorators = {"get": [cache]}`, applies only to the named HTTP methods.
- So the check for one method can come from a base class several files away, and a dict form can protect
  `get` but leave `post` or `delete` unprotected. Follow the class hierarchy to the base that sets it.

## Flask-JWT-Extended

- `@jwt_required()` requires a valid access token. `jwt_required(optional=True)` lets requests without a token
  through; `get_jwt_identity()` then returns `None` and `get_jwt()` returns `{}`.
- `fresh=True` requires a fresh token, `refresh=True` requires a refresh token instead of an access token.
- `verify_jwt_in_request()` performs the same checks inline inside a view.
- Roles usually travel as extra claims (`additional_claims`, `additional_claims_loader`) read with `get_jwt()`.
  A token check without a claim or user lookup is a login check only.
- `current_user` / `get_current_user()` come from `user_lookup_loader`.

## Common gaps

- A login-only check (`session`, `@login_required`, `@jwt_required()`) on a handler whose siblings check a role.
- A route registered with several methods (`methods=["GET", "POST"]`) where the role check sits inside the
  `GET` branch only, or where the `POST` branch performs the action before the check.
- A permission check on the list or detail handler but not on export, bulk, or nested handlers for the same
  resource.
- An object loaded by an id from the URL or body, with the check on the object type (a role) but not on the
  object's owner.
