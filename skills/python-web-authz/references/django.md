# Django and Django REST framework authorization idioms

Sources:
- Django auth: https://docs.djangoproject.com/en/5.2/topics/auth/default/
- Django custom backends and object permissions: https://docs.djangoproject.com/en/5.2/topics/auth/customizing/
- Django middleware (LoginRequiredMiddleware): https://docs.djangoproject.com/en/5.2/ref/middleware/
- DRF permissions: https://www.django-rest-framework.org/api-guide/permissions/

## Where a check can live (Django)

1. Function view decorators:
   - `@login_required`: redirects anonymous users to `settings.LOGIN_URL`. Login only.
   - `@permission_required("app_label.codename", raise_exception=False)`: requires model-level permissions
     (an iterable requires all of them). Without `raise_exception=True` a user who lacks the permission is
     redirected to the login page instead of getting 403.
   - `@user_passes_test(test_func)`: runs `test_func(user)`. It does not reject anonymous users by itself; the
     test function must handle them.
2. Class-based view mixins (all subclass `AccessMixin`):
   - `LoginRequiredMixin` must be the leftmost base class.
   - `PermissionRequiredMixin` with `permission_required = [...]`, or a custom `has_permission()`.
   - `UserPassesTestMixin` with `test_func()`. Two `UserPassesTestMixin` subclasses cannot be stacked; only one
     test runs.
   - `@method_decorator(login_required, name="dispatch")` on the class applies a function decorator.
3. Site-wide: `LoginRequiredMiddleware` (Django 5.1+) in `MIDDLEWARE`, after `AuthenticationMiddleware`, makes
   every view require login except those marked `@login_not_required`. Check `settings.MIDDLEWARE` before
   recording a view as public, and check which views carry `@login_not_required`.
4. In the view body: `request.user.has_perm(...)`, `request.user.is_staff`, `is_superuser`, or a comparison of
   an object's owner with `request.user`, followed by `PermissionDenied` / 403 / 404.
5. Querysets: a view that filters by the current user (`Model.objects.filter(owner=request.user)`) enforces
   ownership by construction. A view that fetches by id alone (`get_object_or_404(Model, pk=pk)`) does not.

## Model permissions are not object permissions

- `permission_required`, `PermissionRequiredMixin` and `user.has_perm("app.change_x")` check whether the user
  may change objects of that model at all. They say nothing about a specific instance.
- Django core has no object-permission implementation: object-level checks return `False` or an empty list
  unless a custom authentication backend implements them (`has_perm(user_obj, perm, obj=None)`).
- So a view that loads one object by id and is protected only by a model permission lets any user with that
  permission act on every object of the model. Look for an owner, tenant or group comparison.
- Admin: per-instance control comes from `ModelAdmin.has_view_permission()`, `has_change_permission()`,
  `has_delete_permission()`, `has_add_permission()` overrides.

## Django REST framework

- Permission classes run at the start of the view. If one fails, `PermissionDenied` (403) or `NotAuthenticated`
  (401) is raised and the view body does not run.
- Global default: `DEFAULT_PERMISSION_CLASSES` in the `REST_FRAMEWORK` setting, which defaults to `AllowAny`.
  Read the settings. A view that sets `permission_classes` replaces the global default; it does not add to it.
- Built-in classes:
  - `IsAuthenticated`: login only.
  - `IsAdminUser`: `user.is_staff` only.
  - `IsAuthenticatedOrReadOnly`: anonymous users get `GET`, `HEAD`, `OPTIONS`.
  - `DjangoModelPermissions`: model permission `add` for `POST`, `change` for `PUT`/`PATCH`, `delete` for
    `DELETE`. `GET` is not checked unless `perms_map` is overridden.
  - Classes combine with `&`, `|`, `~`. An `|` with a weak class makes the whole check weak.
- Object level, `has_object_permission(request, view, obj)`:
  - Generic views run it only when `get_object()` is called. A custom view, or an overridden `get_object()`,
    must call `self.check_object_permissions(request, obj)` itself.
  - It runs only after `has_permission` passes.
  - List views do not apply it to each instance. Ownership on lists must come from filtering `get_queryset()`.
  - It is not applied when creating objects (no `get_object()`); create rules belong in the serializer or
    `perform_create()`.
  - Built-in classes other than `DjangoObjectPermissions` do not implement it, so using them gives no
    object-level protection.
- ViewSets: `@action` methods and custom routes can set their own `permission_classes`, and an override of
  `get_permissions()` can return different classes per action. Read it for each action.

## Common gaps

- `permission_classes` missing on one view while the global default is `AllowAny`.
- Object permission implemented in `has_object_permission`, but the view loads the object without
  `get_object()` or overrides it without `check_object_permissions`.
- `get_queryset()` not filtered by user or tenant, so list, export, or bulk actions show every object.
- A serializer that accepts fields such as `owner`, `user`, `is_staff`, `role` or `organization` from the request,
  letting a user assign them to themselves or move an object to another owner.
