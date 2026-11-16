# NestJS authorization idioms

Sources:
- Guards: https://docs.nestjs.com/guards
- Authorization: https://docs.nestjs.com/security/authorization
- Authentication (public routes with metadata): https://docs.nestjs.com/security/authentication
- Validation (ValidationPipe, whitelist): https://docs.nestjs.com/techniques/validation

NestJS runs guards before the handler. A guard returns `true` to allow the request, or `false` or throws to
deny it.

## Where a check can live

1. Method level: `@UseGuards(AuthGuard('jwt'), RolesGuard)` on the handler.
2. Controller level: `@UseGuards(...)` on the controller class applies to all its handlers.
3. Global: `app.useGlobalGuards(...)` in `main.ts`, or a provider `{ provide: APP_GUARD, useClass: ... }` in any
   module. Search for `APP_GUARD` and `useGlobalGuards` before deciding a handler has no guard.
4. Middleware (`configure(consumer)` with `consumer.apply(...).forRoutes(...)`) for path patterns.

## Reading a guard

- Metadata decorators do nothing alone. `@Roles('admin')` or `@SetMetadata('roles', ...)` only takes effect if a
  guard reads it with `Reflector`. Check that such a guard is applied at some level and reads the same key.
- Public markers: a global authentication guard often skips handlers marked `@Public()` (metadata read with
  `reflector.getAllAndOverride`). Check which handlers carry it, and whether it is set at controller level.
- Guards that read `request.params` or `request.body` to find a resource: check that they read the same id the
  handler uses.
- A guard that returns `true` when the user or a header is missing allows anonymous requests.

## Input and binding

- DTO classes with `class-validator` decorators are enforced only if a `ValidationPipe` runs. Without
  `whitelist: true` (or `forbidNonWhitelisted: true`), extra body fields pass through and may reach an ORM
  update (mass assignment).
- `ParseIntPipe` and similar convert path parameters; without them, parameters are strings.

## Common gaps

- A controller with a class-level guard plus one handler moved to another controller without it.
- `@Roles(...)` used on a handler in a module where the roles guard is not registered.
- Object access checked by role only, never by the owner or tenant of the loaded entity.
