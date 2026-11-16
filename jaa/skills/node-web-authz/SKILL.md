---
name: node-web-authz
description: Where Express, NestJS and class-based controller apps (route tables with a permission per route) put login and permission checks, how a declared permission differs from an ownership or parent-resource check, where checks on the same resource commonly disagree, and how to run a Node/TypeScript target in a proof-of-concept container.
agents: [auditor_agent, identifier, hacker]
---
# Node.js web authorization

Sources: framework idioms in each file under references/; the comparison points and principles below from
- OWASP Authorization Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html
- OWASP API Security Top 10 2023, API1 Broken Object Level Authorization:
  https://api-security.owasp.org/editions/2023/en/0xa1-broken-object-level-authorization
- OWASP API Security Top 10 2023, API5 Broken Function Level Authorization:
  https://api-security.owasp.org/editions/2023/en/0xa5-broken-function-level-authorization
- OWASP Mass Assignment Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html

## When to use

A route handler does something that only some callers should be able to do: anything for admins, anything on a
per-user, per-project or per-tenant object, anything that changes users, roles, tokens or settings. Read this
before you record a handler as `public`, `login` or `role`, and before you claim a check is missing. Hackers:
read `references/poc-node.md` before writing a Dockerfile for a Node target.

## Procedure

1. Find the framework idiom. Open the reference for the target:
   - Express, and frameworks built on its router: `references/express.md`
   - Routes registered through a controller base class with a route table (`this.route({ method, path,
     permission, handler })`, `this.get(path, handler, permission)`): `references/class-controllers.md`,
     after `references/express.md`
   - NestJS: `references/nestjs.md`
   Each lists the places a check can live, most of which are not inside the handler body.
2. Find a baseline. Look for a sibling handler that clearly enforces the check you expect: the same resource,
   the same controller, or the admin handler next to it.
3. Compare. For the handler under review, answer with code locations:
   - Is there any check at all, at every level listed in step 1?
   - Does it check the right thing: a declared permission proves the caller holds that permission somewhere
     (globally, or in the project the middleware looked at); it does not prove the object belongs to that
     project or to the caller.
   - Does it run before the action, on every HTTP method the route accepts?
   - Does it cover the specific object the request names, and every object in a bulk request?

## Function level and object level

- Function level (OWASP API5): can this kind of user call this function at all? Admin functions, user and token
  management, configuration, exports of everything.
- Object level (OWASP API1): the user may call the function, but may they act on this object? In nested routes
  (`/projects/:projectId/features/:featureName`) the permission is usually checked against the parent id in the
  URL. The handler must also confirm the child belongs to that parent; loading the child by its own id or name
  alone lets a member of one project act on another project's objects.

## Where checks are commonly inconsistent

- HTTP methods: `GET` checked, `PUT`, `PATCH` or `DELETE` on the same path not, or the reverse.
- Read vs write vs delete on the same object; detail vs list, search or export.
- Single vs bulk: the single-item route binds the item to the URL project; the bulk route takes ids from the body
  and binds none of them.
- Sub-resources: links, tags, variants, dependencies, comments, attachments of an object, often added later
  than the main routes, in separate controllers with their own checks.
- Create vs update: fields that decide ownership or privilege (`project`, `ownerId`, `role`, `isAdmin`,
  `permissions`) accepted from the request body, often through `{ ...req.body }`, `Object.assign` or an ORM
  `update(req.body)` (mass assignment).
- Global vs scoped permission: a route declares a project-scoped permission, but the middleware evaluates it
  without a project (or with a project taken from a different place than the handler uses).

## Principles to judge against (OWASP Authorization Cheat Sheet)

- Deny by default; prefer explicit checks over framework defaults.
- Validate permissions on every request. An attacker only needs one route that skips the check.
- Hidden or random ids are not protection.
- TypeScript types are erased at runtime: `Request<{ id: number }>` does not make `id` a number. Only runtime
  validation (schema middleware, explicit checks) constrains input.
- Checks must run on the server; frontend hiding does not count.

## Rules

- These files describe frameworks in general. They say nothing about the target. Never cite them as evidence;
  cite only the target's code and execution results.
- A permission declared at registration (the map's `guard` column) is a declaration. Read the middleware that
  enforces it before relying on it, including what it does with "no permission" constants and with arrays.
- A check you cannot find is not proof of absence until you have searched every level in step 1. If you cannot
  settle it, say what you searched.
- A check that exists but is weaker than its baseline (login instead of permission, permission without object
  binding) is a difference worth recording, not a protection.
