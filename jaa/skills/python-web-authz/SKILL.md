---
name: python-web-authz
description: Where Flask, Django and FastAPI apps put login and permission checks, how a login check differs from a role or ownership check, and where checks on the same resource commonly disagree.
agents: [auditor_agent, identifier]
---
# Python web authorization

Sources: framework idioms in each file under references/; the comparison points and principles below from
- OWASP Authorization Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html
- OWASP API Security Top 10 2023, API1 Broken Object Level Authorization:
  https://api-security.owasp.org/editions/2023/en/0xa1-broken-object-level-authorization
- OWASP API Security Top 10 2023, API5 Broken Function Level Authorization:
  https://api-security.owasp.org/editions/2023/en/0xa5-broken-function-level-authorization

## When to use

A route handler does something that only some callers should be able to do: anything for admins, anything on a
per-user or per-tenant object, anything that changes users, roles, or settings. Read this before you
record a handler as `public`, `login` or `role`, and before you claim a check is missing.

## Procedure

1. Find the framework idiom. Open the reference for the target's framework:
   - Flask, including Flask-Login, Flask-Principal, Flask-RESTful, Flask-JWT-Extended: `references/flask.md`
   - Django and Django REST framework: `references/django.md`
   - FastAPI and Starlette: `references/fastapi.md`
   Each lists the places a check can live, many of which are not inside the handler body.
2. Find a baseline. Look for a sibling handler that clearly enforces the check you expect: the same resource, the
   same blueprint or router, or the admin handler next to it. Its check shows what "protected" looks like in this
   codebase.
3. Compare. For the handler under review, answer with code locations:
   - Is there any check at all, at every level listed in step 1?
   - Does it check the right thing: a login check only proves identity; it does not prove role or ownership.
   - Does it run before the action, on every HTTP method the route accepts?
   - Does it cover the specific object the request names, not just the type of object?
   Use the levels and comparison points below to pick which handlers to compare.

## Function level and object level

- Function level (OWASP API5): can this kind of user call this function at all? Admin functions, user
  management, configuration, invitations, exports of everything. Ask: can a regular user reach an
  administrative endpoint? Admin endpoints often sit under ordinary-looking paths next to regular ones, so judge
  by what the handler does, not by its path.
- Object level (OWASP API1): the user may call the function, but may they act on this object? Every handler
  that uses an id from the request to load a record needs a per-object check. Comparing the session user id
  with an id parameter covers only the case where the record is the user itself; it does not cover records the
  user merely references.

## Where checks are commonly inconsistent

Compare handlers that touch the same resource. A check present in one and absent in another is the strongest
signal.

- HTTP methods: changing the method (for example `GET` to `DELETE` or `POST`) reaches a branch or a handler
  that lacks the check.
- Read vs write vs delete on the same object.
- Detail vs list: the detail handler checks ownership; the list, search, or export handler returns every row.
- Single vs bulk: the single-item handler checks each object; the bulk handler checks none or only the first.
- Direct vs nested: `/projects/<p>/items/<i>` checks the project but not that item `i` belongs to project `p`.
- Create vs update: fields that decide ownership or privilege (`owner`, `user_id`, `role`, `is_admin`,
  `organization`) accepted from the request body. If a user can set them, they can take over objects
  or raise their own privilege (mass assignment).
- Tenant or organization boundaries: the check confirms the user's role but not that the object belongs to the
  user's tenant.

## Principles to judge against (OWASP Authorization Cheat Sheet)

- Deny by default; prefer explicit configuration over framework defaults.
- Validate permissions on every request, with application-wide enforcement. An attacker only needs one way in.
- Do not trust third-party components' authorization without reading how they are configured.
- Hidden or random ids are not protection. Check access to the specific object on every request.
- Static resources and file downloads are part of access control.
- Checks must run on the server; client-side checks do not count.

## Rules

- These files describe frameworks in general. They say nothing about the target. Never cite them as evidence;
  cite only the target's code and execution results.
- A check you cannot find is not proof of absence until you have searched every level in step 1. If you cannot
  settle it, say what you searched.
- A check that exists but is weaker than its baseline (login instead of role, role without ownership) is a
  difference worth recording, not a protection.
