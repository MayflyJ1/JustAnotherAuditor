# Classifying authorization weaknesses

Sources:
- CWE-285 Improper Authorization: https://cwe.mitre.org/data/definitions/285.html
- CWE-306 Missing Authentication for Critical Function: https://cwe.mitre.org/data/definitions/306.html
- CWE-862 Missing Authorization: https://cwe.mitre.org/data/definitions/862.html
- CWE-863 Incorrect Authorization: https://cwe.mitre.org/data/definitions/863.html
- CWE-639 Authorization Bypass Through User-Controlled Key: https://cwe.mitre.org/data/definitions/639.html
- CWE-915 Improperly Controlled Modification of Dynamically-Determined Object Attributes:
  https://cwe.mitre.org/data/definitions/915.html

## The CWE definitions

- CWE-306: the product does not perform any authentication for functionality that requires a provable user
  identity. Anyone, logged in or not, reaches the function.
- CWE-862: the product does not perform an authorization check when an actor attempts to access a resource or
  perform an action. The caller is known, but nothing checks whether this caller may do this.
- CWE-863: the product performs an authorization check, but does not perform it correctly.
- CWE-639 (child of CWE-863): the authorization functionality does not prevent one user from gaining access to
  another user's data, typically through a key (an id) the user controls. The attacker is usually
  authenticated.
- CWE-285: improper authorization, the parent of CWE-862 and CWE-863. Use it only when neither child fits.
- CWE-915: the request sets object attributes that it should not control. In this family, the attributes that
  decide ownership or privilege (owner, user id, role, admin flag, organization), set from the request body.

## Decision procedure

Answer in order and stop at the first yes.

1. Can an unauthenticated request reach the action, when the function needs a known user? CWE-306.
2. Is the caller authenticated, but there is no role, permission, or ownership check at all for this action?
   CWE-862. Typical: an admin action guarded only by a login check; a handler with no check while its siblings
   have one.
3. Does the action take an object id from the request (path, query, header, body) and act on that object
   without checking that the caller may act on that specific object? CWE-639.
4. Did the bypass work by setting an ownership or privilege attribute in the request body, which the handler
   stored as given? CWE-915.
5. Is there a check, but it is wrong: the wrong role, a comparison that passes in a case it should not, a check
   on a different object than the one acted on, a check on some HTTP methods only, a check whose result is
   ignored? CWE-863.
6. Otherwise, if access control is wrong in a way you can show but not place above: CWE-285.

## Function level and object level

- A function-level gap (a regular user reaches a function meant for another kind of user) is usually CWE-862
  when no role check exists, or CWE-863 when a role check exists but admits the wrong role.
- An object-level gap (the user may call the function but acts on an object that is not theirs) is usually
  CWE-639.
