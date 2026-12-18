# Authorization tests

Goal: prove with tests that a user cannot reach another user's data or admin functions.

## Setup

Create, in staging or in the test environment, at least:
- user A and user B (normal role), each with some resource of their own;
- an administrator.

Build the inventory of endpoints and routes from the project's router (not from memory).

## Cases for every endpoint that touches user data

1. No session: must return 401 (or redirect to login).
2. Expired session or tampered token: 401.
3. A reads a resource of B using B's id: 403 or 404.
4. A edits a resource of B: 403 or 404, and the resource does not change.
5. A deletes a resource of B: 403 or 404, and the resource still exists.
6. A creates a resource sending B's `userId` in the body: the resource belongs to A or the request is rejected.
7. A sends `role: "admin"` or similar when updating their profile: it is ignored.

## Cases for every admin route

1. No session: 401 or redirect.
2. Normal user: 403.
3. Admin: works.

## How to deliver it

- If the project has tests (Jest, Vitest, Playwright, pytest, PHPUnit), write them there.
- If not, a script using `curl` with two tokens in environment variables, which the user runs against staging and which prints PASS or FAIL per case.
- The tests are run and their result goes into the report. If they could not be run, the item stays NOT VERIFIED.
