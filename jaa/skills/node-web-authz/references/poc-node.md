# Running a Node.js / TypeScript target in a proof-of-concept container

Sources:
- Node.js Docker images: https://hub.docker.com/_/node
- Corepack (pnpm, yarn): https://nodejs.org/api/corepack.html
- npm ci: https://docs.npmjs.com/cli/commands/npm-ci

## Choose versions from the target

- Node version: `engines.node` in `package.json`, `.nvmrc`, `.node-version`, or the target's own Dockerfile. Use
  `FROM node:<major>-bookworm` or `-slim` for that major version.
- Package manager from the lockfile: `pnpm-lock.yaml` (pnpm), `yarn.lock` (yarn), `package-lock.json` (npm).
  `packageManager` in `package.json` names the exact version; `corepack enable` makes it available.
- Install with the lockfile: `pnpm install --frozen-lockfile`, `yarn install --immutable` (Berry) or
  `--frozen-lockfile` (classic), `npm ci`. Install only the server workspace or package when the repository is a
  monorepo with a frontend, if its scripts allow it.

## Build and start

- TypeScript servers usually need a build step (`pnpm run build`, `tsc`) before `node dist/...`. Find the server
  start script in `package.json` (`start`, `start:dev`, `dev`) and what it runs. Skipping the frontend build saves
  time when the server does not need it to start.
- The target's own `Dockerfile`, `docker-compose.yml` and test setup show the required environment variables
  and services (database, cache). Start those services inside the container from `run.sh`.
- Dependencies are downloaded at build time. The run step may have no network: everything the server needs at
  run time must be installed in the image.

## The proof of concept

- Node 18 and later have a global `fetch`, so a `poc.mjs` needs no packages. A Python client works too if the
  image has Python.
- Wait until the server answers (poll a health endpoint) before sending requests.
- Create users, tokens and objects through the target's own API or its seed scripts where possible, so the
  state matches what a real deployment would have.
