# Agent Guidelines

## Toolchain & Project Layout

### Package Manager

Use `pnpm` (not `npm` or `yarn`). The lockfile is `pnpm-lock.yaml`. Install deps
with `pnpm install`; run scripts with `pnpm run <script>` or `pnpm <script>`.

### Build

The library is built with `tsc` (not `vite build`). `vite.config.ts` exists only
to configure Vitest and to run `vite dev` as a server for Playwright. Running
`pnpm run build` compiles `src/` to `dist/` via `tsconfig.json`.

### Two tsconfigs

- `tsconfig.json` — library build only; includes `src/**/*`
- `tsconfig.dev.json` — extends the above with `noEmit: true`; adds `test/**/*`,
  `vite.config.ts`, and `playwright.config.ts` so ESLint's type-aware rules
  cover all files

Do not add test files to `tsconfig.json` — they would be emitted into `dist/`.

### Tests

- `test/node/` — Vitest unit tests (`pnpm run test:node`); run in Node
- `test/browser/` — Playwright tests (`pnpm run test:browser`); run in real
  Chromium (native WebCrypto ML-DSA) and Firefox (JavaScript fallback) via a
  Vite dev server (`pnpm run dev`)

The `dev` script exists solely to give Playwright a server that can serve and
transform TypeScript source files on the fly. There is no browser app.

### ESM & import paths

The package is ESM-only (`"type": "module"`). Local imports must use the `.js`
extension even though source files are `.ts` — e.g.
`import { Example } from '../../src/index.js'`. TypeScript's
`moduleResolution: Bundler` resolves these to the `.ts` source at compile time.

### Platform-specific crypto (`src/crypto*.ts`)

`src/mldsa.ts` validates input and calls the ML-DSA primitives in
`src/crypto.js`. The `browser` and `react-native` fields in `package.json` remap
`./dist/crypto.js` to another backend at bundle time:

| File                        | Environment  | Backend                                           |
| --------------------------- | ------------ | ------------------------------------------------- |
| `src/crypto.ts`             | Node.js      | `src/crypto-noble.ts` (`@noble/post-quantum`)     |
| `src/crypto-browser.ts`     | Browser      | Native WebCrypto, `crypto-noble.ts` as a fallback |
| `src/crypto-reactnative.ts` | React Native | `src/crypto-noble.ts`                             |

All backends export the same async functions: `derivePublicKey`, `sign` and
`verify`. Do not import `crypto-noble.js` statically from `crypto-browser.ts`.
It is loaded with a dynamic `import()` so bundlers can keep it out of the main
chunk.

The Playwright tests load `dist/` files by URL, so the `browser` field remap
does not apply there. They import `/dist/crypto-browser.js` directly.

## Conventions

Code style, refactoring, JSDoc, comment, and error-handling conventions live in
@CONTRIBUTING.md -- follow them.
