# tessera-kit

TypeScript library for a privacy-preserving membership-presence filter. A server builds, signs and serialises a non-enumerable Binary Fuse 16 filter (the `KFLT` blob); a client verifies it against a pinned server key and tests locally whether a known public key is present, with no member list and no query API. Claims are deliberately narrow: non-enumerable is not non-confirmable, and keyed pools are a speed-bump, not a privacy boundary. ESM-only, minimal runtime dependencies (`@noble/curves`, `@noble/hashes`, `@scure/base`). The byte layout is a frozen cross-implementation contract. The library is relationship-agnostic.

**Needs:** Node.js 22+ or a browser. No network of its own (the caller fetches the filter), no money, no account. Signing uses a server key; Nostr only via an optional subpath.

## Build & Test

| Command | Purpose |
|---------|---------|
| `npm ci` | Install dependencies (CI; `prepare` also builds) |
| `npm run build` | Compile TypeScript to `dist/` (`tsc`) |
| `npm test` | Run the test suite (`vitest run`) |
| `npm run test:watch` | Watch mode |
| `npm run test:coverage` | Tests with coverage |
| `npx vitest run src/codec.test.ts` | Run one test file |
| `npm run typecheck` | Type-check without emitting (`tsc --noEmit`) |
| `npm run vectors:check` | Verify frozen golden vectors against built code; run `npm run build` first |
| `npm run bench` | Build, then run `scripts/bench.mjs` |

CI order on Node 22 and 24: `npm ci`, `typecheck`, `build`, `vectors:check`, `test`. There is no lint script.

## Structure

```
src/
  member-key.ts   open (pubkey) and keyed (sha256(salt || pubkey)) values
  fuse.ts         Binary Fuse 16 filter
  filter.ts       buildMembershipFilter, testMembership (public surface)
  padding.ts      size-bucket padding and per-epoch decoy pool
  codec.ts        KFLT codec; parseFilter is the hostile-input boundary
  sign.ts         BIP-340 Schnorr signFilterBlob / verifyFilterBlob
  capability.ts   presence-capability tokens (./capability subpath)
  nostr.ts        publication helper (./nostr subpath)
  types.ts, errors.ts, text.ts, index.ts
  *.test.ts       tests beside source (unit, fuzz, property-based)
vectors/          frozen golden vectors (*.golden.v1.json)
scripts/          check-vectors.mjs, bench.mjs
PROTOCOL.md  CONFORMANCE.md  SECURITY.md  CONTRIBUTING.md  ROADMAP.md  CHANGELOG.md
```

## Conventions

- British English (colour, behaviour, serialise, licence).
- ESM-only (`"type": "module"`); runtime dependencies limited to `@noble/curves`, `@noble/hashes` and `@scure/base`. Only `./nostr` pulls in `@scure/base`.
- Write a failing test first, then implement.
- Public APIs validate inputs; `parseFilter` validates magic, version and geometry and recomputes length before allocating, throwing on any malformation.
- No `console.*` in `src/`; scripts may log.
- Relationship-agnostic: no knowledge of relationships, personas or Nostr kinds. The caller supplies `kind` and `tags` to `./nostr`.
- Conventional commits (`feat:`, `fix:`, `docs:`, `chore:`, `refactor:`).

## Key Files

| File | Purpose |
|------|---------|
| `PROTOCOL.md` | Exact byte layouts: KFLT header, signing digest, capability bytes, Nostr tags |
| `CONFORMANCE.md` | What each frozen vector proves and what it does not cover |
| `SECURITY.md` | Honest privacy and threat-model claims |
| `vectors/kflt.golden.v1.json` | Frozen byte-layout contract (unsigned `serializeFilter` output) |
| `scripts/check-vectors.mjs` | Checks vectors against `dist/` |
| `src/index.ts` | Barrel export of the main entry |

## Common Pitfalls

- Do not change golden vectors or the KFLT byte layout silently. An intentional change needs regenerated vectors and a `CHANGELOG.md` note, because other implementations depend on them.
- `vectors:check` imports `dist/`; run `npm run build` first or it checks stale code.
- Consumers MUST `verifyFilterBlob` or `verifyAndParseFilter` against a pinned server key and the exact context before trusting a hit. Do not weaken or bypass this in examples or code.
- Signing uses a server key; never place private keys in examples, logs or tests beyond fixed test vectors.
- Do not add runtime dependencies or `console.*` to `src/`.
- `serverId` in capability tokens must be colon-free and is not cryptographically bound to any filter.
