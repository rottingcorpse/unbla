# js-ts-stringenc — BLA string encryption on a TypeScript source

Genuine BLA `encryptStrings` output (bla-agents 3.8.0,
`src/engine/encrypt-strings.ts`), single-file mode — BLA's encryptor parses
with TypeScript + JSX plugins, so `.ts` files can carry the stub:

- seed: `unbla-tsfix-seed-1`, `includeUrls: true`
- `app.ts`: 2 sensitive literals (URL endpoint + 32-hex token) encrypted;
  `BUILD_LABEL` is below BLA's sensitivity threshold and stays plaintext —
  the decoder must not touch it
- TS surface kept on purpose: interface, type alias, generic function,
  generic call, `as` cast, annotations — unbla must restore the literals
  without disturbing any type syntax
- erasable-syntax only (no enum/namespace/decorators): the harness runs the
  tree with node's native TS type stripping, which requires node >= 23.6
  (dev-harness requirement only — unbla itself just transforms text)

`clean/` is the pre-BLA source; `hardened/` is BLA's in-place output. The two
trees behave identically (harness equivalence check). unbla's Phase S must
restore every encrypted literal and excise the `_blaS`/`_blaT` stub.