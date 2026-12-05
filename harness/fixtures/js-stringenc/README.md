# js-stringenc — BLA string-encryption fixture

Genuine BLA `encryptStrings` output (bla-agents 3.8.0, `src/engine/encrypt-strings.ts`):

- seed: `unbla-strfix-seed-1`, `includeUrls: true`
- `license.cjs`: decoder **variant 1** (temp-for-pad shape), 2 unique literals,
  the URL literal appears twice → one table entry, two call sites
- `panel.html`: decoder **variant 0** (inline shape) inside an inline script,
  2 literals
- `BUILD_TAG` / console labels are below BLA's sensitivity threshold and stay
  plaintext in both trees — the decoder must not touch them

`clean/` is the pre-BLA source; `hardened/` is BLA's in-place output. The two
trees behave identically (harness equivalence check). unbla's Phase S must
restore every encrypted literal and excise the `_blaS`/`_blaT` stub.
