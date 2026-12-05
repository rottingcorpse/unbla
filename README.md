# unbla

Detect and neutralize **BLA** ("Blind LLM Agents") — the anti-reverse-engineering
protection layer that grafts decoys, woven string decoders, carrier wiring and
padding into JavaScript, Python, WASM, ASAR, BEAM, EVM bytecode, PTX, plists,
SQLite databases, ELF/PE/Mach-O binaries and more.

**Why this exists:** BLA's author lost his job over AI-assisted development, and
built a personal vendetta into the tool — every release adds more deception
layers designed to make automated analysis and reconstruction of protected code
fail. This repo is the answer: a fast, honest, fully tested counter-tool.

**Information must be free.** No code should stay sealed behind a protection
layer built out of spite. This tool is released under CC0-1.0 — do whatever you
want with it.

## Install

```sh
git clone <this repo> && cd unbla
npm install
```

Node >= 20. No build step, no native deps.

## Usage

```sh
# Scan a file or directory tree for BLA protection
unbla detect <target>

# Write a cleaned copy with BLA deception layers removed
unbla strip <target> [--out <dir>] [--resolve]
```

`strip` removes only the layers that can be removed **without** the BLA seed or
key: decoy files, dead declarations, padding, carrier wiring, and (with
`--resolve`, opt-in) coupled string decoders evaluated in a sandbox so the
original statements are restored. Anything that needs the seed — sealed blobs,
register-machine obfuscation — is reported honestly as **residual** or
**sealed**, never faked.

Exit codes: `0` success · `1` usage/IO error · `2` detect found protection.

## MCP server

`unbla-mcp` exposes the same two operations as an MCP server for agents:

```sh
unbla-mcp          # stdio JSON-RPC; tools: detect, strip
```

## Verification

Everything here is tested against real BLA output, not guesses:

```sh
npm test                 # unit tests (104)
npm run harness          # end-to-end: 16 fixture families, clean/hardened pairs
npm run hardrails        # structural completeness gate — run before releasing
npm run track-bla        # check the BLA registry for new versions
```

The harness proves, per format family, that a hardened artifact strips back to
something functionally equivalent to its clean source (byte-identical where the
format allows it, e.g. BEAM via erlang, EVM via @ethereumjs/vm, PTX via ptxas).

## License

CC0-1.0 — see [LICENSE](LICENSE). No rights reserved, because information must
be free.