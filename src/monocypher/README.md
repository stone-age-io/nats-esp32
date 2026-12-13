# Monocypher (vendored)

Ed25519 for NKey signing (`include/espidf_nats/nkeys.h`), through
`src/nats_ed25519.cpp` and `src/monocypher.cpp`.

- Origin: https://github.com/LoupVaillant/Monocypher, tag `4.0.2`
  (commit `0d85f98c9d9b0227e42cf795cb527dff372b40a4`).
- Licence: BSD-2-Clause OR CC0-1.0, your choice; see `LICENCE.md`.
- Files: `src/monocypher.c`, `src/monocypher.h`,
  `src/optional/monocypher-ed25519.c`, `src/optional/monocypher-ed25519.h`,
  and `LICENCE.md`, copied unchanged and flat into this folder. The version
  line in them reads `__git__` because they come from the tag's source
  archive, not from a release tarball.

SHA-256 of each file as copied:

```
a5781770269d2516e52ba4863f790c10a16da4089a1e81823aee19ff1e9026b0  LICENCE.md
97d581639dfa72be08a6d57deb7d79b736be001cb416819cab196d22559d242b  monocypher-ed25519.c
3a3035181f991a158d0e1c7567258f0bae8ba0f1f23c5512b4a1db1b3c9730ce  monocypher-ed25519.h
02174117935699d418443c75a558a287deb06ef8cf7c1adced61d9047d2f323d  monocypher.c
fcaf6ed771358bb4f40fba016f6518ae86ec02b1b877d2cc35ad92d3a26fd7b3  monocypher.h
```

To update: copy the same five files from a newer tag, update the lines
above, and run `tests/host` (`test_nkeys` checks RFC 8032 vectors and
signatures made by Go's nkeys).

Do not compile these files on their own. `monocypher.cpp` and
`nats_ed25519.cpp` include the two `.c` files as C++, with
`MONOCYPHER_CPP_NAMESPACE` set to `nats_ed25519`, so every Monocypher
function is `nats_ed25519::crypto_*`. libsodium's `crypto_*` are C names, so
the two never clash, nor with another copy of Monocypher. (The two `.c`
files cannot share one translation unit: both define `FOR`, `MIN` and a
static `hash_reduce`.)
