# commonware

[commonware-cryptography-fn-dsa](https://github.com/commonwarexyz/monorepo/tree/main/cryptography/fn-dsa)
(commit `c92634c`) against this library, in one criterion harness. The harness copies commonware's
own benchmarks (`cryptography/fn-dsa/src/benches`): mimalloc, `test_rng()`, sample sizes 10, 20 and
50, the namespace `b"namespace"` and the message `[0x42; 32]`. This library signs and verifies the
same bytes, `union_unique(namespace, message)` in pure FN-DSA with an empty context and the
randomness `[0; 40]` of commonware, through `bindings/rust`.

Before timing, each degree checks that both give the same public key and the same signature, byte
for byte, and that this library accepts the signature of commonware.

Key pair is what commonware's `PrivateKey::random` does: key generation, then the decoded signing
and verifying keys. commonware signs with an expanded key (the LDL tree, as `ExpandedSigningKey`);
the C ABI has none, so this library signs with its plain decoded key, and verifies each signature
before it returns it.

    FALCON_ZIG=zig RUSTFLAGS="-C target-cpu=native" cargo bench
