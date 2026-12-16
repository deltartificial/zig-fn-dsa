# zig-fn-dsa

Fast, zero-allocation FN-DSA (Falcon, FIPS 206) in Zig, std only, with a C ABI.
Keys and signatures are byte-identical to the reference vectors; every signature is checked before release.

> [!WARNING]
> Experimental and not audited. No third party has reviewed this code; FIPS 206 is still a draft.
> Do not rely on it to protect anything of value yet.

| Apple M1 Max (64 GB), ReleaseFast | Key pair | Sign   | Verify |
| --------------------------------- | -------- | ------ | ------ |
| Falcon-512                        | 0.57 ms  | 97 µs  | 4.4 µs |
| Falcon-1024                       | 2.4 ms   | 193 µs | 8.8 µs |

Medians of `bench/compare/run`, one thread, the row "This library" of the comparison below.
`ExpandedSigningKey` keeps the LDL tree of the key (about 90 kB more) and signs 6 to 8 % faster
(`zig build bench -Doptimize=ReleaseFast`), with the same signatures.

The same keys and signatures, byte for byte, on x86_64 and arm64, Linux, macOS and Windows, with
and without AVX and FMA: the fixed vectors of `vectors/` and fresh ones from the `fn-dsa`
reference crate at every push ([vectors/README.md](vectors/README.md#random-seed-vectors)).

Signing time does not depend on the key as far as dudect sees: |t| = 1.3 (Falcon-512) and 1.4
(Falcon-1024) over a million signatures, against 20.9 for a planted leak of 0.3 %
([docs/TIMING.md](docs/TIMING.md)). A statistical test, not a proof.

Against other implementations on the same M1 Max, same seeds, one thread ([docs/COMPARE.md](docs/COMPARE.md)),
with how many times slower than this library each one is:

| Median, µs | Key pair 512 | Sign 512 | Verify 512 | Key pair 1024 | Sign 1024 | Verify 1024 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| This library | 570 | 97 | 4.4 | 2,364 | 193 | 8.8 |
| fn-dsa 0.4.0 (Rust) | 3,135 (5.5×) | 154 (1.6×) | 17.1 (3.9×) | 16,471 (7.0×) | 305 (1.6×) | 33.5 (3.8×) |
| Falcon reference C, `sign_tree` | 4,934 (8.7×) | 136 (1.4×) | 13.0 (3.0×) | 15,081 (6.4×) | 269 (1.4×) | 26.6 (3.0×) |
| PQClean aarch64 | 4,645 (8.1×) | 148 (1.5×) | 21.7 (4.9×) | 15,966 (6.8×) | 297 (1.5×) | 42.9 (4.9×) |
| liboqs 0.16.0 | 4,609 (8.1×) | 150 (1.5×) | 23.4 (5.3×) | 15,807 (6.7×) | 299 (1.5×) | 46.3 (5.3×) |

This library verifies every signature before releasing it; the others do not. This library and
fn-dsa sign and verify with keys decoded once, outside the timed loop. The reference C decodes the
verifying key on every verification (its `sign_tree` row signs with a key expanded beforehand),
and PQClean and liboqs decode the encoded key on every call.

Against [commonware-cryptography-fn-dsa](https://github.com/commonwarexyz/monorepo/tree/main/cryptography/fn-dsa)
(commit `c92634c`) on the same M1 Max, in one criterion harness that copies commonware's own
benchmarks: same allocator, RNG, sample sizes, namespace and message, the same bytes signed
([bench/compare/commonware](bench/compare/commonware/README.md)). Both give the same keys and the
same signatures, byte for byte.

| Median, µs | Key pair 512 | Sign 512 | Verify 512 | Key pair 1024 | Sign 1024 | Verify 1024 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| This library, C ABI | 684 | 80 | 4.3 | 2,621 | 177 | 8.9 |
| commonware `c92634c` | 3,168 (4.6×) | 627 (7.8×) | 8.7 (2.0×) | 12,163 (4.6×) | 1,388 (7.8×) | 17.9 (2.0×) |

Key pair includes the decoded signing and verifying keys, as commonware's `PrivateKey::random`.
commonware signs with integer arithmetic only, emulating `f64`, and with an expanded key (the LDL
tree); this library signs with native `f64` (no fused multiply-add) and, through the C ABI, its plain
decoded key, checking every signature. Signing randomness is fixed (`[0; 40]`, as commonware), so
signing times here are below those of the table above.

## Use from Zig

```sh
zig fetch --save git+https://github.com/deltartificial/zig-fn-dsa
```

```zig
const fn_dsa = b.dependency("fn_dsa", .{ .target = target, .optimize = optimize });
exe.root_module.addImport("fn_dsa", fn_dsa.module("fn_dsa"));
```

The C ABI (`libfn_dsa`, `fn_dsa.h`) and the bindings for Go, Rust, Python, Ruby, .NET, Java,
Node and Swift: [docs/BINDINGS.md](docs/BINDINGS.md).

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
