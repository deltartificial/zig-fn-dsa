# Releases

`build.zig.zon` holds the one version. `scripts/version` prints it, `scripts/version check` (run
by `scripts/check`) checks that the Rust workspace (`bindings/rust/Cargo.toml`, with its
`zig-fn-dsa-sys` dependency, and its `Cargo.lock`), `bindings/python/pyproject.toml`,
`bindings/node/package.json`, `bindings/java/gradle.properties`,
`bindings/ruby/lib/fndsa/version.rb` and `bindings/dotnet/Falcon/Falcon.csproj` carry the same, and
`scripts/version set X.Y.Z` writes it everywhere. Go and Swift take their versions from tags.

1. Bump on a branch: `scripts/version set 0.1.0`, commit, then run the gate:

   ```sh
   scripts/release-check            # --keep DIR keeps the packages
   ```

   It checks the versions, a clean tree and `scripts/check`, builds every package below into a
   temporary directory (natives cross-compiled by Zig for every platform; the XCFramework where
   `lipo` exists), checks every archive with `scripts/package verify` (exact entries, the machine
   of each library, macOS 11.0, the platform and minimum version of each object of the
   XCFramework, `SHA256SUMS`), then installs the packages of this machine's
   platform with `tests/install/run BINDING --release DIR` and runs each consumer.
   `FALCON_RELEASE_CHECK=0` skips `scripts/check`, `FALCON_RELEASE_DIRTY=1` allows uncommitted
   changes; `FALCON_SWIFT=0`, `FALCON_ROSETTA=0`, `FALCON_ZIG` and `FALCON_ZIG_JOBS` pass through.
2. Open a pull request (`chore: release 0.1.0`); merge once `check-success`, `install-success` and
   the `release` dry run are green.
3. Tag the merge commit on `main` and push the tag, then the Go module's tag:

   ```sh
   git switch main && git pull
   git tag -a v0.1.0 -m v0.1.0
   git push origin v0.1.0
   git tag -a bindings/go/v0.1.0 -m bindings/go/v0.1.0   # go get .../bindings/go@v0.1.0
   git push origin bindings/go/v0.1.0
   ```

## The release workflow

On a `v*` tag, `.github/workflows/release.yml` fails unless the tag is `v` followed by the version
of `build.zig.zon`, runs the tests, and:

- `packages` (Linux): `scripts/package build dist`, every package but Swift's;
- `swift` (macOS): `scripts/package build dist swift`, the XCFramework for macOS, iOS and the iOS
  simulator;
- `verify`: `SHA256SUMS` and `scripts/package verify dist --swift`;
- `install`: on Linux x86_64 and aarch64, macOS arm64 and x86_64, and Windows x86_64, each package
  of the platform installed without Zig by `tests/install/run BINDING --release dist`, its consumer
  run (Go, Python, Node, Java, Ruby, .NET; Swift on macOS);
- `release`: the GitHub release (a prerelease for versions such as `0.1.0-rc.1`) with every
  package, `SHA256SUMS` and the Swift checksum in the notes;
- the publish jobs below, each off unless its repository variable is `true`.

On a pull request that touches the packaging (the workflow, `scripts/package`, the manifests and
build scripts of the bindings) and on `workflow_dispatch`, the same jobs up to `install` run as a
dry run: the packages are the workflow artifact `falcon-<version>`, nothing is released or
published.

## Packages

Natives are built by Zig (ReleaseFast, baseline CPU) for `x86_64-linux-gnu` and
`aarch64-linux-gnu` (glibc 2.17), `x86_64-macos` and `aarch64-macos` (macOS 11.0) and
`x86_64-windows`, all cross-compiled from Linux, and for the XCFramework `aarch64-ios` and
`aarch64-ios-simulator`, `x86_64-ios-simulator` (iOS 14.0; static only, no SDK needed); only the
XCFramework needs macOS (`lipo`, or `llvm-lipo` elsewhere).
Archives written by `scripts/package` are reproducible (sorted, owner 0, the last commit's time).

| File | Contents |
| --- | --- |
| `falcon-<v>-<target>.tar.gz`, `.zip` for Windows | `include/fn_dsa.h`, `docs/ABI.md` and the libraries: `lib/libfn_dsa.a` and `lib/libfn_dsa.so` or `lib/libfn_dsa.dylib`; on Windows `lib/fn_dsa_static.lib`, `bin/fn_dsa.dll`, its import library `lib/fn_dsa.lib` and `bin/fn_dsa.pdb` |
| `fn-dsa-wasm-<v>.tgz` | npm package `fn-dsa-wasm`: `falcon.js`, `falcon.d.ts`, `wasm/fn_dsa.wasm` |
| `fndsa-<v>-py3-none-<platform>.whl` | Python wheels with the shared library: `manylinux_2_17_{x86_64,aarch64}`, `macosx_11_0_{x86_64,arm64}`, `win_amd64` |
| `fn-dsa-java-<v>.jar`, `falcon-kotlin-<v>.jar` | `falcon_jni` for linux-x86_64, linux-aarch64, macos-x86_64, macos-aarch64, windows-x86_64; the Kotlin extensions |
| `FnDsa.<v>.nupkg` | `runtimes/{linux-x64,linux-arm64,osx-x64,osx-arm64,win-x64}/native/` |
| `fndsa-<v>-<platform>.gem` | platform gems with the shared library: `x86_64-linux-gnu`, `aarch64-linux-gnu`, `x86_64-darwin`, `arm64-darwin`, `x64-mingw-ucrt` |
| `zig-fn-dsa-sys-<v>.crate`, `zig-fn-dsa-<v>.crate` | `cargo package`; `zig-fn-dsa-sys` carries the Zig sources in `zig/` and builds them with Zig |
| `falcon-swift-<v>.xcframework.zip` | `CFalcon.xcframework`: `libfn_dsa.a`, `fn_dsa.h` and a module map in `macos-arm64_x86_64` (macOS 11.0), `ios-arm64` and `ios-arm64_x86_64-simulator` (iOS 14.0) |
| `falcon-solidity-<v>.tar.gz` | `src/` of `solidity/` and its README |
| `SHA256SUMS` | the SHA-256 of every file above |

Ruby ships platform gems, not a source gem: a gem that builds with Zig at install time would need
Zig on every machine and the library's sources inside. Other platforms install from git
(`rake native && gem build`, [BINDINGS.md](BINDINGS.md)).

Swift: there is no `Package.swift` at the repository root. SwiftPM refuses the `unsafeFlags`
(`-L` to the Zig-built library) of a package depended on by URL and cannot run Zig, so a root
manifest would have to point a `binaryTarget` at the release's XCFramework with its checksum,
which is only known once the tag's packages are built. Use the XCFramework from the release
(`.binaryTarget(name: "CFalcon", url: ".../falcon-swift-<v>.xcframework.zip", checksum: "...")`,
the checksum being its SHA-256, under a copy of `bindings/swift/Sources/FnDsa`; this is the way for
iOS) or a clone as a path dependency (macOS and Linux). `.github/workflows/ios.yml` runs the Swift
tests on the iOS simulator against the XCFramework on every pull request that touches the library,
the vectors, the packaging or the Swift bindings.

Verify a download:

```sh
gh release download v0.1.0 --dir falcon-v0.1.0
cd falcon-v0.1.0 && sha256sum -c SHA256SUMS    # macOS: shasum -a 256 -c SHA256SUMS
```

## Registries

Each publish job runs after the GitHub release, only for a tag, and only when its repository
variable (Settings, Secrets and variables, Actions, Variables) is `true`. None of the secrets
exists yet; until a variable is set, its job is skipped.

| Job | Variable | Secrets | Publishes |
| --- | --- | --- | --- |
| `publish-npm` | `PUBLISH_NPM` | `NPM_TOKEN` (automation token) | `fn-dsa-wasm` (dist-tag `next` for a prerelease) |
| `publish-pypi` | `PUBLISH_PYPI` | `PYPI_API_TOKEN` | the `fndsa` wheels, with twine |
| `publish-crates` | `PUBLISH_CRATES` | `CARGO_REGISTRY_TOKEN` | `zig-fn-dsa-sys`, then `zig-fn-dsa` (`cargo publish --workspace`, Zig sources staged) |
| `publish-rubygems` | `PUBLISH_RUBYGEMS` | `RUBYGEMS_API_KEY` | the `fndsa` platform gems |
| `publish-nuget` | `PUBLISH_NUGET` | `NUGET_API_KEY` | `FnDsa` |
| `publish-maven` | `PUBLISH_MAVEN` | `MAVEN_CENTRAL_USERNAME`, `MAVEN_CENTRAL_PASSWORD` (Central Portal user token), `MAVEN_SIGNING_KEY` (ASCII-armored secret key), `MAVEN_SIGNING_PASSWORD` | `io.github.deltartificial.falcon:falcon` and `:falcon-kotlin`, signed, as a bundle to the Central Publisher Portal, released from the portal by hand |

Before turning one on:

- Every manifest points at `LICENSE` at the root (MITNC-1.0, `LicenseRef-MITNC-1.0`); a new
  binding needs the same.
- crates.io: check that `zig-fn-dsa` and `zig-fn-dsa-sys` are still free.
- Maven Central: the namespace `io.github.deltartificial` must be verified on the portal, and the
  POM needs `developers`.
- npm (`fn-dsa-wasm`), PyPI and RubyGems (`fndsa`) and NuGet (`FnDsa`) names were free when this
  was written.
