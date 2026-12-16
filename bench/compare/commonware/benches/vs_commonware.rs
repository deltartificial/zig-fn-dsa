//! commonware-cryptography-fn-dsa against this library, in one criterion harness: same allocator,
//! RNG, sample sizes, namespace and message as commonware's own benchmarks.
//! commonware signs union_unique(namespace, msg) in pure FN-DSA, empty context, rnd = [0; 40];
//! this library signs the same bytes with the same inputs, through its C ABI (bindings/rust).
//! The key of commonware keeps the LDL tree (like ExpandedSigningKey); the C ABI has no expanded
//! key, so this library signs with its plain decoded key and checks every signature first.
use commonware_allocator::mimalloc;
use commonware_codec::Encode;
use commonware_cryptography::{Signer as _, Verifier as _};
use commonware_cryptography_fn_dsa::{FnDsa512, FnDsa1024, PrivateKey, Variant};
use commonware_math::algebra::Random;
use commonware_utils::{test_rng, union_unique};
use criterion::{Criterion, criterion_group, criterion_main};
use rand_core::Rng as _;
use std::hint::black_box;
use zig_fn_dsa::{Degree, Falcon512, Falcon1024, HashId, KeyPair, SigningKey, VerifyingKey};

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc::new(mimalloc::Config::DEFAULT);

const NS: &[u8] = b"namespace";
const MSG: [u8; 32] = [0x42; 32];
const RND: [u8; 40] = [0; 40];

/// The Zig equivalent of commonware's PrivateKey::random: key generation, then the decoded
/// signing key and decoded verifying key, ready to use.
fn zig_expand<D: Degree>(seed: &[u8; 32]) -> (SigningKey<D>, VerifyingKey<D>) {
    let pair = KeyPair::<D>::generate(seed);
    let sk = SigningKey::<D>::decode(pair.signing_key.as_bytes()).unwrap();
    let vk = VerifyingKey::<D>::decode(pair.verifying_key.as_bytes()).unwrap();
    (sk, vk)
}

fn cross_check<V: Variant, D: Degree>(name: &str) {
    // commonware's private key encoding is its 32-byte seed.
    let cw = PrivateKey::<V>::random(&mut test_rng());
    let seed: [u8; 32] = cw.encode().as_ref().try_into().unwrap();
    let (mut sk, vk) = zig_expand::<D>(&seed);
    let m = union_unique(NS, &MSG);
    let zsig = sk.sign(&RND, b"", HashId::Raw, &m).unwrap();
    let csig = cw.sign(NS, &MSG);
    let same_pk = cw.public_key().encode().as_ref() == vk.as_bytes();
    let same_sig = csig.encode().as_ref() == zsig.as_bytes();
    assert!(
        vk.is_valid(csig.encode().as_ref(), b"", HashId::Raw, &m),
        "zig rejects commonware sig"
    );
    eprintln!(
        "[{name}] same public key: {same_pk}, same signature bytes: {same_sig}, zig verifies commonware sig: true"
    );
}

fn bench_variant<V: Variant, D: Degree>(c: &mut Criterion, name: &str) {
    cross_check::<V, D>(name);
    let m = union_unique(NS, &MSG);

    let mut g = c.benchmark_group(format!("keygen/{name}"));
    g.sample_size(10);
    let mut rng = test_rng();
    g.bench_function("commonware", |b| {
        b.iter(|| black_box(PrivateKey::<V>::random(&mut rng)))
    });
    let mut rng = test_rng();
    g.bench_function("zig", |b| {
        b.iter(|| {
            let mut seed = [0u8; 32];
            rng.fill_bytes(&mut seed);
            black_box(zig_expand::<D>(&seed))
        })
    });
    g.finish();

    let mut g = c.benchmark_group(format!("sign/{name}"));
    g.sample_size(20);
    let cw = PrivateKey::<V>::random(&mut test_rng());
    let seed: [u8; 32] = cw.encode().as_ref().try_into().unwrap();
    let (mut sk, vk) = zig_expand::<D>(&seed);
    g.bench_function("commonware", |b| b.iter(|| black_box(cw.sign(NS, &MSG))));
    // The message hashing (union_unique) is inside the timed loop for Zig too.
    g.bench_function("zig", |b| {
        b.iter(|| {
            black_box(
                sk.sign(&RND, b"", HashId::Raw, &union_unique(NS, &MSG))
                    .unwrap(),
            )
        })
    });
    g.finish();

    let mut g = c.benchmark_group(format!("verify/{name}"));
    g.sample_size(50);
    let pk = cw.public_key();
    let csig = cw.sign(NS, &MSG);
    let zsig = sk.sign(&RND, b"", HashId::Raw, &m).unwrap();
    g.bench_function("commonware", |b| {
        b.iter(|| black_box(pk.verify(NS, &MSG, &csig)))
    });
    g.bench_function("zig", |b| {
        b.iter(|| {
            black_box(vk.is_valid(zsig.as_bytes(), b"", HashId::Raw, &union_unique(NS, &MSG)))
        })
    });
    g.finish();
}

fn benches(c: &mut Criterion) {
    bench_variant::<FnDsa512, Falcon512>(c, "512");
    bench_variant::<FnDsa1024, Falcon1024>(c, "1024");
}

criterion_group!(group, benches);
criterion_main!(group);
