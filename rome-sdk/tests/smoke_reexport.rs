//! Smoke test: rome-sdk re-exports rome-jito-bundler so builders only need
//! one Cargo dep (`rome-sdk`) to use the bundle primitive in Cardo /
//! Compound / MetaHook orchestration.
//!
//! The mere act of this file compiling proves the re-export works — every
//! type below resolves via the `rome_sdk::rome_jito_bundler::` path.
use rome_sdk::rome_jito_bundler::{
    BundleBuilder, BundleError, BundleOutcome, BundlerConfig, Cluster, FallbackPolicy,
    JitoBundleClient, LandingTarget, TipStrategy,
};

#[test]
fn rome_jito_bundler_types_reachable_via_rome_sdk_reexport() {
    // Construct concrete instances to assert the variants resolve.
    let _: TipStrategy = TipStrategy::Fixed { lamports: 50_000 };
    let _: FallbackPolicy = FallbackPolicy::FallbackToSequential;
    let _: LandingTarget = LandingTarget::BySlots { slots: 5 };
    let _: Cluster = Cluster::Devnet;

    // The remaining types are non-trivial to construct in a unit test
    // (require HTTP / Solana fixtures); the type-name reference below
    // is sufficient to prove they resolve through the re-export.
    let _ = std::any::type_name::<BundleBuilder>();
    let _ = std::any::type_name::<BundleError>();
    let _ = std::any::type_name::<BundleOutcome>();
    let _ = std::any::type_name::<BundlerConfig>();
    let _ = std::any::type_name::<JitoBundleClient>();
}
