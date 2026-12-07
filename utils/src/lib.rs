#![doc = include_str!("../README.md")]
#![no_std]

mod lossless;

/// A high-performance hash map using the Fx hashing algorithm ([`Hasher`]).
///
/// This map is optimized for throughput and is not resilient to `HashDoS` attacks. It should be
/// used in performance-critical compiler passes where keys are trusted or not attacker-controlled.
/// See [`HashSet`] for the matching set alias.
pub type HashMap<K, V> = hashbrown::HashMap<K, V, rustc_hash::FxBuildHasher>;

/// A high-performance hash set using the Fx hashing algorithm ([`Hasher`]).
///
/// This set is optimized for throughput and is not resilient to `HashDoS` attacks. It should be
/// used in performance-critical compiler passes where keys are trusted or not attacker-controlled.
/// See [`HashMap`] for the matching map alias.
pub type HashSet<V> = hashbrown::HashSet<V, rustc_hash::FxBuildHasher>;

/// The Fx hashing algorithm, a fast, non-cryptographic hash function backing [`HashMap`] and
/// [`HashSet`].
pub use rustc_hash::FxHasher as Hasher;
