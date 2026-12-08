# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Unreleased
### Added
- `multi_digest`: computes the SHAKE digests of several independent messages, sharing one Keccak
  permutation between them where the selected backend permutes several states at once
- `parallel` feature, off by default, which enables `keccak/parallel` and the shared permutation
  in `multi_digest`; without it `multi_digest` returns the same digests through the ordinary sponge

## 0.1.0 (2026-05-15)
- Changed repository from [RustCrypto/hashes] to [RustCrypto/XOFs] ([#2])
- Initial release with implementation moved from the `sha3` crate ([RustCrypto/hashes#869])

[RustCrypto/hashes]: https://github.com/RustCrypto/hashes
[RustCrypto/XOFs]: https://github.com/RustCrypto/XOFs

[#2]: https://github.com/RustCrypto/XOFs/pull/2
[RustCrypto/hashes#869]: https://github.com/RustCrypto/hashes/pull/869
