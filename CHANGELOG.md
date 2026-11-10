# Changelog

All notable changes to hpke-nv are recorded here. The format is
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this
package follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
with the pre-1.0 rule that a breaking change bumps the MINOR number.

## 0.1.0

RFC 9180 Hybrid Public Key Encryption.

### Added

- The four modes (base, psk, auth, auth_psk), selected by which optional
  inputs `setup_sender`, `setup_recipient` and the single-shot functions are
  given.
- DHKEM(X25519, HKDF-SHA256) and DHKEM(P-256, HKDF-SHA256), with
  `derive_key_pair`, `encap`, `decap`, `auth_encap` and `auth_decap`.
- HKDF-SHA256, HKDF-SHA384 and HKDF-SHA512 as the key derivation function.
- AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305 and the export-only identifier.
- The context interface (`setup_sender`, `setup_recipient`, `seal`, `open`,
  `export_sender`, `export_recipient`, `sender_at`, `recipient_at`) and the
  single-shot interface (`seal_to`, `open_from`, `send_export`,
  `receive_export`).
- Tests: the vectors of RFC 9180 appendix A.1 to A.5 and A.7 read from the RFC
  text, reference cases for HKDF-SHA384 and AES-256-GCM from an independent
  implementation, and the refusals.

### Known

- DHKEM(P-384), DHKEM(P-521), DHKEM(X448) and appendix A.6 are not provided:
  the registry has no arithmetic for those curves.
- The sequence number is a 63-bit `Int`, so the ceiling of a context is 2^62
  messages rather than the 2^96 - 1 of RFC 9180 section 5.2.
- The package does not build for a microcontroller with no heap allocator.
  Keys and messages are `Bytes`.

This release requires novo 0.23.0 or later.
