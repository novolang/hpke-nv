# hpke-nv

Hybrid Public Key Encryption (HPKE) encrypts a message to a recipient's
public key. It is specified in
[RFC 9180](https://www.rfc-editor.org/rfc/rfc9180) and used by Messaging
Layer Security, TLS Encrypted ClientHello and Oblivious HTTP. This package
brings it to novo-lang, built on
[x25519-nv](https://novo-lang.org/packages/x25519-nv),
[p256-nv](https://novo-lang.org/packages/p256-nv),
[hkdf-nv](https://novo-lang.org/packages/hkdf-nv),
[chacha20-nv](https://novo-lang.org/packages/chacha20-nv) and
[crypto-nv](https://novo-lang.org/packages/crypto-nv).

## What HPKE is

A sender who knows only a recipient's public key wants to send it a
message that nobody else can read. Public-key operations are slow and
limited to short inputs, so HPKE does the usual thing in three steps.

- **Encapsulate** (RFC 9180 section 4). A key encapsulation mechanism (KEM)
  turns the recipient's public key into a fresh shared secret and an
  *encapsulated key*, `enc`, that only the recipient's private key can turn
  back into the same secret. Here the KEM is Diffie-Hellman over X25519 or
  P-256 with HKDF-SHA256, which RFC 9180 calls DHKEM.
- **Schedule** (section 5.1). A key derivation function (KDF) combines the
  shared secret with an application-chosen `info` string, and with a
  pre-shared key when there is one, into an AEAD key, a base nonce and an
  *exporter secret*. Together they are a *context*.
- **Encrypt** (section 5.2). An authenticated encryption algorithm (AEAD)
  seals each message under the key and a nonce made from the base nonce
  and a sequence number that advances by one per message.

The recipient takes `enc` and its private key to the same context and
opens the messages. A context can also *export* secrets (section 5.3):
bytes derived from the exporter secret and a context string, for a
protocol that wants key material beside the encryption.

RFC 9180 defines four **modes** (section 5, table 1).

| Mode | Extra input | What the recipient learns |
| --- | --- | --- |
| base, `0x00` | none | that the message was sealed to its key |
| psk, `0x01` | a pre-shared key and its identifier | that the sender holds the pre-shared key |
| auth, `0x02` | the sender's private key | that the sender holds the private key |
| auth_psk, `0x03` | both | both |

A **cipher suite** is a choice of KEM, KDF and AEAD. This package
carries these.

| Part | Choices | Identifier |
| --- | --- | --- |
| KEM | DHKEM(X25519, HKDF-SHA256) | `0x0020` |
| | DHKEM(P-256, HKDF-SHA256) | `0x0010` |
| KDF | HKDF-SHA256 | `0x0001` |
| | HKDF-SHA384 | `0x0002` |
| | HKDF-SHA512 | `0x0003` |
| AEAD | AES-128-GCM | `0x0001` |
| | AES-256-GCM | `0x0002` |
| | ChaCha20-Poly1305 | `0x0003` |
| | export-only | `0xFFFF` |

## Install

```
novo pkg add hpke-nv
```

## Example

```novo
use std.bytes
use hpke
use hpkekem
use hpkesuite

// Seal one message to a recipient's public key, then open it with the
// private key.  `fresh` stands for 32 bytes from a cryptographically
// secure generator; each call to `seal_to` needs its own.
fn round_trip(fresh: Bytes, recipient_seed: Bytes) -> Str
    let suite = HpkeSuite { kem: HpkeDhkemX25519, kdf: HpkeHkdfSha256, aead: HpkeChaCha20Poly1305 }
    match hpkekem.derive_key_pair(HpkeDhkemX25519, recipient_seed)
        Err(e) => e.message()
        Ok(recipient) =>
            let info = bytes.from_str("example app v1")
            let aad = bytes.from_str("header")
            match hpke.seal_to(suite, recipient.public, info, aad, bytes.from_str("hello"), None, None, fresh)
                Err(e) => e.message()
                Ok(sealed) =>
                    match hpke.open_from(suite, sealed.enc, recipient.secret, info, aad, sealed.ciphertext, None, None)
                        Err(e) => e.message()
                        Ok(plain) => bytes.to_str(plain)
```

Build and test with:

```
novo pkg build               # type- and effect-check the package
novo test tests --isolate    # RFC 9180 appendix A and the reference cases
```

## What the package contains

| Module | Contents |
| --- | --- |
| `hpke` | The context interface (`setup_sender`, `setup_recipient`, `seal`, `open`, the exports), the single-shot interface (`seal_to`, `open_from`, `send_export`, `receive_export`), the context types and `mode_of`. |
| `hpkesuite` | The enums `HpkeKem`, `HpkeKdf`, `HpkeAead` and `HpkeMode`, the struct `HpkeSuite`, the error type `HpkeError`, and the identifiers and lengths RFC 9180 section 7 assigns to them. |
| `hpkekem` | DHKEM: `derive_key_pair`, `public_of`, `encap`, `decap`, `auth_encap` and `auth_decap`. |
| `hpkekdf` | `labeled_extract` and `labeled_expand` of RFC 9180 section 4. |
| `hpkeaead` | `seal` and `open` over the three AEADs, in one dispatch. |

No function reads a clock, draws randomness or performs input or output.

## How to choose an entry point

**Most programs call `seal_to` and `open_from`.** They make a context,
seal or open one message at sequence number 0, and drop the context. That
is what a client sending one request to a server's public key does.

**Call `setup_sender` and `setup_recipient` for a stream.** The context
they return seals or opens many messages. The sender holds an
`HpkeSender` and calls `seal`; the recipient holds an `HpkeRecipient` and
calls `open`. Both advance an internal sequence number.

**Call `export_sender` and `export_recipient`, or `send_export` and
`receive_export`, for key material.** A protocol that needs a secret known
only to the two ends, and does its own encryption, uses the export. The
suite may then name `HpkeExportOnly`.

**Call `hpkekem` directly** to make key pairs (`derive_key_pair`) and to
use the KEM without the rest of HPKE.

## The rules a user needs

1. **The mode follows from the inputs.** A `HpkePsk` selects the psk modes
   and a sender private key selects the auth modes. On the receiving side
   the sender's public key selects the auth modes. A recipient built with a
   different mode from the sender's derives different keys, and its first
   `open` fails with `HpkeOpenFailed`.
2. **The ephemeral key comes from `ikm_e`, which the caller draws.** The
   package draws no randomness. `ikm_e` is at least 32 bytes from a
   cryptographically secure generator, fresh for every `setup_sender` and
   `seal_to`. Reusing one gives the same ephemeral key and the same shared
   secret. RFC 9180 section 9.2.2.
3. **`derive_key_pair` takes at least 32 bytes.** A shorter input is
   `HpkeIkmTooShort`. The same input always gives the same key pair.
   RFC 9180 section 7.1.3.
4. **Keys cross the API as the bytes RFC 9180 section 7.1.1 defines.** An
   X25519 key is its 32 bytes. A P-256 public key is the SEC1 uncompressed
   point, `04 || x || y`, 65 bytes, and a P-256 private key is the 32-byte
   big-endian scalar. The compressed form is refused.
5. **A public key is validated when it is used.** A P-256 point not on the
   curve and an X25519 key whose exchange is the all-zero value are
   `HpkeBadPublicKey`. RFC 9180 section 7.1.4.
6. **A pre-shared key is at least 32 bytes and has a non-empty
   identifier.** The refusals are `HpkePskTooShort` and `HpkePskIdEmpty`.
   RFC 9180 section 9.5.
7. **A refused `open` leaves the context where it was.** A forged or
   corrupted message does not advance the sequence number, so the genuine
   message that follows still opens.
8. **Messages are opened in the order they were sealed.** The nonce is
   built from the sequence number. A transport that loses or reorders
   messages moves the context with `sender_at` and `recipient_at`.
   `sender_at` refuses to go back to a number already used, since that
   would repeat a nonce.
9. **The sequence number is a 63-bit `Int`.** The context refuses to seal
   or open at `HPKE_SEQUENCE_LIMIT`, 2^62, with `HpkeMessageLimit`.
   RFC 9180 section 5.2 puts the ceiling at 2^96 - 1.
10. **An export is 1 to `255 * Nh` bytes.** `Nh` is 32, 48 or 64 for the
    three KDFs. Any other length is `HpkeExportLength`. The length is part
    of the derivation, so a longer export does not begin with a shorter
    one. RFC 9180 section 5.3.
11. **`HpkeExportOnly` derives no key and no nonce.** `seal` and `open`
    answer `HpkeExportOnlyContext`. RFC 9180 section 5.3.
12. **`HpkeOpenFailed` says nothing else.** A wrong tag, a wrong `aad`, a
    wrong `info`, a wrong sequence number and a message shorter than a tag
    all answer the same value.

## Timing behaviour

- The AEAD tags are compared in constant time, by `digest.ct_eq` in the case
  of AES-GCM and by `cc20aead.tag_matches` in the case of ChaCha20-Poly1305.
- X25519 and P-256 scalar multiplication are the arithmetic of x25519-nv and
  p256-nv. Their READMEs state what each claims about timing. This package
  adds no branch on a secret.
- Key derivation and the key schedule are HMAC over public-length inputs.

## What is not included

- **DHKEM(P-384), DHKEM(P-521), DHKEM(X448) and the SHA-384 and SHA-512
  KEMs.** The registry has no P-384, P-521 or X448 arithmetic. RFC 9180
  appendix A.6 (DHKEM(P-521, HKDF-SHA512), HKDF-SHA512, AES-256-GCM) is
  therefore not among the test vectors.
- **Post-quantum and hybrid KEMs.** They are defined outside RFC 9180.
- **Random number generation.** See rule 2.
- **Serialization of a context.** A context holds the key and nonce of a
  live session. A caller that stores one stores those bytes itself.
- **A build for a microcontroller with no heap allocator.** Keys, nonces
  and messages are `Bytes`, which is a heap object, and the AEADs are the
  host modules of crypto-nv and chacha20-nv.

## Related packages

- [x25519-nv](https://novo-lang.org/packages/x25519-nv) and
  [p256-nv](https://novo-lang.org/packages/p256-nv) supply the two Diffie-Hellman
  functions.
- [hkdf-nv](https://novo-lang.org/packages/hkdf-nv) supplies the extract and
  expand functions the labeled forms are built on.
- [crypto-nv](https://novo-lang.org/packages/crypto-nv) supplies AES-GCM and
  the SHA-2 family, and
  [chacha20-nv](https://novo-lang.org/packages/chacha20-nv) supplies
  ChaCha20-Poly1305.
- [age-nv](https://novo-lang.org/packages/age-nv) encrypts files to X25519
  recipients with a different construction. HPKE is for messages and
  protocols that name RFC 9180.

## Tests

The vectors of RFC 9180 appendix A are in `tests/hpke_vectors_a1_tests.nv`
to `tests/hpke_vectors_a7_tests.nv`. They are read from the RFC text by
`tests/generate/gen_hpke_vectors.py`, and each file names its section.

| File | Appendix | Suite |
| --- | --- | --- |
| `hpke_vectors_a1_tests.nv` | A.1 | DHKEM(X25519), HKDF-SHA256, AES-128-GCM |
| `hpke_vectors_a2_tests.nv` | A.2 | DHKEM(X25519), HKDF-SHA256, ChaCha20-Poly1305 |
| `hpke_vectors_a3_tests.nv` | A.3 | DHKEM(P-256), HKDF-SHA256, AES-128-GCM |
| `hpke_vectors_a4_tests.nv` | A.4 | DHKEM(P-256), HKDF-SHA512, AES-128-GCM |
| `hpke_vectors_a5_tests.nv` | A.5 | DHKEM(P-256), HKDF-SHA256, ChaCha20-Poly1305 |
| `hpke_vectors_a7_tests.nv` | A.7 | DHKEM(X25519), HKDF-SHA256, export-only |

Each of the four modes of each suite is one test. It derives the three key
pairs from their `ikm` values, checks `enc` and `shared_secret`, checks the
key, base nonce and exporter secret of both contexts, then seals and opens
every encryption at its sequence number and reproduces every export.

Appendix A has no vector for HKDF-SHA384 or AES-256-GCM over a curve this
package carries. `tests/hpke_reference_tests.nv` covers them with values from
`tests/generate/hpke_reference.py`, an independent implementation of the RFC's
pseudocode over Python's `hashlib`, `hmac` and `cryptography`. That script
reproduces all 192 values of appendix A.1 to A.5 and A.7 first.
`tests/hpke_edge_tests.nv` carries the refusals, the sequence rules and the
identifier tables.

## Licence

Apache-2.0. See `LICENSE`.
