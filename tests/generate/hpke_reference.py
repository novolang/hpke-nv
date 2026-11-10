# An independent HPKE (RFC 9180) written from the RFC's pseudocode in Python,
# over hashlib/hmac and the `cryptography` package for the curves and the AEADs.
#
# It exists for the suites appendix A has no vector for: HKDF-SHA384 and
# AES-256-GCM over a curve this package carries.  Before its output is trusted
# for those, `check_against_rfc` runs it over every vector of appendix A.1 to
# A.5 and A.7 and must reproduce key, base_nonce, exporter_secret, every
# ciphertext and every export.  Run with `python3 -I hpke_reference.py rfc9180.txt`.
import hashlib
import hmac
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gen_hpke_vectors import clean, parse  # noqa: E402

from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.x25519 import (  # noqa: E402
    X25519PrivateKey, X25519PublicKey)
from cryptography.hazmat.primitives.ciphers.aead import (  # noqa: E402
    AESGCM, ChaCha20Poly1305)
from cryptography.hazmat.primitives import serialization  # noqa: E402

P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def i2osp(n, w):
    return n.to_bytes(w, "big")


HASHES = {1: hashlib.sha256, 2: hashlib.sha384, 3: hashlib.sha512}


def extract(h, salt, ikm):
    if len(salt) == 0:
        salt = b"\x00" * h().digest_size
    return hmac.new(salt, ikm, h).digest()


def expand(h, prk, info, length):
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([i]), h).digest()
        out += t
        i += 1
    return out[:length]


def labeled_extract(h, sid, salt, label, ikm):
    return extract(h, salt, b"HPKE-v1" + sid + label + ikm)


def labeled_expand(h, sid, prk, label, info, length):
    return expand(h, prk, i2osp(length, 2) + b"HPKE-v1" + sid + label + info, length)


class Kem:
    def __init__(self, kem_id):
        self.id = kem_id
        self.sid = b"KEM" + i2osp(kem_id, 2)
        self.h = hashlib.sha256

    def derive(self, ikm):
        prk = labeled_extract(self.h, self.sid, b"", b"dkp_prk", ikm)
        if self.id == 0x20:
            sk = labeled_expand(self.h, self.sid, prk, b"sk", b"", 32)
            return sk, self.pub(sk)
        for counter in range(256):
            cand = labeled_expand(self.h, self.sid, prk, b"candidate", bytes([counter]), 32)
            v = int.from_bytes(cand, "big")
            if 0 < v < P256_ORDER:
                return cand, self.pub(cand)
        raise ValueError("no key")

    def pub(self, sk):
        if self.id == 0x20:
            k = X25519PrivateKey.from_private_bytes(sk)
            return k.public_key().public_bytes(serialization.Encoding.Raw,
                                               serialization.PublicFormat.Raw)
        k = ec.derive_private_key(int.from_bytes(sk, "big"), ec.SECP256R1())
        return k.public_key().public_bytes(serialization.Encoding.X962,
                                           serialization.PublicFormat.UncompressedPoint)

    def dh(self, sk, pk):
        if self.id == 0x20:
            return X25519PrivateKey.from_private_bytes(sk).exchange(
                X25519PublicKey.from_public_bytes(pk))
        k = ec.derive_private_key(int.from_bytes(sk, "big"), ec.SECP256R1())
        p = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), pk)
        return k.exchange(ec.ECDH(), p)

    def eae(self, dh, ctx):
        prk = labeled_extract(self.h, self.sid, b"", b"eae_prk", dh)
        return labeled_expand(self.h, self.sid, prk, b"shared_secret", ctx, 32)

    def encap(self, pk_r, ikm_e, sk_s=None):
        sk_e, pk_e = self.derive(ikm_e)
        if sk_s is None:
            return self.eae(self.dh(sk_e, pk_r), pk_e + pk_r), pk_e
        pk_s = self.pub(sk_s)
        dh = self.dh(sk_e, pk_r) + self.dh(sk_s, pk_r)
        return self.eae(dh, pk_e + pk_r + pk_s), pk_e


def schedule(kem_id, kdf_id, aead_id, mode, shared, info, psk, psk_id):
    h = HASHES[kdf_id]
    sid = b"HPKE" + i2osp(kem_id, 2) + i2osp(kdf_id, 2) + i2osp(aead_id, 2)
    psk_id_hash = labeled_extract(h, sid, b"", b"psk_id_hash", psk_id)
    info_hash = labeled_extract(h, sid, b"", b"info_hash", info)
    ctx = bytes([mode]) + psk_id_hash + info_hash
    secret = labeled_extract(h, sid, shared, b"secret", psk)
    nk = {1: 16, 2: 32, 3: 32, 65535: 0}[aead_id]
    nn = 0 if aead_id == 65535 else 12
    key = labeled_expand(h, sid, secret, b"key", ctx, nk)
    nonce = labeled_expand(h, sid, secret, b"base_nonce", ctx, nn)
    exp = labeled_expand(h, sid, secret, b"exp", ctx, h().digest_size)
    return sid, h, key, nonce, exp


def aead_seal(aead_id, key, nonce, aad, pt):
    if aead_id == 3:
        return ChaCha20Poly1305(key).encrypt(nonce, pt, aad)
    return AESGCM(key).encrypt(nonce, pt, aad)


def seq_nonce(base, seq):
    return bytes(a ^ b for a, b in zip(base, i2osp(seq, len(base))))


def export(sid, h, exp, ctx, length):
    return labeled_expand(h, sid, exp, b"sec", ctx, length)


def run(kem_id, kdf_id, aead_id, info, ikm_e, pk_r, psk=b"", psk_id=b"", sk_s=None):
    kem = Kem(kem_id)
    mode = (1 if psk else 0) + (2 if sk_s is not None else 0)
    shared, enc = kem.encap(pk_r, ikm_e, sk_s)
    sid, h, key, nonce, exp = schedule(kem_id, kdf_id, aead_id, mode, shared, info, psk, psk_id)
    return {"mode": mode, "shared": shared, "enc": enc, "key": key, "base_nonce": nonce,
            "exp": exp, "sid": sid, "h": h}


def check_against_rfc(path):
    suites = parse(clean(open(path).read()))
    n = 0
    for key in sorted(suites):
        if key == "A.6":
            continue
        for m in suites[key]["modes"].values():
            b = bytes.fromhex
            kem_id, kdf_id, aead_id = int(m["kem_id"]), int(m["kdf_id"]), int(m["aead_id"])
            sk_s = b(m["skSm"]) if m.get("skSm") else None
            r = run(kem_id, kdf_id, aead_id, b(m["info"]), b(m["ikmE"]), b(m["pkRm"]),
                    b(m.get("psk", "")), b(m.get("psk_id", "")), sk_s)
            assert r["enc"] == b(m["enc"]), key
            assert r["shared"] == b(m["shared_secret"]), key
            assert r["key"] == b(m["key"]), key
            assert r["base_nonce"] == b(m["base_nonce"]), key
            assert r["exp"] == b(m["exporter_secret"]), key
            for e in m["encs"]:
                ct = aead_seal(aead_id, r["key"], seq_nonce(r["base_nonce"], e["seq"]),
                               b(e["aad"]), b(e["pt"]))
                assert ct == b(e["ct"]), (key, e["seq"])
                n += 1
            for x in m["exps"]:
                assert export(r["sid"], r["h"], r["exp"], b(x["ctx"]), x["L"]) == b(x["value"]), key
                n += 1
    return n


if __name__ == "__main__":
    print("reference reproduces", check_against_rfc(sys.argv[1]), "appendix A values")
