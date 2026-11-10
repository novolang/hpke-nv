# Writes ../hpke_vectors_a1_tests.nv .. a5 and a7: the test vectors of RFC 9180
# appendix A, read from the RFC's own text.
#
#   curl -sLo rfc9180.txt https://www.rfc-editor.org/rfc/rfc9180.txt
#   python3 -I gen_hpke_vectors.py rfc9180.txt
#
# Appendix A.6 (DHKEM(P-521, HKDF-SHA512), HKDF-SHA512, AES-256-GCM) is not
# generated: the registry has no P-521 arithmetic.  The output is committed;
# this script is how it was made and how it is checked again.  The output is
# passed through `novo fmt` (one file per call) before it is committed.
import os
import re
import sys

KEMS = {32: "HpkeDhkemX25519", 16: "HpkeDhkemP256"}
KDFS = {1: "HpkeHkdfSha256", 2: "HpkeHkdfSha384", 3: "HpkeHkdfSha512"}
AEADS = {1: "HpkeAes128Gcm", 2: "HpkeAes256Gcm", 3: "HpkeChaCha20Poly1305",
         65535: "HpkeExportOnly"}
FIELDS = ["mode", "kem_id", "kdf_id", "aead_id", "info", "ikmE", "pkEm", "skEm",
          "ikmR", "pkRm", "skRm", "ikmS", "pkSm", "skSm", "psk", "psk_id", "enc",
          "shared_secret", "key_schedule_context", "secret", "key", "base_nonce",
          "exporter_secret"]
MODE_NAMES = ["base", "psk", "auth", "auth_psk"]
SECTIONS = {"A.1": "a1", "A.2": "a2", "A.3": "a3", "A.4": "a4", "A.5": "a5",
            "A.7": "a7"}


def clean(text):
    out = []
    for line in text.split("\n"):
        line = line.replace("\f", "")
        if re.search(r"\[Page \d+\]\s*$", line) or re.match(r"^RFC 9180\s+HPKE", line):
            continue
        if re.match(r"^Barnes, et al\.", line):
            continue
        out.append(line)
    return out


def parse(lines):
    suites = {}
    suite = None
    sect = None
    sub = None
    cur = None
    for line in lines:
        m = re.match(r"^(A\.\d+)\.\s+(DHKEM.*)$", line)
        if m:
            suite = m.group(1)
            suites[suite] = {"title": m.group(2), "modes": {}}
            sect = None
            continue
        m = re.match(r"^(A\.\d+)\.(\d)\.\s+(\w+) Setup Information", line)
        if m and m.group(1) in suites:
            suite = m.group(1)
            sect = {"encs": [], "exps": []}
            suites[suite]["modes"][int(m.group(2))] = sect
            sub = "setup"
            cur = None
            continue
        if re.match(r"^A\.\d+\.\d\.\d\.\s+Encryptions", line):
            sub = "enc"
            cur = None
            continue
        if re.match(r"^A\.\d+\.\d\.\d\.\s+Exported Values", line):
            sub = "exp"
            cur = None
            continue
        if re.match(r"^(Appendix B|B\.\s)", line) or re.match(r"^A\.6\.", line):
            if re.match(r"^A\.6\.\s", line):
                suite = None
                sect = None
        if sect is None:
            continue
        m = re.match(r"^\s{3}([A-Za-z_ ]+):\s*(.*)$", line)
        if m:
            name, val = m.group(1), m.group(2).strip()
            if sub == "setup" and name in FIELDS:
                sect[name] = val
                cur = ("setup", name)
                continue
            if sub == "enc":
                if name == "sequence number":
                    sect["encs"].append({"seq": int(val)})
                    cur = None
                    continue
                if name in ("pt", "aad", "nonce", "ct"):
                    sect["encs"][-1][name] = val
                    cur = ("enc", name)
                    continue
            if sub == "exp":
                if name == "exporter_context":
                    sect["exps"].append({"ctx": val})
                    cur = ("exp", "ctx")
                    continue
                if name == "L":
                    sect["exps"][-1]["L"] = int(val)
                    cur = None
                    continue
                if name == "exported_value":
                    sect["exps"][-1]["value"] = val
                    cur = ("exp", "value")
                    continue
        m = re.match(r"^\s{3}([0-9a-f]+)\s*$", line)
        if m and cur is not None:
            kind, name = cur
            if kind == "setup":
                sect[name] += m.group(1)
            elif kind == "enc":
                sect["encs"][-1][name] += m.group(1)
            else:
                sect["exps"][-1][name] += m.group(1)
    return suites


HELPERS = '''
fn h(s: Str) -> Bytes
    bytes.from_hex(s) ?? bytes.zeros(0)

fn hex(b: Bytes) -> Str
    bytes.to_hex(b)

// The pre-shared key of a vector, or none when the mode has no psk.
fn psk_of(psk: Str, id: Str) -> ?HpkePsk
    if psk == ""
        None
    else
        Some(HpkePsk { psk: h(psk), id: h(id) })

// A hex string as a present value, or none when the mode has no such key.
fn some_of(s: Str) -> ?Bytes
    if s == ""
        None
    else
        Some(h(s))

// The key pairs RFC 9180 derives from the three `ikm` values.
fn check_keys(suite: HpkeSuite, ikm: Str, sk: Str, pk: Str)
    match hpkekem.derive_key_pair(suite.kem, h(ikm))
        Err(_) => test.fail("DeriveKeyPair refused the vector")
        Ok(pair) =>
            test.assert_eq_str(hex(pair.secret), sk)
            test.assert_eq_str(hex(pair.public), pk)

// One encryption of the vector: the sender and the recipient, both moved
// to the vector's sequence number.
fn check_seal(s: HpkeSender, r: HpkeRecipient, seq: Int, pt: Str, aad: Str, ct: Str)
    test.case("sequence number ${seq}")
    match hpke.sender_at(s, seq)
        Err(_) => test.fail("sender_at refused")
        Ok(s2) =>
            var send = s2
            match hpke.seal(var send, h(aad), h(pt))
                Err(_) => test.fail("seal refused")
                Ok(got) => test.assert_eq_str(hex(got), ct)
    match hpke.recipient_at(r, seq)
        Err(_) => test.fail("recipient_at refused")
        Ok(r2) =>
            var recv = r2
            match hpke.open(var recv, h(aad), h(ct))
                Err(_) => test.fail("open refused")
                Ok(got) => test.assert_eq_str(hex(got), pt)

// One export of the vector, from both ends.
fn check_export(s: HpkeSender, r: HpkeRecipient, ctx: Str, len: Int, value: Str)
    test.case("export ${ctx} ${len}")
    match hpke.export_sender(s, h(ctx), len)
        Err(_) => test.fail("export_sender refused")
        Ok(got) => test.assert_eq_str(hex(got), value)
    match hpke.export_recipient(r, h(ctx), len)
        Err(_) => test.fail("export_recipient refused")
        Ok(got) => test.assert_eq_str(hex(got), value)

// The setup of one vector, up to the contexts, checked against the
// intermediate values the RFC prints.  `ikm_s` is empty in a mode without
// sender authentication and `psk` is empty in a mode without a psk.
fn check_setup(suite: HpkeSuite, info: Str, ikm_e: Str, sk_e: Str, pk_e: Str, ikm_r: Str, sk_r: Str,
               pk_r: Str, ikm_s: Str, sk_s: Str, pk_s: Str, psk: Str, psk_id: Str, enc: Str,
               shared: Str, key: Str, base_nonce: Str, exporter_secret: Str) -> ?(HpkeSender, HpkeRecipient)
    test.case("the three key pairs")
    check_keys(suite, ikm_e, sk_e, pk_e)
    check_keys(suite, ikm_r, sk_r, pk_r)
    if ikm_s != ""
        check_keys(suite, ikm_s, sk_s, pk_s)
    test.case("the KEM: enc and shared_secret")
    if ikm_s == ""
        match hpkekem.encap(suite.kem, h(pk_r), h(ikm_e))
            Err(_) => test.fail("Encap refused")
            Ok(e) =>
                test.assert_eq_str(hex(e.enc), enc)
                test.assert_eq_str(hex(e.shared_secret), shared)
        match hpkekem.decap(suite.kem, h(enc), h(sk_r))
            Err(_) => test.fail("Decap refused")
            Ok(ss) => test.assert_eq_str(hex(ss), shared)
    else
        match hpkekem.auth_encap(suite.kem, h(pk_r), h(sk_s), h(ikm_e))
            Err(_) => test.fail("AuthEncap refused")
            Ok(e) =>
                test.assert_eq_str(hex(e.enc), enc)
                test.assert_eq_str(hex(e.shared_secret), shared)
        match hpkekem.auth_decap(suite.kem, h(enc), h(sk_r), h(pk_s))
            Err(_) => test.fail("AuthDecap refused")
            Ok(ss) => test.assert_eq_str(hex(ss), shared)
    test.case("the context: key, base_nonce, exporter_secret")
    match hpke.setup_sender(suite, h(pk_r), h(info), psk_of(psk, psk_id), some_of(sk_s), h(ikm_e))
        Err(_) => test.fail("setup_sender refused")
        Ok(s) =>
            test.assert_eq_str(hex(s.enc), enc)
            test.assert_eq_str(hex(s.schedule.key), key)
            test.assert_eq_str(hex(s.schedule.base_nonce), base_nonce)
            test.assert_eq_str(hex(s.schedule.exporter_secret), exporter_secret)
            match hpke.setup_recipient(suite, h(enc), h(sk_r), h(info), psk_of(psk, psk_id), some_of(pk_s))
                Err(_) => test.fail("setup_recipient refused")
                Ok(r) =>
                    test.assert_eq_str(hex(r.schedule.key), key)
                    test.assert_eq_str(hex(r.schedule.base_nonce), base_nonce)
                    test.assert_eq_str(hex(r.schedule.exporter_secret), exporter_secret)
                    return Some((s, r))
    None
'''


def q(s):
    return '"' + s + '"'


def emit_suite(key, suite):
    kem = kdf = aead = None
    for m in suite["modes"].values():
        kem, kdf, aead = int(m["kem_id"]), int(m["kdf_id"]), int(m["aead_id"])
    name = SECTIONS[key]
    out = []
    out.append("// hpke_vectors_%s_tests.nv — RFC 9180 appendix %s: %s\n" % (name, key, suite["title"]))
    out.append("//\n")
    out.append("// Every value below is copied by tests/generate/gen_hpke_vectors.py from the\n")
    out.append("// text of RFC 9180 (https://www.rfc-editor.org/rfc/rfc9180.txt), section %s.\n" % key)
    out.append("// Nothing here was computed by this package.  Each test is one of the four\n")
    out.append("// modes of the appendix: it derives the three key pairs from their ikm values,\n")
    out.append("// runs the KEM and the key schedule, and then seals and opens every encryption\n")
    out.append("// of the vector at its sequence number and reproduces every export.\n")
    out.append("\n")
    out.append("use std.test\nuse std.bytes\nuse hpke\nuse hpkekem\nuse hpkesuite\n")
    out.append(HELPERS)
    out.append("\n")
    out.append("fn suite() -> HpkeSuite\n    HpkeSuite { kem: %s, kdf: %s, aead: %s }\n" %
               (KEMS[kem], KDFS[kdf], AEADS[aead]))
    for mode in sorted(suite["modes"]):
        m = suite["modes"][mode]
        f = lambda k: m.get(k, "")
        mode = int(m["mode"])
        out.append("\n@test\n")
        out.append("fn test_%s_%s() [io]\n" % (name, MODE_NAMES[mode]))
        out.append("    // %s.%d.%d %s Setup Information\n" % (key, 0, 0, MODE_NAMES[mode]) if False else "")
        out.append("    test.case(%s)\n" % q("%s mode %d (%s)" % (key, mode, MODE_NAMES[mode])))
        out.append("    match check_setup(suite(), %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)\n" % (
            q(f("info")), q(f("ikmE")), q(f("skEm")), q(f("pkEm")), q(f("ikmR")), q(f("skRm")), q(f("pkRm")),
            q(f("ikmS")), q(f("skSm")), q(f("pkSm")), q(f("psk")), q(f("psk_id")), q(f("enc")),
            q(f("shared_secret")), q(f("key")), q(f("base_nonce")), q(f("exporter_secret"))))
        out.append("        None => test.fail(\"the setup did not produce contexts\")\n")
        out.append("        Some(pair) =>\n")
        out.append("            let s = pair.0\n            let r = pair.1\n")
        for e in m["encs"]:
            out.append("            check_seal(s, r, %d, %s, %s, %s)\n" % (e["seq"], q(e["pt"]), q(e["aad"]), q(e["ct"])))
        for x in m["exps"]:
            out.append("            check_export(s, r, %s, %d, %s)\n" % (q(x["ctx"]), x["L"], q(x["value"])))
        if not m["encs"] and not m["exps"]:
            out.append("            test.fail(\"no vector\")\n")
    return name, "".join(out)


def main():
    rfc = sys.argv[1]
    here = os.path.dirname(os.path.abspath(__file__))
    dest = os.path.join(here, "..")
    lines = clean(open(rfc).read())
    suites = parse(lines)
    for key in sorted(suites):
        if key not in SECTIONS:
            continue
        name, text = emit_suite(key, suites[key])
        with open(os.path.join(dest, "hpke_vectors_%s_tests.nv" % name), "w") as fh:
            fh.write(text)
        n_enc = sum(len(m["encs"]) for m in suites[key]["modes"].values())
        n_exp = sum(len(m["exps"]) for m in suites[key]["modes"].values())
        print(key, len(suites[key]["modes"]), "modes", n_enc, "encryptions", n_exp, "exports")


if __name__ == "__main__":
    main()
