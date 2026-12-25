"""Signature vectors made and checked with the plugin's real signing.py. Needs only `cryptography`.

    python vectors_tool.py gen [out]       default: vectors/signatures.python.json
    python vectors_tool.py verify [in...]  default: every vectors/signatures.*.json

The keys are made for the run and thrown away; the files hold public keys and signatures only.
"""

import importlib.util
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

HERE = Path(__file__).resolve().parent
VECTORS = HERE / "vectors"
SRC = HERE.parent / "custom_components/home3d/signing.py"
if not SRC.is_file():
    SRC = HERE.parent / "ha-plugin/custom_components/home3d/signing.py"
spec = importlib.util.spec_from_file_location("signing", SRC)
s = importlib.util.module_from_spec(spec)
spec.loader.exec_module(s)

BASE = {
    "home_id": "home_a1", "link_id": "link_a1", "member_id": "mem_owner", "device_id": "dev_phone",
    "command_id": "cmd_0001", "entity_id": "lock.front_door", "action": "unlock", "params": {},
    "nonce": s.b64u(bytes([7]) * 32), "expires_at": 1_800_000_060,
}
ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def x963(key):
    return s.b64u(key.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint))


def raw_public(key):
    return s.b64u(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))


def approval_vectors():
    key, other = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    now, out = 1_800_000_000, []

    def push(name, signer, signed, expected, at, expect, sig=None):
        out.append({
            "name": name, "approval_pubkey": x963(key), "fields": expected,
            "tlv_hex": s.tlv(s.DOMAIN_APPROVAL, expected).hex(),
            "sig": sig or s.p256_sign(signer, s.tlv(s.DOMAIN_APPROVAL, signed)), "now": at, "expect": expect,
        })

    push("ok_unlock", key, BASE, BASE, now, "ok")
    # CryptoKit and OpenSSL both emit high-S signatures; every verifier must agree on accepting them.
    raw = s.unb64u(s.p256_sign(key, s.tlv(s.DOMAIN_APPROVAL, BASE)))
    r, sval = raw[:32], int.from_bytes(raw[32:], "big")
    for label, val in (("low", min(sval, ORDER - sval)), ("high", max(sval, ORDER - sval))):
        push(f"ok_{label}_s", key, BASE, BASE, now, "ok", s.b64u(r + val.to_bytes(32, "big")))
    params = BASE | {"entity_id": "climate.living_room", "action": "set_temperature",
                     "params": {"temperature": "31.5", "备注": "客厅 🌡️", "z": "", "a": "1"}}
    push("ok_params_unicode", key, params, params, now, "ok")
    for name, edit in {
        "tampered_entity": {"entity_id": "lock.back_door"}, "tampered_action": {"action": "open"},
        "tampered_params": {"params": {"code": "1"}},
        "tampered_expiry": {"expires_at": BASE["expires_at"] + 600},
        "wrong_home_id": {"home_id": "home_b2"}, "wrong_link_id": {"link_id": "link_b2"},
        "wrong_device": {"device_id": "dev_other"},
        "shifted_boundary": {"home_id": "home_a", "link_id": "1link_a1"},
    }.items():
        push(name, key, BASE, BASE | edit, now, "bad_signature")
    push("wrong_key", other, BASE, BASE, now, "bad_signature")
    push("expired", key, BASE, BASE, BASE["expires_at"], "expired")
    return out


def tlv_vectors():
    """Values are strings, as they are encoded; `fields` is what the verifier has, in declared order."""
    device, approval = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    link = ed25519.Ed25519PrivateKey.generate()
    nonce, spki = BASE["nonce"], s.b64u(bytes([9]) * 32)
    cases = [
        ("pair_claim", s.DOMAIN_PAIR_CLAIM, approval, {
            "session_id": "pair_01", "home_id": "home_a1", "link_id": "link_a1", "member_id": "mem_owner",
            "device_id": "dev_phone", "device_pubkey": x963(device), "approval_pubkey": x963(approval),
            "link_pubkey": raw_public(link), "spki_sha256": spki,
        }, {"home": {"home_id": "home_b2"}, "link_key": {"link_pubkey": s.b64u(bytes(32))},
            "shifted": {"session_id": "pair_01home", "home_id": "_a1"}}),
        ("link_proof", s.DOMAIN_LINK_PROOF, link, {"link_id": "link_a1", "nonce": nonce},
         {"nonce": {"nonce": s.b64u(bytes([8]) * 32)}, "link": {"link_id": "link_b2"}}),
        ("device_register", s.DOMAIN_DEVICE_REGISTER, device, {
            "challenge_id": "chal_01", "device_pubkey": x963(device), "approval_pubkey": x963(approval),
        }, {"approval_key": {"approval_pubkey": x963(device)}, "challenge": {"challenge_id": "chal_02"}}),
        ("session", s.DOMAIN_SESSION, device, {"device_id": "dev_phone", "nonce": nonce},
         {"device": {"device_id": "dev_other"}}),
        ("request", s.DOMAIN_REQUEST, approval, {
            "scope": "home_a1", "device_id": "dev_phone", "method": "POST",
            "path": "/v1/homes/home_a1/admin/changes", "body_sha256": s.b64u(bytes([5]) * 32),
            "nonce": nonce, "expires_at": "1800000060",
        }, {"scope": {"scope": "home_b2"}, "method": {"method": "DELETE"},
            "path": {"path": "/v1/homes/home_a1/admin/change"},
            "body": {"body_sha256": s.b64u(bytes([6]) * 32)},
            "expiry": {"expires_at": "1800000660"}}),
    ]
    out = []
    for name, domain, key, fields, edits in cases:
        message = s.tlv(domain, fields)
        if isinstance(key, ed25519.Ed25519PrivateKey):
            signed = {"alg": "ed25519", "pubkey": raw_public(key), "sig": s.b64u(key.sign(message))}
        else:
            signed = {"alg": "p256", "pubkey": x963(key), "sig": s.p256_sign(key, message)}
        seen = {"ok": fields} | {f"tampered_{label}": fields | edit for label, edit in edits.items()}
        out += [signed | {
            "name": f"{name}_{label}", "domain": domain,
            "fields": [[field, values[field]] for field in s.TLV_FIELDS[domain]],
            "tlv_hex": s.tlv(domain, values).hex(), "expect": "ok" if label == "ok" else "bad_signature",
        } for label, values in seen.items()]
    return out


def generate():
    link = ed25519.Ed25519PrivateKey.generate()
    pk = raw_public(link)
    good = s.seal(s.DOMAIN_STEPUP, "link", link,
                  {"entity_name": "前门锁", "nonce": BASE["nonce"], "expires_at": 1_800_000_060})
    bad = good | {"b": s.b64u(b'{"entity_name":"x"}')}
    env = [
        {"name": name, "pubkey": pk, "domain": domain, "env": envelope, "expect": expect}
        for name, domain, envelope, expect in (
            ("ok", s.DOMAIN_STEPUP, good, "ok"),
            ("tampered_body", s.DOMAIN_STEPUP, bad, "bad_signature"),
            ("cross_domain", s.DOMAIN_COMMAND, good, "bad_signature"),
        )
    ]
    code, spki = "ZYXWVTSRQPNMKJHG", "c3BraQ"
    msg = s.tlv(s.DOMAIN_PAIR_PLUGIN, {"link_id": "link_a1", "link_pubkey": pk, "spki_sha256": spki})
    pairing = [{"code": code, "code_hash": s.pair_code_hash(code), "link_id": "link_a1", "link_pubkey": pk,
                "spki_sha256": spki, "plugin_mac": s.pair_mac(code, "plugin", msg),
                "app_side_mac": s.pair_mac(code, "app", msg)}]
    return {"producer": "python", "test_only": True, "approval": approval_vectors(), "envelope": env,
            "pairing": pairing, "tlv": tlv_vectors()}


def outcome(fn, *args):
    try:
        fn(*args)
    except s.SignatureError as err:
        return err.code
    return "ok"


def check_tlv(v):
    fields = dict(v["fields"])
    in_order = tuple(name for name, _ in v["fields"]) == s.TLV_FIELDS[v["domain"]]
    message = s.tlv(v["domain"], fields)
    check = {"p256": s.p256_verify, "ed25519": s.ed25519_verify}[v["alg"]]
    got = outcome(check, v["pubkey"], message, v["sig"])
    return [(f"tlv {v['name']} encoding", in_order and message.hex() == v["tlv_hex"]),
            (f"tlv {v['name']}", got == v["expect"])]


def verify(path):
    """`approval` and `tlv` are required. A producer that signs no envelopes or pairings leaves those out."""
    doc = json.loads(Path(path).read_text())
    results = []
    for v in doc["approval"]:
        results.append((v["name"] + " tlv", s.tlv(s.DOMAIN_APPROVAL, v["fields"]).hex() == v["tlv_hex"]))
        got = outcome(s.verify_approval, v["approval_pubkey"], v["fields"], v["sig"], v["now"])
        results.append((v["name"], got == v["expect"]))
    for v in doc.get("envelope", []):
        got = outcome(s.open_envelope, v["domain"], {v["env"]["k"]: v["pubkey"]}, v["env"])
        results.append(("envelope " + v["name"], got == v["expect"]))
    for v in doc.get("pairing", []):
        msg = s.tlv(s.DOMAIN_PAIR_PLUGIN, {k: v[k] for k in ("link_id", "link_pubkey", "spki_sha256")})
        results += [("pair hash", s.pair_code_hash(v["code"]) == v["code_hash"]),
                    ("pair plugin", s.pair_mac_ok(v["code"], "plugin", msg, v["plugin_mac"])),
                    ("pair app", s.pair_mac_ok(v["code"], "app", msg, v["app_side_mac"]))]
    for v in doc["tlv"]:
        results += check_tlv(v)
    failed = [n for n, ok in results if not ok]
    for name in failed:
        print("FAIL", name)
    absent = [section for section in ("envelope", "pairing") if section not in doc]
    note = f" (no {' or '.join(absent)} section in this file)" if absent else ""
    passed = len(results) - len(failed)
    print(f"python verifier: producer={doc['producer']} pass={passed} fail={len(failed)}{note}")
    return len(failed)


def main(args):
    if args[:1] == ["gen"] and len(args) <= 2:
        out = Path(args[1]) if args[1:] else VECTORS / "signatures.python.json"
        out.write_text(json.dumps(generate(), indent=2, ensure_ascii=False) + "\n")
        return 0
    if args[:1] == ["verify"]:
        return 1 if sum(verify(p) for p in args[1:] or sorted(VECTORS.glob("signatures.*.json"))) else 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
