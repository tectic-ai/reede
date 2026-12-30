#!/usr/bin/env python3
"""Write one frozen set of receipts to a NEW directory under tests/fixtures/frozen.

Independent of the Rust writer: hashlib for the encodings, the Python `cryptography` package for the
signatures, `openssl ts` for the timestamp tokens. The keys are the test-only ones of
gen_es256_vectors.py. The timestamp authority is made for one run and its private keys are thrown
away, so a set can never be written twice. Never edit a set that was released: add another one.

    python3 scripts/gen_frozen_receipts.py 2
"""
import base64
import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

FROZEN = pathlib.Path(__file__).resolve().parent.parent / "tests" / "fixtures" / "frozen"
P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
TENANT = "frozen-tenant"


def enc(fields):
    return b"".join(f"{len(f.encode()):x}:".encode() + f.encode() for f in fields)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def raw(public):
    return public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def b64u(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


ED = ed25519.Ed25519PrivateKey.from_private_bytes(bytes([7]) * 32)
ED_PUB = raw(ED.public_key())
ED_ID = sha(ED_PUB)[:16]
EC = ec.derive_private_key(int.from_bytes(bytes([7]) * 32, "big"), ec.SECP256R1())
EC_PUB = EC.public_key().public_bytes(
    serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
EC_ID = "es256:" + sha(EC_PUB)[:16]
ROOT = ed25519.Ed25519PrivateKey.from_private_bytes(bytes([0x11]) * 32)


def es256(message):
    r, s = decode_dss_signature(EC.sign(message, ec.ECDSA(hashes.SHA256())))
    s = min(s, P256_ORDER - s)
    return (r.to_bytes(32, "big") + s.to_bytes(32, "big")).hex()


def receipt(chain, fmt, summary, *, alg="ed25519", subject=None, tenant=TENANT):
    """Append one signed receipt to `chain`."""
    seq = len(chain) + 1
    r = {
        "sequence_no": seq,
        "task_id": f"00000000-0000-4000-8000-{seq:012d}",
        "tenant_id": tenant,
        "payload_summary": summary,
        "credits_spent": seq * 10,
        "tokens_used": seq * 1000,
        "reservation_credits": seq * 20,
        "timestamp": f"2026-12-30T12:00:{seq:02d}.123456Z",
        "prev_hash": chain[-1]["content_hash"] if chain else None,
        "format": fmt,
    }
    fields = [r["tenant_id"], r["task_id"], summary, str(r["credits_spent"]), str(r["tokens_used"]),
              str(r["reservation_credits"]), r["prev_hash"] or ""]
    if fmt == "reede-v2":
        r["subject_id"] = subject
        r["signer_key_id"] = ED_ID if alg == "ed25519" else EC_ID
        fields += [str(seq), r["timestamp"], subject or "", r["signer_key_id"]]
    r["content_hash"] = sha(enc(fields))
    message = r["content_hash"].encode()
    r["signature"] = ED.sign(message).hex() if alg == "ed25519" else es256(message)
    r["tsa_token"] = None
    chain.append(r)


def run_summary(agent, **links):
    return json.dumps({"version": 3, "agent_id": agent, **links}, separators=(",", ":"))


def key_document():
    ed_jwk = {"kty": "OKP", "crv": "Ed25519", "x": b64u(ED_PUB)}
    ec_jwk = {"kty": "EC", "crv": "P-256", "x": b64u(EC_PUB[1:33]), "y": b64u(EC_PUB[33:])}
    log, prev = [], ""
    for at, action, key_id, alg, public, jwk in [
        ("2026-11-01T10:00:00Z", "add", ED_ID, "ed25519", ED_PUB, ed_jwk),
        ("2026-11-20T10:00:00Z", "add", EC_ID, "es256", EC_PUB, ec_jwk),
        ("2026-11-21T10:00:00Z", "retire", ED_ID, "ed25519", ED_PUB, ed_jwk),
    ]:
        seq = len(log) + 1
        entry = sha(enc([str(seq), at, action, key_id, alg, public.hex(), prev]))
        log.append({"seq": seq, "at": at, "action": action, "key_id": key_id, "alg": alg, "jwk": jwk,
                    "prev_entry_hash": prev, "sig": ROOT.sign(entry.encode()).hex()})
        prev = entry
    return {"version": 1, "log": log, "keys": [
        {"id": ED_ID, "alg": "ed25519", "jwk": ed_jwk, "status": "retired"},
        {"id": EC_ID, "alg": "es256", "jwk": ec_jwk, "status": "active"}]}


class Tsa:
    """A timestamp authority that lives for one run. Its certificates are valid for 100 years."""

    def __init__(self, directory):
        self.dir = pathlib.Path(directory)
        (self.dir / "serial").write_text("01\n")
        (self.dir / "tsa.cnf").write_text(
            "[tsa]\ndefault_tsa = c\n[c]\nserial = serial\nsigner_cert = tsa.crt\ncerts = ca.crt\n"
            "signer_key = tsa.pem\nsigner_digest = sha256\ndefault_policy = 1.2.3\ndigests = sha256\n"
            "accuracy = secs:1\nordering = yes\ntsa_name = yes\ness_cert_id_alg = sha256\n"
            "[ca_ext]\nbasicConstraints = critical,CA:true\nkeyUsage = critical,keyCertSign,cRLSign\n"
            "subjectKeyIdentifier = hash\n"
            "[tsa_ext]\nbasicConstraints = critical,CA:false\nkeyUsage = critical,digitalSignature\n"
            "extendedKeyUsage = critical,timeStamping\nauthorityKeyIdentifier = keyid\n"
            "[req]\ndistinguished_name = dn\n[dn]\n")
        self.run("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", "36500",
                 "-subj", "/CN=reede frozen test CA", "-keyout", "ca.pem", "-out", "ca.crt",
                 "-extensions", "ca_ext", "-config", "tsa.cnf")
        self.run("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=reede frozen test TSA",
                 "-keyout", "tsa.pem", "-out", "tsa.csr", "-config", "tsa.cnf")
        self.run("x509", "-req", "-in", "tsa.csr", "-CA", "ca.crt", "-CAkey", "ca.pem", "-set_serial",
                 "2", "-sha256", "-days", "36500", "-extfile", "tsa.cnf", "-extensions", "tsa_ext",
                 "-out", "tsa.crt")

    def run(self, *args):
        subprocess.run(["openssl", *args], cwd=self.dir, check=True, capture_output=True)

    def token(self, digest_hex, *, response=False):
        self.run("ts", "-query", "-digest", digest_hex, "-sha256", "-cert", "-out", "q.tsq")
        self.run("ts", "-reply", "-config", "tsa.cnf", "-queryfile", "q.tsq", "-out", "r.tsr")
        if response:
            return base64.b64encode((self.dir / "r.tsr").read_bytes()).decode()
        self.run("ts", "-reply", "-in", "r.tsr", "-token_out", "-out", "r.token")
        return base64.b64encode((self.dir / "r.token").read_bytes()).decode()


def node(left, right):
    return hashlib.sha256(b"\x01" + left + right).digest()


def tree(leaves):
    """The root over leaf strings, and the sibling path of each leaf (docs/anchor.md)."""
    level = [hashlib.sha256(b"\x00" + leaf.encode()).digest() for leaf in leaves]
    paths = [[] for _ in leaves]
    places = list(range(len(leaves)))
    while len(level) > 1:
        for leaf, place in enumerate(places):
            if place ^ 1 < len(level):
                paths[leaf].append(level[place ^ 1].hex())
            places[leaf] = place // 2
        level = [node(*level[i:i + 2]) if i + 1 < len(level) else level[i]
                 for i in range(0, len(level), 2)]
    return level[0], paths


def proof(chain, tsa, batched):
    """An anchor proof without its token, and the token."""
    root, paths = tree([r["content_hash"] for r in chain])
    seqs = [r["sequence_no"] for r in chain]
    digest = sha(b"reede-anchor-v1\0" + TENANT.encode() + b"\0"
                 + b"".join(n.to_bytes(8, "big") for n in (seqs[0], seqs[-1], len(chain))) + root)
    anchor = {
        "from_seq": seqs[0], "to_seq": seqs[-1], "leaf_count": len(chain), "merkle_root": root.hex(),
        "tsa_url": "https://tsa.invalid/tsr", "tsa_qualified": False, "status": "anchored",
        "anchored_at": "2026-12-30T12:01:00Z",
        "inclusion": [{"sequence_no": s, "index": i, "siblings": paths[i]} for i, s in enumerate(seqs)],
    }
    if batched:
        others = [sha(f"other-anchor-{i}".encode()) for i in range(2)]
        batch_root, batch_paths = tree([digest, *others])
        anchor["batch"] = {"leaf_count": 3, "index": 0, "root": batch_root.hex(),
                           "siblings": batch_paths[0]}
        digest = sha(b"reede-anchor-batch-v1\0" + (3).to_bytes(8, "big") + batch_root)
    return {"schema": f"reede-byoa-proof-v{2 if batched else 1}", "chain": "witnessed",
            "chain_key": TENANT, "pubkey_hex": ED_PUB.hex(), "receipts": chain, "anchors": [anchor]}, tsa.token(digest, response=True)


def main():
    out = FROZEN / sys.argv[1]
    out.mkdir(parents=True)  # refuses a directory that exists

    v1 = []
    for summary in ["first", "Zusammenfassung: Müller & Söhne €", '{"version":2,"agent_id":"a"}']:
        receipt(v1, "reede-v1", summary)

    v2 = []
    receipt(v2, "reede-v2", "no subject")
    receipt(v2, "reede-v2", "", subject="subject:frozen")
    receipt(v2, "reede-v2", "Zusammenfassung: Müller & Söhne €", subject="subject:Å")

    # The life of one chain: written as v1, continued as v2, then moved to an ES256 key.
    upgraded = []
    receipt(upgraded, "reede-v1", "v1")
    receipt(upgraded, "reede-v1", "v1 again")
    receipt(upgraded, "reede-v2", "v2")
    receipt(upgraded, "reede-v2", "v2 with the new key", alg="es256", subject="subject:frozen")

    # A child run's receipt, then the parent's receipt that names it by hash.
    runs = []
    child, parent = (f"00000000-0000-4000-8000-{seq:012d}" for seq in (1, 2))
    receipt(runs, "reede-v2", run_summary(
        "child", parent={"run_id": parent, "step": "research", "agent_id": "parent"}))
    receipt(runs, "reede-v2", run_summary("parent", children=[
        {"run_id": child, "step": "research", "agent_id": "child", "status": "succeeded",
         "receipt_hash": runs[0]["content_hash"]}]))

    files = {"v1.json": v1, "v2.json": v2, "upgraded.json": upgraded, "delegated-runs.json": runs,
             "keys.json": key_document()}
    with tempfile.TemporaryDirectory() as directory:
        tsa = Tsa(directory)
        # One token per line: the receipts of v2.json, then the two proofs. They are kept apart
        # because secret scanners take a long value named "token" for a credential.
        tokens = [tsa.token(r["content_hash"]) for r in v2]
        for version, batched in [(1, False), (2, True)]:
            files[f"anchor-proof-v{version}.json"], token = proof(v2, tsa, batched)
            tokens.append(token)
        (out / "timestamps.b64").write_text("\n".join(tokens) + "\n")
        (out / "tsa-ca.crt").write_text((tsa.dir / "ca.crt").read_text())
    for name, content in files.items():
        (out / name).write_text(json.dumps(content, indent=2, ensure_ascii=False) + "\n")
    print("wrote", out)
    print("pubkey_hex     ", ED_PUB.hex())
    print("root_pubkey_hex", raw(ROOT.public_key()).hex())


if __name__ == "__main__":
    main()
