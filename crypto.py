"""HotTea v1 envelopes: RFC 9180 authenticated P-256 HPKE, sequence zero only."""
import base64
import hashlib
import hmac
import json
import re
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand

API = "https://api.hottea.chat/v1"
SUITE = "P256-SHA256-AES256GCM-AUTH"
INFO = b"HotTea HPKE v1"
KEM_ID = b"KEM\x00\x10"
SUITE_ID = b"HPKE\x00\x10\x00\x01\x00\x02"
FIELDS = ("sender", "recipient", "conversation", "type", "ref")
ENVELOPE_LIMIT = dict.fromkeys(("text", "draft", "group_info", "photo", "video", "voice"), 384 * 1024)


def compact(obj):
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode()


def b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def unb64(value, length=None):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", value):
        raise ValueError("Invalid base64url")
    raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    if (length is not None and len(raw) != length) or b64(raw) != value:
        raise ValueError("Invalid base64url length or encoding")
    return raw


def public(raw):
    if len(raw) != 65 or raw[0] != 4:
        raise ValueError("Expected uncompressed P-256 key")
    return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw)


def private(raw):
    if len(raw) != 32:
        raise ValueError("Expected P-256 scalar")
    return ec.derive_private_key(int.from_bytes(raw, "big"), ec.SECP256R1())


def encoded(key):
    return key.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def load_identity(path, api_key):
    with Path(path).expanduser().open("rb") as file:
        raw = file.read(2**20 + 1)
    if len(raw) > 2**20:
        raise ValueError("API file too large")
    data = json.loads(raw)
    if (data["format"], data["v"], data["api_url"]) != ("hottea-api", 1, API):
        raise ValueError("Unsupported API file")
    key = HKDF(algorithm=_sha256(), length=32, salt=unb64(data["salt"], 32),
               info=b"HotTea API file v1").derive(api_key.encode())
    aad = compact(["hottea-api-file", 1, data["api_url"], data["key_id"]])
    opened = json.loads(AESGCM(key).decrypt(unb64(data["iv"], 12), unb64(data["ct"]), aad))
    local = private(unb64(opened["identity"]["private_key"], 32))
    if encoded(local.public_key()) != unb64(opened["identity"]["public_key"], 65):
        raise ValueError("API identity key mismatch")
    return opened["user_id"], local


def _sha256():
    from cryptography.hazmat.primitives.hashes import SHA256
    return SHA256()


def _extract(suite_id, salt, label, ikm):
    return hmac.digest(salt, b"HPKE-v1" + suite_id + label + ikm, hashlib.sha256)


def _expand(suite_id, prk, label, info, length):
    data = length.to_bytes(2, "big") + b"HPKE-v1" + suite_id + label + info
    return HKDFExpand(algorithm=_sha256(), length=length, info=data).derive(prk)


def _schedule(dh, kem_context, info):
    prk = _extract(KEM_ID, b"", b"eae_prk", dh)
    shared = _expand(KEM_ID, prk, b"shared_secret", kem_context, 32)
    context = (b"\x02" + _extract(SUITE_ID, b"", b"psk_id_hash", b"")
               + _extract(SUITE_ID, b"", b"info_hash", info))
    secret = _extract(SUITE_ID, shared, b"secret", b"")
    return (_expand(SUITE_ID, secret, b"key", context, 32),
            _expand(SUITE_ID, secret, b"base_nonce", context, 12))


def _seal(sender, recipient, ephemeral, plaintext, aad, info):
    enc = encoded(ephemeral.public_key())
    dh = ephemeral.exchange(ec.ECDH(), recipient) + sender.exchange(ec.ECDH(), recipient)
    key, nonce = _schedule(dh, enc + encoded(recipient) + encoded(sender.public_key()), info)
    return enc, AESGCM(key).encrypt(nonce, plaintext, aad)


def _open(recipient, sender, enc, ct, aad, info):
    dh = recipient.exchange(ec.ECDH(), public(enc)) + recipient.exchange(ec.ECDH(), sender)
    key, nonce = _schedule(dh, enc + encoded(recipient.public_key()) + encoded(sender), info)
    return AESGCM(key).decrypt(nonce, ct, aad)


def routing(sender, recipient, conversation, ref, *, kind="text"):
    return dict(zip(FIELDS, (sender, recipient, conversation, kind, ref)))


def _aad(meta):
    return compact(["hottea", 1, SUITE, *(meta[field] for field in FIELDS)])


def seal(sender, recipient, meta, body):
    return seal_bytes(sender, recipient, meta, compact(body))


def seal_bytes(sender, recipient, meta, body):
    enc, ct = _seal(sender, recipient, ec.generate_private_key(ec.SECP256R1()),
                    body, _aad(meta), INFO)
    return {"v": 1, "suite": SUITE, "enc": b64(enc), "ct": b64(ct), "meta": meta}


def open_envelope(recipient, sender, meta, env):
    return json.loads(open_envelope_bytes(recipient, sender, meta, env))


def open_envelope_bytes(recipient, sender, meta, env):
    if (not isinstance(env, dict) or set(env) != {"v", "suite", "enc", "ct", "meta"}
            or type(env["v"]) is not int or env["v"] != 1 or env["suite"] != SUITE
            or env["meta"] != meta or len(compact(env)) > ENVELOPE_LIMIT.get(meta["type"], 16 * 1024)):
        raise ValueError("Invalid HotTea envelope metadata")
    return _open(recipient, sender, unb64(env["enc"], 65), unb64(env["ct"]), _aad(meta), INFO)
