"""Post-quantum login for TaskFlow.

    Key exchange : ML-KEM-768 (NIST FIPS 203, formerly Kyber)
    Signatures   : ML-DSA-65  (NIST FIPS 204, formerly Dilithium)
    Data cipher  : AES-256-GCM, key = HKDF-SHA256(ML-KEM shared secret)

Login flow
    1. GET  /api/auth/pqc/key    server sends its ML-KEM public key, signed with its long-term ML-DSA identity key
    2. client checks the signature against the server fingerprint it has pinned, then ML-KEM-encapsulates a secret
    3. client encrypts {username, password, ts, jti} with AES-256-GCM and POSTs  {kid, ct, nonce, data}
    4. server decapsulates, decrypts, checks time and replay, then runs the NORMAL login() code
       (lockout, logging, sessions), so the SOC still sees every attempt
    5. server signs the reply with ML-DSA-65 (headers X-PQC-*); the client verifies it

Everything here uses the `cryptography` package (pip install -U cryptography).
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import threading
import time
from pathlib import Path

try:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
except ImportError as exc:  # pragma: no cover
    raise ImportError("PQC login needs a recent 'cryptography' package with ML-KEM / ML-DSA. "
                      "Run:  pip install -U cryptography") from exc

KEM_ALG = "ML-KEM-768"
SIG_ALG = "ML-DSA-65"
PROTO = "taskflow-pqc-login-v1"
KEM_CT_LEN = 1088            # ML-KEM-768 ciphertext size in bytes
KEM_ROTATE_SECONDS = int(os.environ.get("PQC_KEM_ROTATE_SECONDS", "3600"))
MAX_SKEW_SECONDS = int(os.environ.get("PQC_MAX_SKEW_SECONDS", "60"))


class PQCError(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def enabled() -> bool:
    return os.environ.get("PQC_ENABLED", "true").strip().lower() not in ("0", "false", "no", "off")


def b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")      # standard base64: never contains '--' or '../'


def b64d(text) -> bytes:
    try:
        return base64.b64decode(str(text), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise PQCError("bad_encoding") from exc


# ---- messages that are signed / keys that are derived (the client script uses identical definitions)
def key_signing_message(kid: str, kem_public: bytes) -> bytes:
    return b"taskflow-pqc/key|" + kid.encode() + b"|" + kem_public


def response_signing_message(status: int, ts: str, body: bytes, bind: str) -> bytes:
    return b"|".join([(PROTO + "/resp").encode(), str(status).encode(), str(ts).encode(),
                      hashlib.sha256(body).hexdigest().encode(), bind.encode()])


def derive_key(shared_secret: bytes, kid: str) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=(PROTO + "|" + kid).encode()).derive(shared_secret)


def aad_for(kid: str) -> bytes:
    return (PROTO + "|" + kid).encode()


class PQCServer:
    def __init__(self, key_dir):
        self.dir = Path(key_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._sig_key = self._load_or_create_signing_key()
        self.sig_public = self._sig_key.public_key().public_bytes_raw()
        self.sig_fingerprint = hashlib.sha256(self.sig_public).hexdigest()
        self._kem: dict[str, tuple] = {}        # kid -> (private key, public bytes, created, signature)
        self._current: str | None = None
        self._seen: dict[str, float] = {}       # jti -> time seen (replay protection)

    # ---- long-term identity (persisted so the fingerprint survives restarts)
    def _load_or_create_signing_key(self):
        path = self.dir / "signing_seed.bin"
        if path.exists() and path.stat().st_size == 32:
            return mldsa.MLDSA65PrivateKey.from_seed_bytes(path.read_bytes())
        key = mldsa.MLDSA65PrivateKey.generate()
        path.write_bytes(key.private_bytes_raw())
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return key

    # ---- short-lived ML-KEM key (kept in memory, rotated)
    def _current_kem(self):
        now = time.time()
        with self._lock:
            cur = self._kem.get(self._current) if self._current else None
            if cur is None or now - cur[2] > KEM_ROTATE_SECONDS:
                sk = mlkem.MLKEM768PrivateKey.generate()
                pub = sk.public_key().public_bytes_raw()
                kid = hashlib.sha256(pub).hexdigest()[:16]
                sig = self._sig_key.sign(key_signing_message(kid, pub))
                self._kem[kid] = (sk, pub, now, sig)
                self._current = kid
                for k, v in list(self._kem.items()):
                    if now - v[2] > 2 * KEM_ROTATE_SECONDS + MAX_SKEW_SECONDS:
                        del self._kem[k]
            return self._current, self._kem[self._current]

    def public_info(self) -> dict:
        kid, (_, pub, created, sig) = self._current_kem()
        return {"protocol": PROTO, "kem_alg": KEM_ALG, "kid": kid, "kem_public_key": b64e(pub),
                "kem_key_signature": b64e(sig), "sig_alg": SIG_ALG, "sig_public_key": b64e(self.sig_public),
                "sig_fingerprint": self.sig_fingerprint, "expires_at": int(created + KEM_ROTATE_SECONDS)}

    def open_login(self, body) -> dict:
        """Decapsulate + decrypt + check time and replay. Returns {'username','password'} or raises PQCError."""
        if not isinstance(body, dict):
            raise PQCError("bad_request")
        try:
            kid = str(body["kid"])
            ct, nonce, data = b64d(body["ct"]), b64d(body["nonce"]), b64d(body["data"])
        except KeyError as exc:
            raise PQCError("bad_request") from exc
        with self._lock:
            entry = self._kem.get(kid)
        if entry is None:
            raise PQCError("unknown_key")
        if len(ct) != KEM_CT_LEN or len(nonce) != 12 or not 16 < len(data) <= 4096:
            raise PQCError("bad_request")
        shared = entry[0].decapsulate(ct)          # a tampered ciphertext gives a different secret, not an error
        try:
            plain = AESGCM(derive_key(shared, kid)).decrypt(nonce, data, aad_for(kid))
        except InvalidTag as exc:
            raise PQCError("decrypt_failed") from exc
        try:
            msg = json.loads(plain)
            username, password, ts, jti = msg["username"], msg["password"], float(msg["ts"]), str(msg["jti"])
        except (ValueError, KeyError, TypeError) as exc:
            raise PQCError("bad_payload") from exc
        if not isinstance(username, str) or not isinstance(password, str) or not 8 <= len(jti) <= 64:
            raise PQCError("bad_payload")
        now = time.time()
        if abs(now - ts) > MAX_SKEW_SECONDS:
            raise PQCError("expired")
        with self._lock:
            for k in [k for k, v in self._seen.items() if now - v > 2 * MAX_SKEW_SECONDS]:
                del self._seen[k]
            if jti in self._seen:
                raise PQCError("replayed")
            self._seen[jti] = now
        return {"username": username, "password": password}

    def sign_response(self, resp, bind: str):
        """Add X-PQC-* headers: an ML-DSA-65 signature over status, time, body hash and the request binding."""
        ts = str(int(time.time()))
        sig = self._sig_key.sign(response_signing_message(resp.status_code, ts, resp.get_data(), bind))
        resp.headers["X-PQC-Timestamp"] = ts
        resp.headers["X-PQC-Signature"] = b64e(sig)
        resp.headers["X-PQC-Alg"] = SIG_ALG
        return resp


_SERVER: PQCServer | None = None
_SERVER_LOCK = threading.Lock()


def server(key_dir=None) -> PQCServer:
    """The process-wide PQC server object (created on first use in <instance>/pqc)."""
    global _SERVER
    with _SERVER_LOCK:
        if _SERVER is None:
            if key_dir is None:
                from flask import current_app
                key_dir = Path(current_app.instance_path) / "pqc"
            _SERVER = PQCServer(key_dir)
        return _SERVER


def reset_for_tests() -> None:
    global _SERVER
    with _SERVER_LOCK:
        _SERVER = None


def handle_login(body, login_fn, set_payload, log, get_user):
    """Run one PQC login. `login_fn` is TaskFlow's normal login(); `log(event, message, status, user, meta)` writes the
    security log, so the SOC sees PQC logins exactly like normal ones (plus a pqc_login event)."""
    from flask import jsonify, make_response
    srv = server()
    bind = hashlib.sha256(str(body.get("ct", "") if isinstance(body, dict) else "").encode()).hexdigest()
    try:
        payload = srv.open_login(body)
    except PQCError as err:
        log("pqc_login_failed", f"PQC login rejected: {err.reason}", 400, None, {"reason": err.reason, "kem": KEM_ALG})
        return srv.sign_response(make_response(jsonify(error="PQC login rejected", reason=err.reason), 400), bind)
    set_payload(payload)
    resp = make_response(login_fn())
    if resp.status_code == 200:
        log("pqc_login", f"PQC-protected login ({KEM_ALG} key exchange, {SIG_ALG} signed reply)", 200, get_user(),
            {"kem": KEM_ALG, "sig": SIG_ALG, "cipher": "AES-256-GCM"})
    return srv.sign_response(resp, bind)
