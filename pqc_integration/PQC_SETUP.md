# Post-quantum (PQC) login for TaskFlow

## 1. What this adds, in simple words
Today's login encryption (RSA / elliptic curves) could be broken by a future quantum computer, and attackers can record
encrypted traffic now and open it later. **Post-quantum cryptography** uses new maths designed to resist that.
We use the two NIST standards finished in 2024:

| Standard | Name | Used for here |
|---|---|---|
| FIPS 203 | **ML-KEM-768** (formerly Kyber) | Agree a secret key with the server |
| FIPS 204 | **ML-DSA-65** (formerly Dilithium) | The server *signs* its key and its replies, so the client knows it is the real server |
| - | AES-256-GCM + HKDF-SHA256 | Encrypts the username and password with the shared secret |

**Flow of one PQC login**
1. `GET /api/auth/pqc/key` - server sends its ML-KEM public key, signed with its ML-DSA identity key.
2. The client checks the signature against the server fingerprint it pinned, then creates a shared secret with ML-KEM.
3. The client encrypts `{username, password, time, random id}` and sends only ciphertext.
4. The server decapsulates, decrypts, checks time and replay, then runs the **normal `login()`** (lockout, logging, sessions).
   So the SOC still sees every attempt, plus a new `pqc_login` event on success or `pqc_login_failed` on a bad message.
5. The server signs the reply (ML-DSA-65). The client verifies it.

PQC protects the **secrecy and authenticity** of the login data. It does not stop brute force or SQL injection. That is still the SOC's job.

## 2. What the patch changes
| File | Change |
|---|---|
| `target_app/backend/pqc.py` (new) | All the crypto: keys, encrypt/decrypt, replay check, response signing |
| `target_app/backend/routes/auth.py` | `login()` can read decrypted credentials (1 line), plus 2 new routes: `GET /api/auth/pqc/key`, `POST /api/auth/pqc/login` |
| `scripts/pqc_login_client.py` (new) | Command-line PQC login client for the demo |
| `tests/test_pqc.py` (new) | 13 tests |
| `requirements.txt`, `.env.example` | adds `cryptography` and the PQC settings |

**Unchanged:** the normal `/api/auth/login` (so the browser login still works), the SOC, the agents, ML and n8n.

## 3. Install (Ubuntu or Windows, in the project folder with the venv active)
```bash
cd ~/major && source .venv/bin/activate          # Windows: cd D:\major_updated  then  .\.venv\Scripts\Activate.ps1
unzip -o pqc_integration.zip -d pqc_integration   # or copy the extracted folder in
pip install -U cryptography pytest
python -c "from cryptography.hazmat.primitives.asymmetric import mlkem; mlkem.MLKEM768PrivateKey.generate(); print('ML-KEM OK')"
python pqc_integration/apply_pqc_patch.py
python -m pytest tests/test_pqc.py -q
```
**Check:** `ML-KEM OK`, then `[ok]` lines from the patch, then `13 passed`.
If the first command fails with an ImportError, your `cryptography` is too old: run `pip install -U cryptography` again.
Restart TaskFlow after patching.

## 4. Run it
TaskFlow must be running (`python -m target_app.backend.app`). The TaskFlow admin password is in `target_app/instance/initial_admin_credentials.txt`.
```bash
python scripts/pqc_login_client.py --username admin                      # asks for the password
python scripts/pqc_login_client.py --username admin --mode classic       # normal login, for comparison
python scripts/pqc_login_client.py --username admin --password wrong --repeat 8      # PQC "brute force"
```
Expected output of a PQC login:
```
[1] CSRF token ............ ok
[2] Server PQC key ........ ML-KEM-768 public key 1184 B, signed by ML-DSA-65 -> signature VALID, identity pinned now (first use)
[3] ML-KEM encapsulate .... ciphertext 1088 B, shared secret 32 B
[4] AES-256-GCM encrypt ... credentials 116 B -> 132 B (key from HKDF-SHA256)
[5] POST /api/auth/pqc/login  HTTP 200
[6] Server reply signature . VALID (ML-DSA-65, 3309 B)
LOGIN OK as admin
```
(Timings are shown too; the values above are sizes, which are fixed by the standards.)
The first run saves the server's identity fingerprint in `~/.taskflow_pqc_pins.json` (trust on first use). Later runs refuse to send credentials if it changes.

## 5. Show it to your mam
**A. The password is hidden.** Open a second tab and watch the loopback traffic:
```bash
sudo apt install -y tcpdump
sudo tcpdump -i lo -A -s0 port 5001 2>/dev/null | grep -a -i "password"
```
Run the **classic** login: you will see the password in clear text in the HTTP body. Run the **PQC** login: nothing readable appears, only `kid`, `ct`, `nonce`, `data`.
(I have not run tcpdump on your machine. HTTPS would also hide it; the PQC point is that this protection resists future quantum attacks.)

**B. The SOC still sees everything.** Run the wrong-password PQC attempts (`--repeat 8`, then more). The Application page shows the failed logins, then a lockout,
and the Correlation page shows a Brute-Force incident, because the normal `login()` runs after decryption.
After a good PQC login, look for the new event:
```bash
grep -rl "pqc_login" ~/major/target_app ~/major/soc_platform 2>/dev/null | head
```

**C. Say this:** "The credentials are encrypted with ML-KEM-768 and the server proves its identity with ML-DSA-65, both NIST post-quantum standards. The SOC still detects attacks because the normal login logic runs after decryption."

## 6. Be honest about limits
- This is an **application-layer demo**. Real websites get PQC through TLS (hybrid key exchange), not inside the app.
- The **browser login is unchanged** (classic). The demo uses the command-line client. A browser page needs a JavaScript PQC library and is a later, optional step.
- The server identity is **pinned on first use**; a real deployment would use certificates.
- The replay cache is in memory (cleared on restart). Requests are valid for 60 seconds.
- The server signing key lives in `<instance folder>/pqc/signing_seed.bin` (find it with `find ~/major -name signing_seed.bin`). Keep it secret; don't share or commit it.
- Encrypting the login body also hides it from network IDSs such as Suricata. The application log (and so the SOC) still records the attempt after decryption.
- **Tested here:** the crypto and protocol with a stub app (13 tests), the real client over HTTP against that stub, and the patched `auth.py` wiring with stubbed database code. **Not tested:** TaskFlow's real database login on your machine, Windows, your Python 3.14 install, the SOC dashboards.

## 7. Troubleshooting
| What you see | Fix |
|---|---|
| ImportError about ML-KEM / `cryptography` | `pip install -U cryptography` |
| `HTTP 404` on `/api/auth/pqc/key` | Patch not applied, TaskFlow not restarted, or `PQC_ENABLED=false` |
| `ERROR ... Connection refused` | TaskFlow is not running |
| `ABORTED: SERVER KEY CHANGED` | The server's `pqc` key folder was deleted. If you did that, delete `~/.taskflow_pqc_pins.json`. If not, treat it as suspicious |
| `400 ... expired` | Clock difference above 60 s between client and server. In WSL run `sudo hwclock -s` |
| `400 ... replayed` | The same encrypted message was sent twice; make a new login |
| `423` | Account locked after 10 wrong passwords; wait 5 minutes or use another user |
| `403 CSRF` | The client fetches the token itself; check TaskFlow is the patched version |

## 8. Manual edits (only if the patch script stops)
Copy `pqc.py` to `target_app/backend/pqc.py` and `pqc_login_client.py` to `scripts/`. In `target_app/backend/routes/auth.py` make these two changes:

```diff
@@ -52,7 +52,7 @@
 
 @bp.post("/login")
 def login():
-    data = request.get_json(silent=True) or {}
+    data = getattr(g, "pqc_payload", None) or request.get_json(silent=True) or {}
     username = str(data.get("username", ""))[:64].strip()
     password = data.get("password", "")
     ip = client_ip()
@@ -148,3 +148,27 @@
     db.session.commit()
     ctx_log("session_revoked", "User revoked a session", status_code=200, metadata={"session_id": session_id})
     return jsonify(ok=True)
+
+
+# ---------------------------------------------------------------- PQC login (ML-KEM-768 + ML-DSA-65 + AES-256-GCM)
+from .. import pqc as _pqc  # noqa: E402
+
+
+@bp.get("/pqc/key")
+def pqc_key():
+    """Public PQC key material: an ML-KEM-768 key signed with the server's ML-DSA-65 identity key."""
+    if not _pqc.enabled():
+        return jsonify(error="PQC login is disabled"), 404
+    return jsonify(_pqc.server().public_info())
+
+
+@bp.post("/pqc/login")
+def pqc_login():
+    """Login with credentials encrypted under ML-KEM-768. Runs the normal login() and signs the reply with ML-DSA-65."""
+    if not _pqc.enabled():
+        return jsonify(error="PQC login is disabled"), 404
+    return _pqc.handle_login(
+        request.get_json(silent=True) or {}, login,
+        lambda payload: setattr(g, "pqc_payload", payload),
+        lambda event, message, status, user, meta: ctx_log(event, message, status_code=status, user=user, metadata=meta),
+        lambda: getattr(g, "user", None))
```

To undo everything: `cp target_app/backend/routes/auth.py.bak_pqc target_app/backend/routes/auth.py` and delete `target_app/backend/pqc.py`.

## 9. Viva questions
**What is PQC and why use it?** Cryptography designed to resist quantum computers. Attackers can store today's traffic and decrypt it later, so sensitive data like logins should be protected now.
**What are ML-KEM and ML-DSA?** NIST standards FIPS 203 and 204. ML-KEM agrees a shared secret; ML-DSA makes digital signatures.
**Why both a key exchange and a signature?** Encryption alone does not prove who you are talking to. The signature proves the key and the reply come from the real server.
**Why AES-GCM as well?** ML-KEM only produces a shared secret. AES-256-GCM, keyed from it with HKDF, does the fast encryption and detects tampering.
**What does PQC not protect against?** Brute force, SQL injection, scans and stolen passwords. That is what the SOC detects.
**How does the SOC still work?** After decryption the normal login code runs, so all events are logged as usual, plus `pqc_login` events.
**What stops replays?** Each message carries a time and a random id; the server accepts it once, within 60 seconds.
**What is trust on first use?** The client saves the server's key fingerprint at first contact and refuses later if it changes.
**Is this how the real internet does it?** Real sites use hybrid post-quantum key exchange inside TLS. Ours demonstrates the same primitives at application level.
**What is the cost?** Larger keys and signatures (ML-KEM-768 public key 1,184 bytes, ML-DSA-65 signature 3,309 bytes) but operations take well under a millisecond on a normal machine.
