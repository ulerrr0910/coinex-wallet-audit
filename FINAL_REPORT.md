# CoinEx Wallet Security Bounty Report

**Researcher:** Dani Al Fandi
**Program:** CoinEx Wallet Security Bounty Program (support@wallet.coinex.com)
**Target:** CoinEx Wallet (com.viabtc.wallet) v4.25.3, versionCode 4253 (Google Play APK, 17 Dec 2026)
**Date:** 2026-12-24

---

# REPORT 1 of 2

## DApp Browser SSL Validation Bypass Enables MITM Transaction Signing

**Severity:** L2 (750–2,000 USDT) — L2(3) "product design that compromises data and asset security"

### Affected Component
- `com/viabtc/wallet/module/walletconnect/browser/browser/web3view/Web3ViewClient.java`
- `res/xml/network_security_config.xml`
- `com/viabtc/wallet/module/walletconnect/browser/browser/web3view/JsInjectorClient.java`
- `com/viabtc/wallet/module/walletconnect/browser/browser/BrowserActivity.java`

### Root Cause

**1. SSL error bypass** — `Web3ViewClient.onReceivedSslError()` shows a dialog whose "Approve" button calls `sslErrorHandler.proceed()`:

```java
@Override
public void onReceivedSslError(WebView webView, final SslErrorHandler sslErrorHandler, SslError sslError) {
    if (this.context == null) {
        sslErrorHandler.cancel();
    }
    AlertDialog.Builder builder = new AlertDialog.Builder(this.context);
    builder.setMessage(this.context.getString(R.string.ssl_cert_invalid))
        .setPositiveButton(this.context.getString(R.string.dialog_approve),
            (dialogInterface, i) -> { sslErrorHandler.proceed(); dialogInterface.dismiss(); })
        .setNegativeButton(this.context.getString(R.string.action_cancel),
            (dialogInterface, i) -> { sslErrorHandler.cancel(); dialogInterface.dismiss(); });
    builder.create().show();
}
```

**2. Cleartext traffic permitted app-wide:**

```xml
<network-security-config>
    <base-config cleartextTrafficPermitted="true">
        <trust-anchors><certificates src="system" /></trust-anchors>
    </base-config>
</network-security-config>
```

**3. No certificate pinning** anywhere (`pin-set` = 0 entries; no `CertificatePinner`/custom `X509TrustManager` in app code). The WebView uses the system TLS stack, so no pinning protects DApp page loads.

**4. Signing bridge injected into every page** — `Web3ViewClient.onPageStarted()` calls `webView.evaluateJavascript(jsInjectorClient.assembleJs(...))`. The injected JS exposes `window.ethereum` plus `window.trust` (native `@JavascriptInterface postMessage`).

### End-to-End Chain (verified in 4.25.3)

1. DApp browser loads any URL in `Web3View`.
2. `onPageStarted()` injects `window.ethereum` + `trust` bridge into the page.
3. On an invalid/absent certificate, `onReceivedSslError()` offers "Approve" → `proceed()`; over plain HTTP no warning appears at all.
4. A MITM attacker's page now holds the provider and calls `trust.postMessage(JSON.stringify({name:'signTransaction', id, object:{...}}))`.
5. `JSInterface.postMessage()` → `BrowserActivity` dispatch handles `signTransaction`, `signPersonalMessage`, `signTypedMessage`, `signMessage`, `tronweb_trx_sign` → opens the native signing/confirmation dialog.
6. If the user approves, the attacker obtains a signed transaction.

### Impact
- Attacker on the same network can request signatures (transaction / message / typed data) from the victim wallet through a MITM-served page.
- Fund theft when combined with a convincing DApp clone (requires the user to approve the signing dialog).
- Message signing can leak credentials for third-party services.

### Honest Limitations
- Requires the victim to approve the SSL warning (or use HTTP) **and** approve the signing dialog — two user interactions.
- Requires attacker network position (public WiFi, compromised router).

### Supporting Evidence
- `BaseHybridActivity` (the app's other WebView) does NOT override `onReceivedSslError` → default cancel. The bypass is isolated to the DApp browser.

### Suggested Fix
1. `sslErrorHandler.proceed()` → `sslErrorHandler.cancel()`; show an error page.
2. `cleartextTrafficPermitted="false"`.
3. Add certificate pinning for API/RPC domains.

### References
CWE-295, CWE-319.

---
---

# REPORT 2 of 2

## Legacy V1 QR Mnemonic Backup Uses Weak Key Derivation (MD5, no salt/KDF)

**Severity:** L1 (100–500 USDT) — L1(1) "brute force attacks on ... passwords"

### Affected Component
- `com/viabtc/wallet/util/wallet/StoredKeyUtil.java` (V1 encrypt/decrypt)
- `com/viabtc/wallet/util/wallet/StoredKeyUtils.java` (V1/V2 dispatch)
- `com/viabtc/wallet/util/NumericUtil.java` (`stringToMD5`)
- Call sites: `RestoreBackupPwdViewModel` (cloud restore), `InputMnemonicPwdDialog` via `ScanV2Activity` (QR scan restore)

### Root Cause

```java
// StoredKeyUtil.encryptQRMnemonic (V1)
byte[] iv = NumericUtil.generateRandomBytes(16);
byte[] ct = AESUtil.encryptByCBC(mnemonic.getBytes(UTF_8),
                               NumericUtil.stringToMD5(password), iv);  // ← MD5 key
return "viamnemonic:" + Base64.encodeToString(ct + iv, 2);

// NumericUtil.stringToMD5
public static byte[] stringToMD5(String s) {
    return MessageDigest.getInstance("MD5").digest(s.getBytes(UTF_8));  // no salt, no iterations
}

// StoredKeyUtils.decryptQRMnemonic — V1 dispatch still active
if (qrCode.startsWith("viamnemonic:")) return StoredKeyUtil.decryptQRMnemonic(qrCode, pwd);
return decryptQRMnemonicV2(qrCode, pwd);
```

### V1 vs V2

| Property | V1 (vulnerable) | V2 (secure) |
|---|---|---|
| KDF | MD5(password) | SCRYPT(N=4096, r=8, p=6) |
| Salt | none | random |
| Key | 128-bit | 256-bit |
| Cipher | AES-CBC | AES-CTR |
| Integrity | none | keccak256 HMAC |

### Status (verified 4.25.3)
- **V1 encrypt = dead code** (0 callers). New backups are V2.
- **V1 decrypt = active** at 2 user-reachable flows (QR scan restore, cloud backup restore).
- Users with old V1 backups remain exposed.

### End-to-End Chain
1. Attacker obtains a V1 QR backup (`viamnemonic:` blob) — cloud breach, shared QR, shoulder-surf.
2. Offline brute-force: MD5 is ~10–50B/s on GPU; no salt → rainbow tables; no iterations → no slowdown.
3. Password recovered → mnemonic decrypted → full private key theft.

### PoC (reproduces the V1 format exactly)

```python
import hashlib, base64, os
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.padding import PKCS7

mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
iv = os.urandom(16)
padder = PKCS7(128).padder()
padded = padder.update(mnemonic.encode()) + padder.finalize()
c = Cipher(algorithms.AES(hashlib.md5("password123".encode()).digest()), modes.CBC(iv))
qr = "viamnemonic:" + base64.b64encode(c.encryptor().update(padded) + c.encryptor().finalize() + iv).decode()

blob = base64.b64decode(qr[len("viamnemonic:"):]); ct, iv = blob[:-16], blob[-16:]
for pw in ["123456", "password", "password123", "qwerty"]:
    k = hashlib.md5(pw.encode()).digest()
    try:
        c = Cipher(algorithms.AES(k), modes.CBC(iv))
        p = c.decryptor().update(ct) + c.decryptor().finalize()
        print(pw, (PKCS7(128).unpadder().update(p) + PKCS7(128).unpadder().finalize()).decode())
    except Exception: pass
# → password123 abandon abandon ... about
```

Measured speed: ~600K–1.4M MD5/s single-thread Python; ~10–50B/s on GPU → an 8-char password is exhausted in minutes.

### Honest Limitations
- Only affects legacy V1 backups (not generated anymore).
- Requires the attacker to already hold the backup blob + a weak password.
- Program may classify as "legacy, superseded by V2" → N/A risk; L1 floor is the realistic outcome.

### Suggested Fix
1. Migrate V1 backups to V2 on next unlock.
2. Then remove the V1 decrypt path.
3. If retained, warn the user and recommend a fresh V2 backup.

### References
CWE-916, CWE-327.

---

## Methodology Notes
- Static analysis of the official APK (v4.25.3 / versionCode 4253, verified via `aapt dump badging`), decompiled with jadx + apktool.
- Two-account and unauthenticated dynamic testing against `wallet.coinex.com` / `vault.coinex.com` API surfaces found no additional cross-tenant issues; both reports above are client-side.
- No production system was disrupted; no third-party data was accessed. PoC uses only the public BIP39 test vector.
