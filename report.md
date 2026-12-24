# CoinEx Wallet DApp Browser SSL Validation Bypass Enables MITM Transaction Signing

**Researcher:** Dani Al Fandi
**Program:** CoinEx Wallet Security Bounty Program
**Severity:** L2 (750–2,000 USDT)
**Date:** 2026-12-24

---

## Summary

The CoinEx Wallet Android app's built-in DApp browser (`Web3ViewClient`) allows users to bypass SSL certificate validation errors by presenting a confirmation dialog with an "Approve" button that calls `sslErrorHandler.proceed()`. Combined with `cleartextTrafficPermitted="true"` in the app's network security configuration, this enables a man-in-the-middle (MITM) attacker on the same network to serve a fraudulent DApp page that gains full access to the wallet's JavaScript signing bridge (`window.ethereum`), potentially leading to unauthorized transaction signing and fund theft.

## Affected Component

- **App:** CoinEx Wallet (com.viabtc.wallet)
- **Package:** Google Play, version 4.30.1 (build 2231)
- **File:** `com/viabtc/wallet/module/walletconnect/browser/browser/web3view/Web3ViewClient.java`
- **Config:** `res/xml/network_security_config.xml`

## Root Cause

### 1. SSL Error Bypass in DApp Browser

`Web3ViewClient.onReceivedSslError()` (line 76) presents an `AlertDialog` when an SSL certificate validation error occurs. The positive button ("Approve") calls `sslErrorHandler.proceed()`, allowing the WebView to load content from a server with an invalid/untrusted certificate:

```java
// Web3ViewClient.java:76-103
@Override
public void onReceivedSslError(WebView webView, final SslErrorHandler sslErrorHandler, SslError sslError) {
    try {
        if (this.context == null) {
            sslErrorHandler.cancel();
        }
        AlertDialog.Builder builder = new AlertDialog.Builder(this.context);
        builder.setMessage(this.context.getString(R.string.ssl_cert_invalid))
            .setPositiveButton(this.context.getString(R.string.dialog_approve),
                new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialogInterface, int i) {
                        sslErrorHandler.proceed();  // ← bypasses SSL validation
                        dialogInterface.dismiss();
                    }
                })
            .setNegativeButton(this.context.getString(R.string.action_cancel),
                new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialogInterface, int i) {
                        sslErrorHandler.cancel();
                        dialogInterface.dismiss();
                    }
                });
        AlertDialog create = builder.create();
        create.show();
    } catch (Exception e) {
        e.printStackTrace();
    }
}
```

### 2. Cleartext Traffic Permitted

The network security configuration allows cleartext (HTTP) traffic on all domains:

```xml
<!-- res/xml/network_security_config.xml -->
<network-security-config>
    <base-config cleartextTrafficPermitted="true">
        <trust-anchors>
            <certificates src="system" />
        </trust-anchors>
    </base-config>
</network-security-config>
```

This widens the attack surface: a MITM attacker can downgrade HTTPS connections to HTTP, or serve content directly over HTTP without triggering any SSL error at all.

### 3. JavaScript Signing Bridge Injection

The DApp browser automatically injects a JavaScript provider into every loaded page via `JsInjectorClient.assembleJs()`. This provider exposes `window.ethereum` with methods including:

- `eth_sendTransaction`
- `personal_sign`
- `eth_signTypedData_v4`
- `eth_requestAccounts`

When a user visits a MITM-served page (over invalid SSL that they approved, or over cleartext HTTP), the injected JavaScript bridge gives the attacker's page full access to request transaction signatures from the user's wallet.

## Attack Scenario

1. **Attacker** is on the same network as the victim (public WiFi, compromised router, ARP spoofing).
2. **Victim** opens the CoinEx Wallet DApp browser and navigates to any DApp.
3. **Attacker** intercepts the connection and serves a fraudulent page:
   - Over **cleartext HTTP**: no SSL warning is shown at all (due to `cleartextTrafficPermitted="true"`).
   - Over **HTTPS with invalid cert**: the victim sees an "SSL Certificate Invalid" dialog and clicks "Approve" (socially engineered or habituated to clicking through warnings).
4. The fraudulent page receives the `window.ethereum` provider injection.
5. The attacker's JavaScript calls `eth_sendTransaction` with a malicious transaction (e.g., transfer all tokens to attacker address).
6. The victim sees a transaction confirmation prompt in the wallet UI. If the attacker's page mimics a legitimate DApp, the victim may approve it.

## Impact

- **Unauthorized transaction signing**: MITM attacker can trick user into signing malicious transactions.
- **Fund theft**: Transactions can transfer tokens/NFTs to attacker-controlled addresses.
- **Credential leakage**: `personal_sign` can be used to extract signed messages for authentication bypass on third-party services.

## Comparison with Industry Standard

Major wallet apps (MetaMask, Trust Wallet, Rainbow) do **not** allow users to proceed past SSL errors in their DApp browsers. They either:
- Cancel the request automatically (`sslErrorHandler.cancel()`), or
- Show a non-bypassable error page.

Google's own security guidelines recommend **never** calling `sslErrorHandler.proceed()` in production apps.

## Proof of Concept

### PoC Setup

1. Set up a MITM proxy (e.g., mitmproxy) on the same network as the target device.
2. Install mitmproxy's CA certificate on the target device (or use an untrusted self-signed cert).
3. Open CoinEx Wallet → DApp browser → navigate to any HTTPS URL.
4. Observe the "SSL Certificate Invalid" dialog with an "Approve" button.
5. Click "Approve" — the page loads with the MITM proxy intercepting all traffic.

### PoC Code: MITM Injected Script

When the DApp browser loads a page through the MITM proxy, the following JavaScript is automatically executed by the wallet's `JsInjectorClient`:

```javascript
// Injected by CoinEx Wallet's JsInjectorClient (JSInitConfig.java)
const provider = new window.Trust({
    address: "<victim_address>",
    chainId: 1,
    rpcUrl: "https://wallet.coinex.com/ethrpc"
});
provider.isViaWallet = true;
window.ethereum = provider;
```

The MITM attacker can now call:

```javascript
// Request a malicious transaction
window.ethereum.request({
    method: 'eth_sendTransaction',
    params: [{
        from: '<victim_address>',
        to: '<attacker_address>',
        value: '0xde0b6b3a7640000'  // 1 ETH
    }]
});
```

This triggers the wallet's native transaction confirmation UI. A well-crafted fraudulent page can socially engineer the user into approving the transaction.

## Evidence

### APK Analysis

- **Decompiled from:** CoinEx_Wallet_4.30.1 (build 2231, downloaded from Google Play)
- **File:** `com/viabtc/wallet/module/walletconnect/browser/browser/web3view/Web3ViewClient.java`
- **Line:** 91 (`sslErrorHandler.proceed()`)
- **Config:** `res/xml/network_security_config.xml` (`cleartextTrafficPermitted="true"`)
- **JS injection:** `com/viabtc/wallet/module/walletconnect/browser/browser/web3view/JsInjectorClient.java:170` and `JSInitConfig.java:39`

### Contrast: BaseHybridActivity (clean)

The app's other WebView (`BaseHybridActivity`, used for non-DApp pages) does **not** override `onReceivedSslError`, meaning it uses the default behavior of canceling SSL errors. This confirms the DApp browser's behavior is an intentional but insecure design choice, not a global app policy.

## Suggested Fix

1. **Remove SSL bypass**: Replace `sslErrorHandler.proceed()` with `sslErrorHandler.cancel()` in `Web3ViewClient.onReceivedSslError()`. Show an error page instead of a bypassable dialog.

2. **Disable cleartext traffic**: Set `cleartextTrafficPermitted="false"` in `network_security_config.xml`. DApp browsers should only load HTTPS content.

3. **Pin certificates** for critical domains (API, RPC proxies) to prevent MITM even with compromised CAs.

## References

- [Google: Avoiding SSL errors in WebView](https://developer.android.com/privacy-and-security/security-tips#ssl)
- [OWASP Mobile Top 10: M3 - Insecure Communication](https://owasp.org/www-project-mobile-top-10/)
- CWE-295: Improper Certificate Validation
- CWE-319: Cleartext Transmission of Sensitive Information
