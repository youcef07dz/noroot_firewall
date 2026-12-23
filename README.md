# NetShield

**Simple, rootless Android firewall** powered by Android’s local `VpnService` API. Block or allow apps, domains, IPs, and CIDR ranges with private on-device logs—no root required.

---

## Download

- **Android APK (`arm64-v8a`):** Go to the **Releases** tab of this repository and download the latest `NetShield-*-arm64-v8a.apk` (with `.sha256` checksum included).
- **Web Download Page:** Enable **GitHub Pages** (`main` branch, root `/`) to serve [`index.html`](index.html), which automatically links directly to the latest release APK.

> **Requirements:** Android 8.0+ (API 26+) on a 64-bit ARM (`arm64-v8a`) device.

---

## What It Does

- **Per-App Control** — Toggle internet access per installed app, switch between **Allow by default** and **Block by default**, and jump straight to system App Info.
- **IP, CIDR & Domain Rules** — Create, edit, enable, disable, reorder, and delete rules for exact IPs, IPv4/IPv6 CIDR subnets, exact domains, wildcards (`*.example.com`), and suffix rules (`.example.com`).
- **Private Local Logs** — View, search, and filter decisions by app, action, domain, IP, and time range. Stored locally in Room with automatic age and size rotation.
- **Built-in Rule Tester** — Simulate any packet against your ruleset before toggling the firewall on.
- **Live Auto-Reload** — Changes to your default policy or allowed/blocked apps automatically rebuild the local VPN routing plan.

---

## Quick Start

1. Download and install the latest `NetShield-*-arm64-v8a.apk` from **Releases**.
2. Open **NetShield** and tap **Start Local Firewall**.
3. Accept Android’s one-time VPN permission prompt.
4. Use the **Apps** tab to allow or block specific apps, or **Rules** to add IP, CIDR, and domain rules.

---

## Good to Know (No-Root Limits)

- **One active VPN:** Android permits only one `VpnService` at a time; starting another VPN stops NetShield.
- **Fast allowed apps:** In allowlist (`Block by default`) and blocklist (`Allow by default`) modes, allowed apps bypass the TUN at the kernel level so HTTPS, video streaming, and QUIC/HTTP3 run at full speed. Only blocked traffic enters the sinkhole (receiving fast DNS `REFUSED` or TCP `RST+ACK`) and appears in TUN logs.
- **Split-DNS mode:** When set to `Allow by default` with zero blocked apps, NetShield routes only DNS (`10.88.0.2/32`) through the TUN for domain blocking and logging while keeping TCP/QUIC native.
- **Encrypted DNS (DoH/DoT):** Hides domain names from UDP/53 inspection, though per-app, IP, and CIDR rules still apply.
- **API 26–28 app attribution:** `ConnectivityManager.getConnectionOwnerUid()` requires Android 10 (API 29+). Older versions log packet owners as `Unknown (API < 29)`.

---

## Release Workflow (`arm64-v8a`)

Trigger a release manually from **Actions → Release APK (arm64-v8a) → Run workflow**:

1. Enter a `tag_name` (for example `v1.0.0`).
2. The workflow runs tests on **JDK 21**, builds `NetShield-<tag>-arm64-v8a.apk` + `.sha256`, uploads workflow artifacts, and publishes a GitHub Release.
3. Optional signing secrets (**Settings → Secrets and variables → Actions**):
   - `KEYSTORE_BASE64` — base64-encoded `.jks` keystore containing alias `upload`
   - `STORE_PASSWORD` — keystore password
   - `KEY_PASSWORD` — key password
   - *If all three are unset, CI generates a temporary upload keystore automatically so builds still succeed.*

---

## Build & Test Locally

```bash
# Build debug APK
./gradlew :app:assembleDebug

# Build arm64-v8a release APK
./gradlew :app:assembleRelease -PabiFilters=arm64-v8a

# Run unit + Robolectric tests (requires JDK 21)
./gradlew :app:testDebugUnitTest
```

## Project Layout

```
app/src/main/java/com/example/
├── engine/   # Pure Kotlin: IP/CIDR, domain matcher, DNS/TCP parser, RuleEngine, TunnelRoutingPlanner
├── data/     # Room DB, preferences, async rotating ConnectionLogger, InstalledAppsProvider
├── vpn/      # FirewallVpnService, UidResolver, VpnStateHolder
└── ui/       # Jetpack Compose Material 3 screens, sheets, theme, FirewallViewModel
```
