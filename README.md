# NetShield — Rootless Android Firewall

NetShield is a Kotlin + Jetpack Compose Android firewall that filters network traffic **without root, Magisk, or privileged APIs** by establishing a local `VpnService` TUN interface.

## Architecture Overview

The rule engine and logging layer are cleanly separated from Compose UI and Android services so each component can be tested independently:

```
app/src/main/java/com/example/
├── engine/                          # Pure Kotlin — zero Android/UI/Room dependencies
│   ├── FirewallModels.kt            # Rule, PacketContext, MatchDecision, DefaultPolicy
│   ├── IpCidrMatcher.kt             # IPv4/IPv6 parser, IPv4-mapped unwrap & CIDR matching
│   ├── DomainMatcher.kt             # Exact, wildcard (*.sub), and suffix (.domain) matching
│   ├── DnsDomainCache.kt            # Bounded thread-safe LRU IP -> domain cache with TTL
│   ├── DnsPacketParser.kt           # IPv4/IPv6 header + DNS query/answer parser & REFUSED builder
│   └── RuleEngine.kt                # Atomic hot-reloadable first-match-wins evaluator
├── data/
│   ├── db/
│   │   ├── Entities.kt              # Room entities: firewall_rules, connection_logs
│   │   ├── Daos.kt                  # Reactive Flows, transactional reordering, log pruning
│   │   └── FirewallDatabase.kt      # Room singleton database
│   ├── prefs/FirewallPreferences.kt # SharedPreferences-backed reactive settings StateFlow
│   ├── logging/ConnectionLogger.kt  # Non-blocking Channel batch writer + age/cap rotation
│   ├── apps/InstalledAppsProvider.kt# PackageManager app query & UID/label cache
│   └── repository/FirewallRepository.kt
├── vpn/
│   ├── VpnStateHolder.kt            # Live tunnel state & session counters
│   ├── UidResolver.kt               # API 29+ getConnectionOwnerUid() with API <29 fallback
│   └── FirewallVpnService.kt        # Local TUN service, DNS blocking, UDP forwarding
├── ui/
│   ├── theme/                       # Obsidian/slate dark & crisp light Material 3 theme
│   ├── components/CommonComponents.kt
│   ├── screens/                     # StatusScreen, AppsScreen, RulesScreen, LogsScreen
│   ├── sheets/                      # RuleEditor, RuleTester, Settings, LogDetail, Limits
│   └── FirewallViewModel.kt
├── NetShieldApp.kt                  # Application owning singleton FirewallRepository
└── MainActivity.kt                  # Edge-to-edge host, VPN consent, adaptive NavigationBar/Rail
```

## Key Features

- **Per-app firewall rules**: Block or allow any installed app from the Apps tab (stored as unified `APP` rules in Room so app rules participate in priority ordering).
- **IP, CIDR, and domain rules**:
  - Exact IPv4/IPv6 (`1.1.1.1`, `2001:db8::1`) and IPv4-mapped IPv6 normalization (`::ffff:a.b.c.d`).
  - CIDR ranges (`192.168.0.0/16`, `10.20.30.0/25`, `2001:db8::/32`).
  - Exact domains (`example.com`), subdomain wildcards (`*.example.com`), and apex+subdomain suffixes (`.example.com`).
  - Optional app package scope, port filter, and protocol (`TCP`, `UDP`, `DNS`, `ANY`).
- **Rule management**: Create, edit, enable/disable, reorder (strict top-to-bottom precedence), delete with Undo, and configure default fallback (`Allow by default` or `Block by default`).
- **Interactive Rule Tester**: Evaluate simulated packets against your live Room ruleset and optionally log the decision before enabling the tunnel.
- **Bounded connection logging**: Non-blocking buffered batch logger writing to Room with automatic age-based expiry (1–90 days) and row-count capping (200–25,000 entries).
- **Log viewer**: Search + filter by action (`ALLOW`/`BLOCK`), app package, domain substring, IP substring, and time range (`15m`, `1h`, `24h`, `7d`). Tap any entry for full metadata and 1-tap Block IP / Block Domain / Block App.
- **System App Info shortcut**: Each app row launches `Settings.ACTION_APPLICATION_DETAILS_SETTINGS` with `Uri.fromParts("package", pkg, null)`.

## Manifest Entries & Permissions

- `INTERNET`, `ACCESS_NETWORK_STATE` — needed so `protect()`ed sockets can forward allowed traffic.
- `FOREGROUND_SERVICE`, `FOREGROUND_SERVICE_SPECIAL_USE` — keeps the local VPN tunnel alive on Android 14+ (API 34+) with `PROPERTY_SPECIAL_USE_FGS_SUBTYPE`.
- `POST_NOTIFICATIONS` — requested at runtime on Android 13+ (API 33+) for the persistent tunnel notification.
- `BIND_VPN_SERVICE` (on `<service>`) — ensures only the Android system can bind to `FirewallVpnService`.
- `<queries>` + `QUERY_ALL_PACKAGES` — required to enumerate installed apps (including background packages holding `INTERNET`) for device-wide firewall control. Note: Play Store distribution requires submitting a `QUERY_ALL_PACKAGES` security/firewall declaration.

## Rootless `VpnService` Limitations

1. **First-start VPN consent**: Android requires calling `VpnService.prepare(context)` and having the user accept the system consent dialog once.
2. **Single active VPN**: Android allows only one active `VpnService` at a time. Starting another VPN triggers `onRevoke()` and stops NetShield.
3. **Tunnel visibility boundary**: Only traffic routed through the local TUN (`10.88.0.1/32`, optional `fd88::1/128`) can be inspected. Disallowed apps (including NetShield itself), tethered clients, or separate work profiles outside the VPN bypass inspection.
4. **Encrypted DNS (DoH / DoT)**: DNS-over-HTTPS (port 443) and DNS-over-TLS (port 853) hide hostnames from UDP/53 inspection. App, IP, and CIDR rules still apply.
5. **IPv6**: Default route `::/0` capture can be toggled in Settings. Common extension headers are skipped, while fragmented IPv6 DNS packets are not reassembled in pure Kotlin.
6. **API 26–28 UID attribution**: `ConnectivityManager.getConnectionOwnerUid()` was introduced in Android 10 (API 29). Older API levels lack a non-root per-packet UID lookup API, so packets log as `Unknown (API < 29)`.
7. **Userspace TCP forwarding**: Allowed DNS queries and IPv4 UDP datagrams are forwarded over `protect()`ed sockets (and blocked DNS queries receive an immediate synthesized `REFUSED` reply). Full arbitrary bidirectional TCP relaying inside a TUN without root requires integrating a native userspace TCP/IP stack (such as `lwIP` or `tun2socks`); in this pure-Kotlin implementation TCP packets are evaluated and logged, and blocked packets are dropped.

## GitHub Release Workflow (`arm64-v8a`)

A manual workflow is available at `.github/workflows/release-apk.yml` (**Actions → Release APK (arm64-v8a) → Run workflow**).

If you want upgrade-compatible signing across releases, add these repository secrets under **Settings → Secrets and variables → Actions**:

- `KEYSTORE_BASE64` — base64-encoded release keystore (`.jks`) containing the `upload` key alias
- `STORE_PASSWORD` — keystore password
- `KEY_PASSWORD` — upload key password

If all three secrets are unset, the workflow automatically generates a temporary ephemeral `upload` keystore (with a random masked password) so you can build and publish an installable APK right away.

The workflow runs `:app:testDebugUnitTest`, builds `:app:assembleRelease -PabiFilters=arm64-v8a`, uploads the APK + `.sha256` checksum as workflow artifacts, and publishes a GitHub Release for the entered `tag_name`.

## Build & Test Instructions

```bash
# Build debug APK
./gradlew :app:assembleDebug

# Run pure JVM unit tests + Robolectric Room persistence tests
./gradlew :app:testDebugUnitTest
```

### Test Suites

- `IpCidrMatcherTest` — IPv4/IPv6 exact, compressed `::`, CIDR boundaries, IPv4-mapped IPv6, validation.
- `DomainMatcherTest` — case-insensitive exact, `*.` subdomain wildcard, `.` suffix match, negative tests, validation.
- `RuleEnginePrecedenceTest` — priority ordering, reordering, disabled rules, scoped rules, DNS cache lookup.
- `DnsPacketParserTest` — UDP/53 DNS query parsing, `REFUSED` reply synthesis, A-record extraction.
- `FirewallDatabaseRobolectricTest` — Room CRUD, transactional rule reordering, multi-facet log filtering, and age/cap log rotation.
