# SecurityX IPData v2

Modular IP intelligence pipeline for [securityx-guard](../securityx-guard),
the data backend of **Guard SecurityX - System Anti-VPN Global**.

v2 is a complete restructure: collectors, parsers, validators, normalizers,
classifiers, provenance registry, manifest generation, and publishers are
separate modules. The sync engine is orchestrated by `sync.mjs` with zero
external dependencies (Node.js 20+ only).

## Repository structure

```
securityx-ipdata/
├── .github/
│   └── workflows/
│       ├── sync.yml        # Daily sync + publish
│       └── validate.yml    # Independent validation
├── sources/                # Source definitions per category
│   ├── vpn/
│   │   ├── x4bnet/
│   │   ├── openproxydb/
│   │   ├── nordvpn/
│   │   ├── pia/
│   │   ├── mullvad/
│   │   └── protonvpn/
│   ├── proxy/
│   ├── tor/
│   ├── datacenter/
│   ├── hosting/
│   ├── residential/
│   ├── relay/
│   ├── cdn/
│   └── threat-intelligence/
├── src/
│   ├── collectors/         # Per-provider fetch logic
│   ├── parsers/            # Format-specific parsing
│   ├── validators/         # IPv4/IPv6/CIDR validation
│   ├── normalizers/        # Dedup, sort, comment stripping
│   ├── classifiers/        # Category assignment
│   ├── provenance/         # Source registry + status
│   ├── manifest/           # manifest.json generation
│   └── publishers/         # dist/ + legacy output
├── curated/                # Human-maintained lists
│   ├── vpn/
│   ├── proxy/
│   ├── datacenter/
│   ├── hosting/
│   └── asn/
├── history/                # Daily manifest snapshots
├── tests/                  # Unit + integration tests
├── dist/                   # Published output (IPv4/IPv6 per category)
├── sync.mjs                # Entry point / orchestrator
├── package.json
├── manifest.json           # Generated at sync time
└── README.md
```

## Categories

| Category | Description |
|----------|-------------|
| `vpn` | VPN exit nodes |
| `proxy` | Open proxies |
| `residential` | Residential proxies (evidence-gated) |
| `datacenter` | Datacenter IP ranges |
| `hosting` | Hosting providers |
| `tor` | Tor exit nodes |
| `relay` | Privacy relays (Apple iCloud Private Relay, etc.) |
| `cdn` | CDN edge networks |
| `threat-intelligence` | Malicious / suspicious IPs |

## Providers (v2)

| Source | Category | Format | License | Mandatory |
|--------|----------|--------|---------|-----------|
| X4BNet lists_vpn | VPN, Datacenter | TXT | MIT | Yes |
| NetworkCats OpenProxyDB | Proxy, VPN, Tor, Webhost, CDN | CSV | CC0-1.0 | Yes |
| NordVPN API | VPN | JSON | Public API | No |
| Private Internet Access | VPN | JSON | Public API | No |
| Mullvad API | VPN | JSON | Public API | No |
| ProtonVPN API | VPN | JSON | Public API | No |
| Tor bulk exit list | Tor | TXT | Public | Yes |
| Tor Onionoo | Tor | JSON | Public | No |

> **Note on ProtonVPN:** The public API endpoint (`https://api.protonvpn.ch/vpn/logicals`) returned HTTP 400 during the v2 sync and appears to have changed or require authentication. ProtonVPN is registered as an optional source and is skipped gracefully when unavailable. ProtonVPN IP ranges are still covered via X4BNet lists_vpn (which folds in ProtonVPN). A new endpoint will be added when available.

## Output

Sync writes to `dist/` with separate IPv4/IPv6 files per category:

```
dist/vpn/ipv4.txt
dist/vpn/ipv6.txt
dist/proxy/ipv4.txt
dist/proxy/ipv6.txt
dist/tor/ipv4.txt
dist/tor/ipv6.txt
dist/datacenter/ipv4.txt
dist/datacenter/ipv6.txt
dist/hosting/ipv4.txt
dist/hosting/ipv6.txt
dist/residential/ipv4.txt
dist/residential/ipv6.txt
dist/relay/ipv4.txt
dist/relay/ipv6.txt
dist/cdn/ipv4.txt
dist/cdn/ipv6.txt
dist/threat-intelligence/malicious-ipv4.txt
dist/threat-intelligence/malicious-ipv6.txt
```

A `manifest.json` is generated with version, timestamps, per-category and
per-source counts, SHA-256 checksums, licenses, and attributions.

## Backward compatibility with Guard SecurityX

Guard SecurityX consumes flat TXT files from GitHub releases. v2 preserves
compatibility by also publishing legacy flat names at repo root level:

| Legacy file | Source category |
|-------------|-----------------|
| `vpn-ipv4.txt`, `vpn-ipv6.txt` | `vpn` |
| `datacenter-ipv4.txt`, `datacenter-ipv6.txt` | `datacenter` |
| `proxy-ipv4.txt`, `proxy-ipv6.txt` | `proxy` |
| `tor-ipv4.txt`, `tor-ipv6.txt` | `tor` |
| `webhost-ipv4.txt`, `webhost-ipv6.txt` | `hosting` |
| `cdn-ipv4.txt`, `cdn-ipv6.txt` | `cdn` |

Stable URL (always newest successful release):

```
https://github.com/ub01root/securityx-ipdata/releases/latest/download/vpn-ipv4.txt
```

Pinned to an exact run:

```
https://github.com/ub01root/securityx-ipdata/releases/download/data-2026.12.05/vpn-ipv4.txt
```

## Running locally

```bash
# Install nothing: zero dependencies
node sync.mjs              # writes to ./dist
node sync.mjs --out=dist   # explicit output dir
npm test                   # run unit tests
npm run validate           # tests + build validation
```

## Guardians

- Accuracy > quantity of IPs
- Integrity > publication speed
- Verified sources > invented sources
- Compatibility > unnecessary changes
- Maintainability > unnecessary complexity

## License

MIT. See individual source attributions in `manifest.json`.
