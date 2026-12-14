# sbypass — design

## Intent
SDPI only unblocks Discord. sbypass is a separate app, forked from SDPI (C++ WinDivert engine + Tauri UI),
that unblocks more targets. First need: Roblox, because the user develops Roblox games and could not even
download the client (ISP block). The user also wants other blocked websites to open in the browser.

## Findings (2026-12-15)
- Türk Telekom DNS returns `195.175.254.2` (block page) for roblox.com, www.roblox.com, apis.roblox.com;
  1.1.1.1 returns real `128.116.x.x`. `setup.rbxcdn.com` is not DNS-blocked.
- SNI block too: TLS to `128.116.21.3` with SNI `www.roblox.com` → "Connection was reset"; same IP with
  SNI `apis.roblox.com` → HTTP 404. No IP block. So DNS + SNI, which the SDPI engine already defeats.
- AAAA poisoning: system resolver returns `2a01:358:4014:a00::3` (ISP block page, IPv6) for www.roblox.com;
  Roblox has no real AAAA. The engine's DNS fix logged the AAAA query as "answered" but Windows still
  ended up with the poisoned AAAA, so Chrome connected to the block page ("privacy error").
  Workaround in the spike: Chrome Secure DNS = Cloudflare.
- Without `--ipc` the engine defaults to a 60 s run (`main.cpp:356`); irrelevant for the app, only for
  manual runs (`--duration`).

## Spike result (branch `spike/roblox`, 02bc51f)
Spike targeted browsers (chrome, msedge, firefox, brave, opera) and Roblox exes by file name, no signature
check, and added Roblox domains to the DNS fix list.
- www.roblox.com, /download, setup.rbxcdn.com → HTTP 200 from a target process; non-target curl → reset.
- User: Chrome opened roblox.com and other blocked sites; Roblox Studio downloaded and installed.
- Not tested: playing / Play in Studio (game-server UDP traffic).

## Decisions (user)
- Separate app `sbypass`, private repo github.com/SametDrs/sbypass. Built-in profiles (option A), structure
  ready for user-defined lists later (option B, not in v1).
- Browsers: apply the bypass to **all** browser HTTPS traffic, not just target domains.
- No VPS, no tunnel; local DPI bypass only.

## Goals (v1)
- Profiles: **Discord** (as in SDPI: process names + "Discord Inc." signer + Discord domains),
  **Roblox** (Player, Studio, launchers/installers; Roblox domains), **Browsers** (all traffic).
  Each profile can be turned on/off in the UI.
- DNS fix covers the domains of enabled profiles; for browsers, DNS fix must also cover every name the
  browser needs, i.e. DNS fix works for all queries or at least for a blocklist-agnostic poison check
  (builder decides; see open points).
- Fix AAAA leak: for profile domains, the poisoned AAAA must never reach the client (answer empty AAAA /
  NODATA reliably, on both IPv4 and IPv6 DNS paths).
- Roblox processes matched by file name + "Roblox Corporation" signer (browsers by file name + their
  vendors' signers), replacing the spike's unsigned name match.
- UI: profile toggles; the rest of SDPI's UI stays. Rename branding to sbypass (name is provisional).
- Coexistence with SDPI: both engines share a single-instance lock name today, so the second one fails.
  sbypass must use its own names (mutex, pipe, service/task, ProgramData folder) and warn in the UI when
  SDPI's engine is running (two WinDivert engines on the same traffic are not supported).

## Non-goals
- User-editable app/domain lists (later).
- Tunnel/VPN, any traffic leaving through third-party servers other than DoH resolvers.

## Anti-goals
- Breaking Discord: the Discord profile must behave exactly as SDPI does today.
- Leaking names of non-target DNS queries to logs (SDPI only counts them; keep that privacy rule).

## Approaches
- A (chosen): built-in profiles, data-driven table so B can be added later.
- B: user-editable lists in UI — deferred.
- Fresh rewrite — rejected; SDPI engine works.
- Browser handling: domain-only (bypass only Roblox domains in the browser) vs all browser traffic —
  user chose all browser traffic.

## Open points for the builder
- Whether the DNS fix for browsers covers all queries (DoH for everything) or only poisoned answers
  (detect `195.175.254.2` / `2a01:358:4014:a00::3`-style block IPs and re-resolve). Prefer the latter for
  privacy and latency if reliable; builder's call with a stated reason.
- Game-server UDP (Roblox) behaviour unknown; add observation/logging, no special handling in v1.
