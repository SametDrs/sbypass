# sbypass — design (short)

## Intent
SDPI only unblocks Discord. sbypass is a separate app, forked from SDPI (C++ WinDivert engine + Tauri UI),
that unblocks arbitrary targets defined as profiles. First target: Roblox, because the user wants to develop
Roblox games and cannot even download the client (ISP block).

## Findings (2026-12-15)
- Turk Telekom DNS returns `195.175.254.2` (block page) for roblox.com, www.roblox.com, apis.roblox.com;
  1.1.1.1 returns real `128.116.x.x`. So the block is at least DNS-level.
- `setup.rbxcdn.com` is not DNS-blocked.
- SNI-level / IP-level blocking not yet tested (the spike will show it).

## Goals
- Built-in profiles; v1: Roblox (Player, Studio, and Roblox domains in the browser).
- Profile = process names + optional signer + domain list. Process match for apps, domain (SNI/DNS) match
  for browsers, since browsers are shared processes.
- Profile structure ready for user-defined profiles later (option B), not built in v1.

## Non-goals
- No VPS, no tunnel; local DPI bypass only.
- No user-editable target list in v1.

## Known risks
- Roblox game-server traffic is UDP; if it is IP-blocked, local bypass cannot fix it.
- SDPI and sbypass both use WinDivert; running both at once may conflict. v1 must at least warn.

## Approaches
- A (chosen): built-in profiles, structure ready for custom lists.
- B: user-editable app/domain lists in UI — deferred.
- Fresh rewrite — rejected; SDPI engine already works.

## Next step
Throwaway spike: engine forced to "all processes + Roblox domains" (DNS fix + TLS desync), user tests
opening roblox.com and downloading Studio. Result decides the real design.
