# Local Cube callback routing

The ESF development stack uses CubeSandbox 0.8.0. Route-aware egress lets
CubeVS use the host routing table for local destinations. Set
`cube_router_enable = true` in Cubelet's network plugin configuration after
preserving a backup and confirming there are no active sandboxes. Restart
only Cubelet and confirm create/execute/destroy smoke before accepting the
change. Restore the backup and restart Cubelet if connectivity regresses.

Host-local callbacks use a separate path from public egress: on the validated
deployment, packet headers showed `cube-dev` ingress with allocated VM source
addresses in `172.31.64.0/18`. The callback fixture also needs a host firewall
permission. The tested rule is limited to that interface and source range,
destination host `192.168.0.16`, and TCP port `18080`:

```sh
sudo ufw allow in on cube-dev from 172.31.64.0/18 to 192.168.0.16 port 18080 proto tcp comment 'ESF Cube callback'
```

This is a development fixture permission, requiring the operator's explicit
firewall authorization. It does not permit other host ports or replace Cube's
per-sandbox destination allowlist. Preserve UFW rule backups before applying
it; remove it with the corresponding `ufw delete allow ...` command if the
callback fixture is no longer required. The recorded validation used a
temporary rule; persistence remained pending approval at delivery time.

Load the local `.env` values before running smoke or network probes. The probe
also needs `CUBE_PROBE_HOST_IP=192.168.0.16`. CubeAPI v1's create decoder reads
only the snake_case `allow_internet_access` field, while the 0.8.0 Go SDK sends
the camelCase spelling, so ESF adds the snake_case alias to every denied
create. Do not remove that alias without a live denial test: the field is
otherwise dropped and the sandbox keeps public egress.

Require all three probe scenarios to pass: host access blocked without an
allowlist, allowed with an explicit host entry, and still allowed with public
internet denied while direct public HTTPS is blocked. The public check
resolves on the driver and retains TLS verification; blocked sandbox DNS is
not accepted as evidence of internet denial. After each run, verify no leaked
sandboxes. See the [0.6.1 upgrade record](../release/qualification/component-upgrade-2026-10-06.md)
for exact local artifacts, test results and qualification boundaries.

## CubeEgress marks on a host with Calico or Tailscale

Cube 0.8.0 selects HTTP and HTTPS interception using packet marks. Its default
marks `0xCE010000` and `0xCE020000`, masked by `0xFFFF0000`, overlap the
`0x000F0000` bits that Calico clears in its raw PREROUTING chain. Both defaults
become `0xCE000000`, so the TPROXY rules no longer match. A running proxy and
healthy admin endpoint alone do not establish working credential injection.

Cube supports an operator-owned `/etc/cubeegress/l7-marks.conf`. On this local
deployment, reserve the top byte for Cube and leave Calico's `0x000F0000` and
Tailscale's `0x00FF0000` bits available:

```sh
CUBE_L7_MARK_HTTP=0xCE000000
CUBE_L7_MARK_HTTPS=0xCF000000
CUBE_L7_MARK_MASK=0xFF000000
```

Confirm the chosen bits are free on the actual host before applying them.
With no active VMs, stop Cube's egress network unit **before** replacing the
configuration so its teardown reads the old marks. Preserve the previous
configuration, restart Cubelet to reload the eBPF programs, and start the
egress network and proxy units. Check matching `ip rule` selectors, distinct
HTTP/HTTPS TPROXY counters, an allowed provider request, and denied paths.
Keep the previous configuration until those checks pass. Change only Cube's
configuration; retain the existing Calico and Tailscale rules.

## Reinstalling the scoped wrapper after a Cube upgrade

The one-click installer rewrites `/etc/cubeegress/l7-marks.conf` from the
merged `.one-click.env` and does not preserve an operator wrapper under
`scripts/cube-egress/`. Use
[the configure script](../deploy/cube/cube-egress-configure.sh) instead of
editing the host by hand:

```sh
make cube-egress-check                      # read-only; safe as any user
sudo ./deploy/cube/cube-egress-configure.sh --apply
```

The script installs the wrapper at the stable path
`/usr/local/lib/esf/cube-egress-net-init.sh` (outside the prefix the upgrade
replaces), writes the marks, and persists `CUBE_EGRESS_NET_INIT` plus the
three `CUBE_L7_MARK_*` keys in `.one-click.env` so the next upgrade merges them
instead of the defaults. It refuses to run without an explicit `--apply`, warns
when marks overlap Calico's or Tailscale's bits, and fails if the scoped
`iif cube-dev` rules do not match the configured marks. CubeSandbox 0.8.0
renamed the shipped init script to `cube-egress-iptables-init.sh`; the wrapper
accepts either name. `factory doctor` runs the same verification read-only and
fails a broken host before a run starts.

## Scope policy routing to Cube's ingress interface

A host with `net.ipv4.conf.all.src_valid_mark=1` includes packet marks in
[reverse-path validation](https://docs.kernel.org/networking/ip-sysctl.html#ip-variables).
An unscoped Cube mark rule can send that validation
through Cube's `local default dev lo` table, preventing the intercepted TCP
connection from completing even when TPROXY counters increase. Keep the host's
VPN and reverse-path settings and restrict Cube's two table-100 rules with
`iif cube-dev`. The incoming proxy flow still matches; reverse lookups and
unrelated host traffic retain their normal routes.

The optional [network-init wrapper](../deploy/cube/cube-egress-net-init-scoped.sh)
uses Cube's supported `CUBE_EGRESS_NET_INIT` override. Install it as a root-owned
executable in the operator's Cube scripts directory and point that variable in
Cube's private `.one-click.env` at its absolute path. It wraps the shipped
`cube-proxy-iptables-init.sh`, keeps Cube's configured marks, and adds the
ingress constraint to only Cube's reserved routing rules. Its `down` path also
removes those scoped rules. Quiesce VMs and back up the environment before
activation. Requalify after changing the Cube version, marks or host routing.

The local qualification exercised two activation cycles, confirmed all other
routing rules were unchanged, and then obtained authenticated HTTP 200
responses through Chat Completions, Anthropic Messages and Responses for
`deepseek-v4.1-flash`. Both actual native CLIs produced verified patches.
See the [retained qualification](../release/qualification/live-upgrade-2026-10-15.md).
