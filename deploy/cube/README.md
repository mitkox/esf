# Versioned CubeSandbox template

The opt-in Pi Durable v1 candidate uses `Dockerfile.pi-v1` and a separate
candidate inventory. See
[Pi installation and qualification](../../docs/harness-pi.md).
Prime is not baked into the main recipe either: `Dockerfile.prime-v1` adds the
full Prime 0.10.5 payload, a pinned `uv`, and the prewarmed kernel to an
operator-selected template. See
[Prime installation and qualification](../../docs/harness-prime.md).

`Dockerfile` builds the Linux/amd64 ESF v1.0.0-rc.4 template from a pinned
CubeSandbox base (`cubesandbox-base` 2026.16). It includes Git, CA certificates,
Python, and OpenCode 2.4.5. The Docker build verifies the portable glibc
x64-baseline OpenCode package and every executable digest against the release
inventory. Provider credentials are absent from the image; CubeEgress injects
them at runtime.

The pinned vendor base ships `envd` built with Go 1.25.4. It carries Go
Standard Library advisories that have fixes only in newer toolchains. Because
no newer `cubesandbox-base` tag exists, this recipe rebuilds `envd` from its
pinned upstream source with the pinned Go 1.27.4 toolchain and copies the
rebuilt static binary over the vendor payload. Every source archive and
resulting binary is checksum-pinned in `Dockerfile`; the rebuild does not
modify the rest of the vendor layer. Provenance:

| Payload | Upstream source | Rebuilt with |
| --- | --- | --- |
| `envd` | `github.com/e2b-dev/runtime` tag `2026.30`, commit `f32ee8a2…` | Go 1.27.4, `CGO_ENABLED=0` |

The `2026.30` source tree carries a `go.work` file, so the `envd` stage builds
its module with `GOWORK=off`. `envd` is rebuilt with `golang.org/x/crypto
v0.60.0` and the matching `x/mod`, `x/net`, `x/sync`, `x/sys`, `x/text` and
`x/tools` pins; the older upstream `x/crypto v0.54.0` trails the patched SSH
advisories.

If a rebuilt `envd` ever fails Cube sandbox lifecycle compatibility, revert
this stage to the vendor base, record `envd` as inherited platform risk with an
owner and GA gate, and requalify before release.

Build and attest the candidate image through the `Candidate images` workflow.
Record its immutable digest, the package versions in
`/opt/esf/apt-package-versions.txt`, the `envd` source and binary pins, and the
resulting READY Cube template ID in the post-build qualification manifest. The
source inventory records only immutable build inputs. Set the template's DNS
resolver explicitly for the deployment; a healthy DNS service does not correct
a template using another resolver. Create the Cube template from the
**digest**, not a mutable tag, using the operator's
`cubemastercli tpl create-from-image` flow. Pass `--enable-inject-envd=false`
so the template keeps the rebuilt `envd` instead of replacing it with the CLI's
embedded binary:

```sh
cubemastercli tpl create-from-image \
  --image ghcr.io/mitkox/esf-cube-template@sha256:<qualified-digest> \
  --writable-layer-size 1G \
  --expose-port 49999 --expose-port 49983 --probe 49983 \
  --enable-inject-envd=false
cubemastercli tpl watch --job-id <job-id>
```

Set `cube.template_id` only after the build reports READY. Configure the
OpenCode agent with `preinstalled = true` and its in-template path. Run
`factory agents verify` to check the staged harness hashes in a disposable
sandbox. Verify `git`, CA trust, `sha256sum`, `head`, `tail`, `mkfifo`, and Python as
part of template qualification. Then run the full Cube 0.8.0 lifecycle and
agent acceptance matrix on both VM and Kubernetes. Templates and image digests
change only with requalification. Linux/arm64 agent packages and runner
checksums need their own inventory and acceptance results before an arm64
template is supported.

## Host egress configuration

CubeSandbox's one-click upgrade rewrites `/etc/cubeegress/l7-marks.conf` from
the merged `.one-click.env` and replaces the install prefix, which deletes any
operator wrapper under `scripts/cube-egress/`. Without the wrapper the
`cube-sandbox-cube-egress-net` unit fails and marked sandbox traffic never
reaches the proxy; the failure is silent from inside the sandbox.

Configure and verify the host with:

```sh
make cube-egress-check                              # read-only
sudo ./deploy/cube/cube-egress-configure.sh --apply # repair after an upgrade
```

`--apply` installs `cube-egress-net-init-scoped.sh` at the stable path
`/usr/local/lib/esf/cube-egress-net-init.sh`, writes the operator marks, and
persists `CUBE_EGRESS_NET_INIT` and `CUBE_L7_MARK_*` in `.one-click.env` so the
next upgrade keeps them. Pass `--http`, `--https` and `--mask` when the host's
marks differ from the defaults, and `--dry-run` to preview. `factory doctor`
performs the same read-only check and fails when the marks, wrapper, unit or
scoped rules are inconsistent.

Cube's [template guide](https://github.com/TencentCloud/CubeSandbox/blob/master/docs/guide/templates.md)
describes the OCI image build, snapshot, and READY lifecycle.
