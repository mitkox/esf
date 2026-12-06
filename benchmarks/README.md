# Harness benchmarks

`harness-compare.sh` measures the factory + harness path without inventing a
new framework:

* **Offline (default):** `go test ./internal/agentharness/...`,
  `go test ./internal/factory/...`, `make build`, and `make-e2e-repo.sh`. No
  Cube, Temporal, or LLM quota needed.
* **Live (`--live`):** starts `factory worker`, runs `noop` and `conformance`
  through the disposable fixture, reports wall-clock +
  `factory_result`/`agent_result` per run, then runs the `sandboxes` leak
  check.

```sh
./benchmarks/harness-compare.sh
./benchmarks/harness-compare.sh --live
```
