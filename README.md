# OpenWrt functional tests

YAML-driven functional tests for an OpenWrt router in a container: firewall
rules, port forwards, routing and config changes, checked with real traffic
between client containers.

```
lan-client (.10) ─┐                          ┌─ wan-host   (.10)  httpd :80 :8080, 10.99.0.1 on lo
lan-host   (.20) ─┤ lan 172.29.10.0/24       │  wan-client (.20)
                  └── (.2)  router  (.2) ────┘  wan 172.29.20.0/24
```

## Quick start

```bash
pip install -r requirements.txt
./run-tests.sh                 # build, start the stack, run all tests, tear down
./run-tests.sh -k firewall     # only matching tests
KEEP=1 ./run-tests.sh          # leave containers running to debug
ENGINE=docker ./run-tests.sh   # default: podman if installed, else docker
```

Results: console output, `reports/junit.xml`, and on failure
`reports/diag/<test>.txt` (uci, addresses, routes, nft ruleset, logread).

## Layout

| Path | Purpose |
|---|---|
| `openwrt/Containerfile` | Router image with LuCI and `ip-full` baked in |
| `openwrt/entrypoint.sh` | Maps engine-assigned addresses to OpenWrt `lan`/`wan` before boot |
| `compose.test.yaml` | Test topology (router + 4 helper containers) |
| `tests/topology.yaml` | Container names, `${vars}`, readiness probes, diagnostics |
| `tests/cases/*.yaml` | Test cases, run in file-name order |
| `tests/runner.py` | Test runner (Python 3.9+, PyYAML) |

## How a test runs

1. **precheck**: checks that must pass *before* the change (proves the test is meaningful)
2. **setup**: `uci` lines go through `uci batch` + `uci commit`; then `commands`; then `apply` (`/etc/init.d/<service> <action>`); then wait `settle` seconds
3. **checks**: assertions, each retried (default 3 times, 1 s apart)
4. **teardown** (always): `/etc/config` is restored from a snapshot taken at
   start, the same services are re-applied, and the runtime state (nft ruleset +
   routes) is compared with the baseline. A mismatch is a warning, or a failure
   with `--strict-teardown`.

So every test starts from the same baseline and tests can't affect each other.

## Writing a test

```yaml
name: Firewall rule blocks LAN to WAN tcp/8080
skip: "optional - reason to skip"

precheck:
  - type: tcp
    from: lan-client
    host: ${wan_host}
    port: 8080
    expect: open

setup:
  uci:
    - add firewall rule
    - set firewall.@rule[-1].name='Test-Block-8080'
    - set firewall.@rule[-1].src='lan'
    - set firewall.@rule[-1].dest='wan'
    - set firewall.@rule[-1].proto='tcp'
    - set firewall.@rule[-1].dest_port='8080'
    - set firewall.@rule[-1].target='REJECT'
  commands: []            # extra shell steps; string = router, or {on: lan-client, cmd: ...}
  apply: [firewall reload]
  settle: 1

checks:
  - type: tcp
    from: lan-client
    host: ${wan_host}
    port: 8080
    expect: refused

teardown:                 # optional; config restore happens automatically
  commands: []            # for runtime changes outside /etc/config
  apply: []
```

### Check types

| type | fields | expect |
|---|---|---|
| `http` | `from`, `url`, `timeout` | `{status: 200, body_contains: x, body_not_contains: y, reachable: false}` |
| `tcp` | `from`, `host`, `port`, `timeout` | `open` · `refused` (RST, e.g. REJECT) · `filtered` (timeout, e.g. DROP) · `closed` (either) |
| `ping` | `from`, `host`, `timeout` | `reachable` · `unreachable` |
| `command` | `on` (default `router`), `cmd`, `timeout` | `{exit_code: 0, stdout_contains: x, stdout_not_contains: y, stdout_matches: regex, stdout_equals: x}` |
| `uci` | `key` | `expect: value`, or `expect_absent: true` |

All checks also accept `name`, `retries` and `interval`. `from`/`on` take a logical
name from `tests/topology.yaml`. Every string can use `${router_lan}`, `${wan_host}`, etc.

The `refused`/`filtered` distinction lets you verify REJECT vs DROP targets.

## CI

- **GitHub Actions**: `.github/workflows/openwrt-tests.yml`. Uploads `reports/` as an artifact.
- **GitLab CI**: `.gitlab-ci.yml` (privileged `docker:dind`). JUnit results show in merge requests.

Both call `./run-tests.sh`; the exit code is non-zero on failures.

## Troubleshooting

- **`nft list table inet fw4` never becomes ready**: fw4 runs inside the
  container but needs nftables modules in the **host** kernel. Rootless
  containers can't auto-load them. On the host:
  `sudo modprobe -a nf_tables nft_ct nft_nat nft_chain_nat nft_reject_inet nft_fib_inet nft_masq`
  (persist with a file in `/etc/modules-load.d/`).
- **`IPAM ... already allocated`**: leftovers from an aborted run.
  `run-tests.sh` runs `down` first; otherwise run `podman-compose -p owrt-test -f compose.test.yaml down`.
- **Subnet overlaps with an existing network**: change the subnets in
  `compose.test.yaml`, `LAN_PREFIX`/`WAN_PREFIX`, and the addresses in `tests/topology.yaml`.
- **Docker ≥ 28**: the host may drop direct traffic between containers on
  different networks before OpenWrt sees it. That's why the wan→lan policy test
  expects `closed` rather than `refused`.

## Reusing the image for your dev setup

The image and entrypoint also work with a single network. Without `WAN_PREFIX`,
the first interface becomes `lan`, using the engine's gateway:

```yaml
  openwrt:
    build: { context: ./openwrt, dockerfile: Containerfile }
    cap_add: [NET_ADMIN, NET_RAW]
    ports: ["127.0.0.1:8081:80"]
```
