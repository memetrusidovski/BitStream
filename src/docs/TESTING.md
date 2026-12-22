# Testing Plan

The test framework exists so that an agent (or a human) can take a failure
report and fix the defect without re-deriving context. Every level below
answers four questions on its own: what was expected, where the spec says so,
how to reproduce it, and what the node was doing when it went wrong.

## Single entrypoint

```
scripts/check.sh            # quick tier, writes results/check.json
scripts/check.sh full       # quick, then every simulator gate over 5 seeds
scripts/check.sh fleet      # the Docker fleet matrix only
scripts/check.sh all        # full, then the fleet matrix
just check                  # the quick tier, if `just` is installed
```

| Tier | Runs | Time on a 10-core laptop | Run it |
|---|---|---|---|
| `quick` | fmt, clippy, tests, Python cross-decoder, every simulator gate on its own seed, the smoke test | about 4 minutes | before every push |
| `full` | `quick`, then the simulator gates over seeds 1 to 5 against the baseline | about 16 minutes | after a change to `bs-core`, timers, parity or the simulator |
| `fleet` | three fleet cases, three runs each | about 20 minutes | after a change to the driver, the transport or a timer |

There is no CI server. The tiers run on the developer's machine.

`results/check.json` has one entry per step: `name`, `status` (`pass`, `fail`,
`skip`), `seconds`, `repro` (the exact command to re-run that step alone) and, on
failure, `tail` (the last 40 lines of output).

## Regression tracking

A threshold alone lets a KPI slide most of the way to its limit unseen, and a
gate judged on one seed passes or fails by luck. Two tools cover both, with the
same rules:

| Tool | Covers | Baseline |
|---|---|---|
| `scripts/gates.py` | simulator scenarios over several seeds | `baselines/sim.json` |
| `fleet/matrix.py` | Docker fleet cases over several runs | `baselines/fleet.json` |

```
scripts/gates.py run --seeds 5                       # what `check.sh full` runs
scripts/gates.py run --seeds 5 --only lossy_links    # one scenario
scripts/gates.py show lossy_links                    # last run beside the baseline
scripts/gates.py accept --note "why the numbers moved"
```

Each scenario gets one status:

| Status | Meaning |
|---|---|
| `PASS` | The median over the seeds meets every threshold. Fault counters (hash mismatches, hard invariant violations) are judged on the worst seed. |
| `FAIL` | A median misses its threshold, or a run wrote no verdict. |
| `DRIFT` | Every threshold holds, but a KPI is worse than the worst baseline seed by more than the allowance. |
| `KNOWN` | The only misses are listed in `baselines/known.json`. |

The drift allowance is the largest of half the baseline spread, 10 % of the
baseline median, and a floor per KPI (`DRIFT_FLOOR` in `scripts/gates.py`).
Drift fails a multi-seed run. On a single seed it is a warning.

When a change moves a KPI on purpose, run `accept` and commit `baselines/`. The
note lands in `baselines/history.jsonl` with the commit and the new medians, so
the file is the record of how each KPI moved and why.

A scenario that misses a threshold on its own seed is run over 5 seeds at once, and
the miss fails the run only if those fail or drift too. One seed can land on the
tail of a KPI the change did not move: `tree_short_of_relays` has a join p95 of 4 s
on most seeds and 13 s on about one in eight, before and after any change.

`baselines/known.json` holds the exceptions, each with its reason. They apply to
multi-seed runs only.

- `seed_bound`: a check that holds only on the scenario's own seed, such as a count of bridges on a seed that needs none. Multi-seed runs skip it.
- `known_failures`: a fault that is not fixed yet. The run prints a note when the KPI passes, so the entry leaves the file with the fix.

The smoke test (`scripts/smoke.py`) covers what neither tool reaches: a publisher
with ffmpeg ingest and three viewers on loopback, checked through the player API.
It asserts that the page loads, the status reads `playing`, chunks advance, the
WebSocket delivers media and a request from a foreign origin gets a 403.

## Level 1: unit and property tests per crate

Every crate has unit tests next to the code and integration tests under
`crates/<crate>/tests/`. Property tests use `proptest` with a fixed case count.
Test names and doc comments cite the specification section they enforce
(for example `/// Ch4 sec. 4.1.2: Merkle proofs verify for every leaf`). A failing
test therefore names the protocol text to open.

```
cargo test --workspace
cargo test -p bs-wire                 # one crate
cargo test -p bs-crypto merkle        # one test name filter
PROPTEST_CASES=4096 cargo test -p bs-wire --test roundtrip   # deeper property run
```

Proptest prints the failing seed and persists it under `proptest-regressions/`;
commit that file when a regression is found so the case stays in the suite.

## Level 2: golden vectors shared with Python

`crates/bs-wire/tests/vectors/frames.json` holds one hex encoding per frame
built from fixed field values (`crates/bs-wire/tests/golden.rs`). Two
independent decoders must agree with it:

```
cargo test -p bs-wire --test golden           # Rust codec
cd py && uv run pytest -q                     # Python decoder, written from the byte diagrams
```

Regenerate the vectors only after an intentional layout change, and say so in
the commit message:

```
BS_UPDATE_VECTORS=1 cargo test -p bs-wire --test golden
```

A vector diff that was not intended is a wire regression. The Python decoder
is deliberately written from Appendix D, not transliterated from the Rust, so a
layout misreading in one implementation is caught by the other.

## Level 3: core state-machine tests

`bs-core` has no I/O, so a test is a script of `Input`s with explicit `now`
values and an assertion on the `Output`s. This is where protocol behaviour is
pinned: join handshake and rejection reasons, warm-up gating, heartbeat and
eviction timing, drain path, manifest sequence window, depth propagation.

```
cargo test -p bs-core
```

Each test constructs a `Node` with `Params::for_simulation()` and a fixed RNG
seed. Timers are advanced explicitly, so there is no wall-clock dependence.

## Level 4: simulator scenario gates

Each `scenarios/*.toml` declares KPI thresholds. `check.sh` runs every scenario
on its own seed through `scripts/gates.py run`, eight at a time.

```
cargo run -q -p bs-sim --profile sim -- run scenarios/baseline_100.toml --out results/baseline_100
cargo run -q -p bs-sim --profile sim -- explain --node 37 --segment 41 --in results/baseline_100
```

Outputs per scenario under `results/<name>/`:

| File | Content |
|---|---|
| `verdict.json` | `passed`, per-KPI value / threshold / pass, invariant violations, seed, `repro`, and `facts` (counters that are not gates: `queue_drops`, `top_queue_drops` with the worst hosts' class, uplink and per-tree fan-out, `pulls_sent/served/refused/unheld`, `backfill_played/ok`, `no_session_by_type`, `dht_lookups`, `dht_hops_mean`, `dht_lookup_ms_mean`, `dht_rpc_served(_max)`, `receipts_issued/accepted/rejected(_by_reason)/missed`, `deadline_evictions`, `chokes/unchokes/optimistic_unchokes`, `pulls_choked`, `parity_mean`, per label `psr:<label>`, `active_fraction:<label>` and `attached_all:<label>` (share of the label at its configured quality at the end), `rank_proofs_sent/verified/rejected_by_reason`, `preemptions`, `accusations_made/counted/dropped_by_reason`, `consensus_evictions` and `consensus_evictions:<label>`, `subnet_penalties`, `forest_updates`, `forest_switches`, `relay_reassignments`, `forest_m`, `forest_layers` and `forest_version` (the source's matrix at the end), `punches_sent`, `bridges_proposed/bound/rejected/served/expired`, `nat_drops`, `vb_rejected`, membership set sizes). Viewer groups and `[publisher]` take `nat = "public" | "cone" | "symmetric"` (a publisher behind a NAT binds ingress relays, counted by `ingress_bound`), and `[network] symmetric_cone_punch` sets the pair fraction of symmetric-to-cone punches that work. A scenario gates any numeric fact with `[kpis.facts_max]` / `[kpis.facts_min]` tables (reported as KPIs `fact:<name>`); viewer groups take `behaviour = "freeloader" | "no_receipts" | "no_pull_service" | "collude"` for adversarial runs. Colluders pair up within their group, sign a receipt for the partner in every tree each segment, and re-join one tree every 10 s to spend the rank |
| `kpis.json` | PSR, SJL, CDO, mean and max depth per tree, repair-time distribution, bytes by frame type, output-hash equality per node |
| `events.jsonl` | one structured event per line: `t_us`, `node`, `kind`, fields |
| `topology.json` | forest snapshots at configured times, plus per node `dht_contacts`, `dht_registrations` (guardian load) and `dht_rpc_served`. Set `discovery = "oracle"` in a scenario to run the M1 oracle instead of the DHT and compare |

Invariants are checked after every simulated event. A violation halts the run
and the verdict records the node, tree, segment and the last 20 events on that
node. The invariants:

1. verify-before-forward: no block leaves a node unless Merkle-verified against a signed manifest
2. depth <= D_max in every tree
3. exactly one parent per subscribed tree
4. trees are edge-disjoint
5. no symbol is emitted before its chunk manifest is signed
6. heartbeat gap on a healthy link never exceeds tau_evict
7. the live edge is monotone non-decreasing
8. advertised K_avail never exceeds K_v

`explain` renders one node's timeline for one segment: parent per tree, when
each manifest and block arrived, when the deadline passed, and the repair
events in between. It turns "PSR was 0.4 percent" into a specific sequence of
events.

Every scenario carries a `seed`; the verdict repeats it and the `repro` command
re-runs that exact scenario with that seed. Two runs with the same seed must produce
an identical verdict; a difference is itself a bug (a `HashMap` iteration order leaking
into a decision is the usual cause, and it happened once on 2026-09-10).

## Level 5: real network

Localhost tests (M2), part of `cargo test`: a publisher and two viewers stream a
file byte-exact, and the library handle reports the player address, live status
and a silent bootstrap:

```
cargo test -p bs-node --test localhost
```

The desktop client is not a workspace member, so its tests run from its own
directory. They cover the share link, a raw-bytes publisher feeding a viewer,
and a video publisher through ffmpeg (skipped when ffmpeg is not on PATH):

```
cd clients/desktop/src-tauri && cargo test
```

Docker fleet (M2) for tens of real nodes with netem-shaped links:

```
fleet/up.sh --viewers 20 --profile lossy
fleet/report.py results/fleet          # same verdict.json schema as the simulator
fleet/down.sh
```

`fleet/matrix.py run` runs the cases `clean`, `lossy-churn` and `cellular` three
times each and judges the medians. `cellular` is reported and does not fail the
matrix until the profile meets its starvation limit.

Every viewer writes its reassembled output hash; the report compares them with
the publisher's. Hash equality is the end-to-end data-correctness check at
every level, from a unit test in `bs-media` up to the fleet.

Real machines on a LAN or VPN: `bsnode swarm` runs a machine's share of viewers and
`fleet/report.py --dir` scores the collected result files with the fleet's bounds.
The steps are in [MULTI_MACHINE.md](MULTI_MACHINE.md).

## Coverage

```
cargo install cargo-llvm-cov
cargo llvm-cov --workspace --html     # target/llvm-cov/html/index.html
```

Uncovered lines in `bs-core` are the first place to add a Level 3 test.

## Conventions

- Test names and doc comments cite the spec section (`Ch1 sec. 1.2.2`, `App D sec. D.4.8`).
- All time and randomness are injected; nothing reads a clock or a thread RNG.
- A test that needs a decision the spec does not make cites the `ISSUE-NNN` that records it.
- Fast tiers (Levels 1 to 3) must complete in under thirty seconds; the 100-node baseline scenario in under one minute of wall time. Longer scenarios run nightly.
