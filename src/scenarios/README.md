# Simulator scenarios

Each `*.toml` here is a simulator gate run by `scripts/check.sh`. The schema the
simulator (`bs-sim`) reads:

```toml
name = "baseline_100"
seed = 1                         # every RNG in the run derives from this
duration_s = 60                  # virtual seconds

[media]
source = "synthetic"             # "synthetic" | "file"
file = "testdata/sample.mp4"     # when source = "file"; streamed as opaque bytes
ladder = "reference"             # "reference" (1.5/1.5/3.0 Mbps) | "single:<kbps>" | inline [[media.layers]]
forest_size = 3                  # M; 0 = derive from the relay-count ladder

[nodes]
count = 100                      # viewers (the publisher is extra)
publisher_upload_kbps = 50000
relay_fraction = 0.7             # rest are LEAF
upload_kbps = { dist = "lognormal", median = 10000, sigma = 0.6, min = 2000, max = 100000 }
regions = 4                      # latency model: region coordinates, base RTT by distance

[join]
schedule = "poisson"             # "poisson" | "burst" | "linear"
rate_per_s = 5                   # poisson/linear
burst_at_s = 5                   # burst

[network]
base_rtt_ms = { intra_region = 20, inter_region = 80 }
jitter_ms = 5
loss = 0.0                       # per-link packet loss probability
egress_queue = true              # model uplink saturation as queueing

[[churn]]                        # any number of events
at_s = 30
kind = "leave"                   # "leave" | "crash" | "join_burst" | "demote"
fraction = 0.3                   # of relays (leave/crash/demote) or count for join_burst
select = "relays_depth_le_2"     # "random" | "relays" | "relays_depth_le_2" | "leaves"

[kpis]                           # gate thresholds (Ch8 sec. 8.2)
psr_max = 0.001
sjl_max_ms = 1500
cdo_max = 0.02
depth_mean_max = 7
depth_max = 8
repair_p99_max_ms = 1000
hash_match = true                # every viewer's output hash equals the source hash

[params]                         # any field of bs_core::params::Params, by spec name
# tau_ping_ms = 100
```

Planned gate files (owned by the parent build): `baseline_100`, `flash_crowd`,
`churn_storm`, `lossy_links`, `poisoned_blocks`, `cold_start_n2`.

## Internet scenarios

The `internet_*.toml` gates model paths the LAN gates never see.

| Gate | What it models |
|---|---|
| `internet_nat_detect` | Viewers that detect their reachability on a network that translates addresses |
| `two_observed_addresses` | Viewers that LAN peers observe at one address and far peers at another |
| `one_nat` | Thirty viewers behind one NAT that does not hairpin; they reach each other over local paths |
| `home_uplinks` | Eighty viewers on 12 Mbps uplinks join in two waves behind a 20 Mbps publisher; trees grow several levels at once and the top-layer tree hangs off one slot |
| `internet_high_rtt` | Three regions, 150 to 300 ms between regions, a relay kill at 40 s |
| `internet_far_swarm` | Every pair 200 to 300 ms apart, a relay kill at 40 s |
| `internet_rtt_step` | Every path three times longer from 40 s |
| `internet_lossy_parity1` | 2 % loss at 80 ms with parity 1 |

`slow_downlink` uses `download_kbps` to put ten viewers on a 5 Mbps link. They
must shed the top layer for their own link, and no other viewer sheds one.

They use two keys the other gates do not:

```toml
[[viewers]]
nat = "cone"        # "public" | "cone" | "symmetric"
detect = true       # the viewer starts with a private address and reads its
                    # reachability from PONG reflections

[[viewers]]
download_kbps = 5000.0   # limit on what the viewer receives; omit for no limit
subnet = 3               # put the group in one private /24; omit for a /24 per viewer
lan_subnet = 3           # give each viewer a second address in the /24 of `subnet = 3`;
                         # nodes in that /24 observe and reach the viewer there, every
                         # other node at a translated address
shared_nat = true        # with `lan_subnet`: one translated IP for the group, a port per
                         # viewer, as behind one NAT

[publisher]
subnet = 3               # put the publisher in the same /24

[[events]]
kind = "set_rtt"    # multiply every path's base latency from at_s on
at_s = 40.0
scale = 3.0
```

A `symmetric` viewer with `detect = true` shows each peer a different source port.
Only that peer reaches the viewer through that port.

## Adversarial scenarios

Each gate puts 15 misbehaving relays among 60 honest ones and sets its limits on the
honest group, through the per-group facts `psr:<label>` and `active_fraction:<label>`.

| Gate | What the 15 relays do |
|---|---|
| `free_riders` | Sign no receipt and serve no PULL (`behaviour = "freeloader"`) |
| `leeches` | Sign every receipt and prove their rank, but forward no pushed block and serve no PULL (`behaviour = "leech"`) |
| `sparse_contacts` | 300 viewers with small routing tables, so discovery fails as in a much larger swarm if the source does not look up the guardians |
| `tricklers` | Sign every receipt, but forward one block in four and serve no PULL (`behaviour = "trickle"`) |

The facts `layers_mean:<label>` and `layer_short:<label>` give the mean count of
complete layers per chunk played and the share of chunks played short of a layer.

## Stress scenarios

`stress/*.toml` combine several faults in one run. They take 2 to 14 minutes per
seed, so `scripts/check.sh` does not run them. Run one by hand:

```bash
cargo build -p bs-sim --profile sim
target/sim/bs-sim run scenarios/stress/evening_mix.toml --seed 1 --no-halt --no-events -q --out results/stress/evening_mix_1
```

| Scenario | What it combines |
|---|---|
| `evening_mix` | About 300 viewers with mixed uplinks and NAT classes, departures, a late burst, poisoned blocks, loss, a route change and a relay crash |
| `long_soak` | Ten minutes of crashes and joins with forest resize on |
| `hostile` | Free riders, two poison waves, a crash of 30 % of relays and 2 % loss |
| `scale_600` | 600 viewers and a crash of 20 % of relays |
| `scale_600_slim` | `scale_600` with one third of the bitrate and of the uploads |
| `scale_2000`, `scale_5000`, `scale_10000` | `scale_600_slim` with more viewers |
| `half_leave` | 80 viewers on 8 Mbps uplinks, and the 40 that joined first leave within 0.5 s |

