# 1. Recovery Timeline (RTT-Scaled, Sub-Second)

At scale, thousands of users join and leave every minute. Standard TCP timeout boundaries (which can range from 15 to 30 seconds) are catastrophic for real-time live streaming buffers. Our protocol mandates sub-second active churn recovery following a strict timeline whose detection phase scales with the path's measured round-trip time:

```text
  T = 0                      T = tau_ping (100 ms)      T = tau_evict                 T = tau_evict + ~2 RTT
  [ Last packet from P ]     [ PING probe sent ]        [ Parent declared dead ]      [ Standby connected ]
         |                          |                          |                            |
         v                          v                          v                            v
  +--------------+           +--------------+           +--------------+             +--------------+
  |  Normal Flow |           | Probing Node |           | Evict Parent |             | Re-Route     |
  |  Streaming   |           | (No response)|           | From Active  |             | Video Slice  |
  +--------------+           +--------------+           +--------------+             +--------------+
                                                               |
                                                               v
                                                        Filtered pick from
                                                        per-tree pool P_m
```

*   **T = 0 ms:** Peer $i$ receives the last packet — media, heartbeat or control — from parent $P$ in tree $T_m$.
*   **T = $\tau_{\text{ping}}$ = 100 ms:** Nothing has arrived. The peer sends an active `PING` probe over the connection's control channel to $P$.
*   **T = $\tau_{\text{evict}}$:** No packet of any kind has arrived. The peer marks the parent as dead **for tree $T_m$**, evicts it from the Active Set $\mathcal{A}$, and demotes it to the Passive Set $\mathcal{P}$.
*   **T = $\tau_{\text{evict}}$ + 10 ms:** Peer $i$ takes the per-tree pool $\mathcal{P}_m$ for the dead parent's tree (§3.1.1) — standbys already known to relay $T_m$ and to be reachable — selects the one with the highest reliability $R$ and advertised $K_{\text{avail}}$, opens a QUIC session to it and sends an urgent `NEIGHBOR(TreeID = m, Priority = HIGH)` promotion request, honouring the distinct-parent rule (Ch1 §1.2.1).
*   **T = $\tau_{\text{evict}}$ + $\approx 2\,RTT$:** Standby peer accepts. Sub-stream transmission resumes, restoring the slice with minimal video buffer disruption.

**Re-attachment costs round-trips, not a constant.** The standby comes from the Passive Set, to which no socket is open (§3.1.1), and `NEIGHBOR` rides a QUIC control stream (Appendix D §D.2). Re-attachment is therefore a QUIC handshake plus one request/response: $\approx 2\,RTT$ to a peer never spoken to (one for the handshake, one for `NEIGHBOR`/`ACCEPTED`), $\approx 1\,RTT$ where the peer holds a **0-RTT resumption ticket** for the standby — which it does for any standby that was demoted from its own Active Set, and does not for one learned only from gossip. Peers **must** retain resumption tickets for every peer they have held a session with, and **should** send the `NEIGHBOR` in the 0-RTT flight when a ticket exists. An earlier draft quoted a flat "$+50$ ms", which is $\approx 2\,RTT$ only at $25$ ms and a fiction on the paths the RTT-scaled eviction deadline was introduced for.

## Silence Is Not Evidence; Heartbeats Are

Media arrival is bursty by nature — a chunk's blocks arrive, then nothing until the next chunk — so "no video for 100 ms" cannot by itself mean anything. Two rules make the timeline sound, and a third applies it to the children of a parent:

1.  **The parent keeps the channel warm.** A parent that has sent nothing to a child for $\tau_{\text{ping}}$ sends a heartbeat (a QUIC `PING` frame, or the protocol `PING` on the control stream). A healthy connection therefore never shows more than $\tau_{\text{ping}}$ of silence, whatever the media pattern, and the child's probe at $\tau_{\text{ping}}$ fires only when a heartbeat was actually lost (UDP loss of one packet, $1$–$2\%$) or the parent is gone.
2.  **The eviction timeout follows the path.** The child's `PING` cannot be answered in less than one RTT, so a fixed $200$ ms deadline declares every parent more than $100$ ms away dead on its first lost heartbeat — intercontinental, satellite and jittery cellular paths, most links at $N = 10^6$. The deadline is instead taken from the connection's own QUIC RTT estimator:

    $$\tau_{\text{evict}} = \max\left(500\text{ ms},\ 2\,\tau_{\text{ping}} + SRTT + 4\,RTTVAR\right)$$

    — one heartbeat interval to notice, one RTT plus jitter for the probe, one more interval of slack. Recovery completes $\approx 2\,RTT$ after eviction (above). By path:

    | RTT | $\tau_{\text{evict}}$ | Re-attach ($1$–$2$ RTT) | Repair complete | Repair $+ 2$ PULL round-trips |
    | :---: | :---: | :---: | :---: | :---: |
    | $20$ ms | $500$ | $20$–$40$ | $\approx 540$ | $\approx 580$ |
    | $80$ ms | $500$ | $80$–$160$ | $\approx 660$ | $\approx 820$ |
    | $250$ ms | $500$ | $250$–$500$ | $\approx 1{,}000$ | $\approx 1{,}500$ |

    **The floor is $500$ ms because hosts and networks pause.** An earlier draft set it at $200$ ms. A real host stalls that long for reasons that kill no parent: a scheduler pause, a Wi-Fi roam, a route change. Every parent of the node then looks silent at once, and the node tears down a healthy forest position in every tree. A run of $105$ viewers on two machines logged $91$ such evictions in $80$ s at the $200$ ms floor and none at $500$ ms, with fewer starved chunks. A node also restarts the silence window of each parent when it did not itself run for more than $\tau_{\text{ping}}$: the packets of that gap wait unread, and the node cannot judge silence across it.

    The headline is therefore **about half a second on short paths and about one second on the worst intercontinental ones**, not a flat 250 ms. The last column is what the PULL zone of Ch4 §4.3.1 has to cover, and is why that zone widens with the path's RTT.

3.  **The parent drops a child that stops answering.** A child sends on no schedule, so its silence alone proves nothing. After $3\,\tau_{\text{evict}}$ with no packet from a child, the parent sends it a `PING`, and one more every $\tau_{\text{ping}}$ until a packet arrives. The parent removes the child from tree $T_m$ when all three conditions hold:

    *   no packet from the child for $4\,\tau_{\text{evict}}$ of the path to that child;
    *   two or more `PING`s to the child are out with no answer;
    *   the first of them left at least $\tau_{\text{evict}} - 2\,\tau_{\text{ping}}$ ago.

    A packet counts for every child link of the NodeID that sent it, at any address. The packet is a signed `PING` or `PONG`, or any frame on a session that proved the NodeID. One peer can show two addresses (Ch2 §2.1.3).

    The parent sends `DISCONNECT(TreeID = m, EVICTION)`, so a live child repairs at once, and it sets no cooldown. It takes $SRTT$ and $RTTVAR$ from its own `PING`/`PONG` round trips, measured from the oldest `PING` with no answer. Before the first sample it assumes the longest round trip it measured to any peer. A parent that did not run for more than $\tau_{\text{ping}}$ restarts the window of each child, as a child does for each parent.

    Without this rule the slot of a crashed child stays taken until the transport closes the session, $15$ s in the reference node. The orphans of the same crash ask for a parent $\tau_{\text{evict}}$ after it, and each survivor still counts its dead children. A simulated swarm of $80$ viewers lost half its peers at once, with the session timeout at $15$ s. The rule cut the median repair from $2.8$ s to $1.6$ s and the starved chunks of the survivors by $14\,\%$.

    **A child gets four times the time a parent gets.** Two facts set the factors. The answer of a relay leaves through its uplink, behind the media it forwards. A child sends one receipt for each segment, and the segment period is $2\,\tau_{\text{evict}}$ at the floor. A live child is then seldom silent for $3\,\tau_{\text{evict}}$, and the rule sends it no `PING`. Two shorter settings failed in simulation. A deadline of $\tau_{\text{evict}}$ cut $6$ live children in each of two runs, one of them a relay with a full uplink queue. A deadline of $2\,\tau_{\text{evict}}$ with a `PING` after $\tau_{\text{evict}}$ still cut up to $7$ in a $10$-minute run. Its `PING`s to live children were a fifth of all `PING`s. With the factors above, $50$ runs over ten NAT and long-path scenarios cut no live child.

The source, whose output is the whole forest's input, additionally **paces** each chunk's symbols over at most half the chunk period (§3.3.2) so that the tree carries a near-continuous flow rather than four bursts per second; this also keeps every relay's XDP token bucket (Ch7 §7.2) inside its burst allowance.

## A Parent That Is Alive and Delivers Nothing

A heartbeat proves that a parent is alive. It does not prove that the parent forwards. A child keeps a second clock per tree, on the pushed blocks that pass verification. A `BLOCK_PROOF` alone does not count.

*   **Stall.** A parent that delivered before and pushes no block for one stall window ($2$ s) is lost for that tree. The child repairs as after an eviction.
*   **Silent parent.** A parent that attaches and delivers no block for one stall window is lost for that tree. The child does not ask that parent for that tree again for the silent-parent cooldown ($60$ s).
*   **Thin parent.** A parent that pushes less than $3/4$ of its tree in each of three consecutive segments is lost for that tree. The silent-parent cooldown applies to it at once.
*   **No feed yet.** A parent that answered `ACCEPTED` with `PENDING` has three stall windows. `PENDING` means that the parent cannot push yet. Either its slot is still held by a drained child (Ch1 §1.2.2 *The Drain Path*), or no block came through its own seat in the tree.
*   **Before the stream.** The window of a parent attached before the stream starts counts from the moment the child learns that the stream is live.

**Why the child must judge.** A leech signs every receipt and proves its rank, and forwards nothing. The receipt deadline and rank preemption run on the parent's side and see an honest child. Only the leech's own children see the fault. Without the cooldown, a child picks the same leech again after each repair, because its probe answer still reports free slots.

**How a child measures the share.** The share of segment $k$ is the count of symbols the parent pushed for the blocks of its tree in $k$, divided by $K = 16$ times the count of those blocks. At most $16$ symbols count for one block, so extra symbols of one block do not pay for another. A symbol of a block that the child already holds counts, so a parent that runs behind the PULL zone still earns its share. A child judges segment $k$ when its live edge reaches $k+2$. The first segment judged is the one after the segment in which the first block arrived.

In simulation an honest parent pushed less than $0.7$ of its tree in at most $0.7\%$ of its segments, in each of seven scenarios with loss, churn, a slow downlink or a resize. The limit of $3/4$ in three segments in a row leaves room for one bad second.

**When no share is judged.** A child judges no parent while a layout switch is pending, because blocks then move between trees. It also judges none while its own measured download link cannot carry its trees (Ch1 §1.1.5): that link loses the pushes of every parent.

**The memory is local.** A node keys it by tree and NodeID and tells no peer. No peer can add an entry to it, so the rule cannot be turned against a third party.

**A parent with no feed says so.** A relay that loses its own parent, or waits for a pending seat, is no leech. Its children must be able to tell the two apart, or a wave of repairs makes honest relays drop each other. The parent therefore repeats its `ACCEPTED` for the tree with `PENDING` set, to every child of the tree, when it loses its parent and when its new parent answers `PENDING`. A child that got no block from that parent yet marks the seat as pending and passes the notice on to its own children. A child that already got a block ignores the notice and keeps the stall rule. The frame format does not change; a node that does not know the notice ignores an `ACCEPTED` it did not ask for. A sender with no parent sets `HopDepth` to $255$. A node that waits for the answer to a join ignores an `ACCEPTED` with that depth: it is the notice of a parent the node just left, not a seat.

**The notice buys time and one excuse.** It moves the wait from one stall window to three, counted from the attach. A parent that sent it and still delivers nothing is dropped then. The child remembers the parent for the cooldown and can ask it once more: a relay in a long repair is no leech. A second seat with no block inside the cooldown ends the excuse, with or without a notice. A leech that sends the notice each time costs a child two seats of three windows, then is not asked again. `PENDING` ends with the first block.

**A parent that ends the link first is silent too.** A leech evicts a child that has no block to sign a receipt for. A parent that held the seat for one stall window with no block, and then evicts the child, times out or closes the session, goes into the same memory. A parent that ends the link after one or more thin segments goes in with one excuse, because its own feed can be the cause. A second such seat inside the cooldown ends the excuse.

**A node is never locked out.** A node that knows no other relay of the tree, the source apart, asks a silent parent again. Each attempt then costs one stall window.

**Limits.** A leech with a new NodeID is unknown again and costs each child one more stall window. The parent prefix cap (Ch2 §2.2.2) limits how many such parents one prefix supplies. A parent that pushes just over $3/4$ of its tree stays attached, and the child repairs the rest by PULL. Such a parent keeps at most a quarter of the upload that its seat owes.

## Relationship to Tree Healing (Ch1 §1.2.3)

This timeline is the **canonical recovery primitive** of the protocol. The Sibling Election of Chapter 1 §1.2.3 is a coordination layer *on top of* it for the multi-orphan case (a dead tree parent with several children): the election deterministically picks which orphan re-attaches the subtree, and that Deputy then executes exactly this passive-set promotion procedure to find its own new parent. Every election failure path (no roster, stale roster, Deputy unresponsive within $\tau_{\text{deputy}} = 45\text{ ms}$) falls back to each orphan running this timeline independently. Siblings detect the parent's death within $\approx 4\,RTTVAR$ of one another rather than simultaneously, since each evaluates $\tau_{\text{evict}}$ on its own path; the roster's 5 s staleness bound comfortably covers that spread.

## Small-Swarm Fallback: Tiered Candidate Sources

The fast path requires a usable per-tree pool. At small swarm sizes the Passive Set structurally cannot fill: with $N$ total peers the maximum is $|\mathcal{P}| = N - 1 - |\mathcal{A}|$, which is $0$ at $N = 5$ and still far below $c_p = 32$ until $N \approx 41$. Falling back to a *fresh* DHT lookup costs 1–3 seconds — long enough to drain the playout buffer and cause visible stalls.

A thin Passive Set is therefore supplemented, not replaced, from three further sources. They are ordered by **cost first, then freshness**, and the cheap ones are tried concurrently rather than in sequence:

| Tier | Source | Cost | Freshness |
| :---: | :--- | :--- | :--- |
| 1 | Per-tree pool $\mathcal{P}_m$ of the Passive Set | 0 RTT | Maintained by SHUFFLE / GOSSIP_EXCHANGE with `WantedTrees` steering |
| 2 | Cached DISCOVERY peer list | 0 RTT | Up to $\tau_{\text{ttl}}/2 = 90\text{ s}$ stale |
| 3 | **Direct shuffle request**: `SHUFFLE` (0x06) with `TTL = 0` and `WantedTrees = ` bit $m$ over the existing session to a **surviving** active-set peer, answered by `GOSSIP_EXCHANGE` (§3.2.1) | 1 RTT (~40–80 ms) | Current |
| 4 | Fresh DHT `GET_PEERS(WantedTrees = \text{bit } m)` | 1–3 s | Current |

Two properties of this ordering are load-bearing:

*   **Tiers 1 and 2 are unioned, never substituted.** A peer with $|\mathcal{P}| = 2$ holds two *live, recently verified* standbys; discarding them in favour of a cache that may be 90 seconds old would be strictly worse. The cached list extends the candidate pool, it does not replace it.
*   **A dead tree parent does not mean a peer is isolated.** A peer holds up to $M$ parents, one per tree, plus its active set. When the parent for tree $T_m$ dies the other $M-1$ are almost always alive — so tier 3 has somebody to ask, and it costs one RTT for a *current* answer rather than 1–3 s for the same thing. This is why tier 3 sits above the DHT walk and not below it. (Siblings from the child roster are deliberately **not** a source here: they were children of the same dead parent and are themselves orphaned — resolving that case is what the Deputy election of Ch1 §1.2.3 is for.)

```python
# In CHURN_REPAIR state (T = 210ms):
candidates = RankByReliabilityAndKavail(PassivePool[m])   # tier 1 — relays of T_m only

if Size(candidates) < 3:
    # tier 2: zero round-trips, may be stale — extends the pool, never replaces it
    candidates += [r for r in CachedDHTPeers(StreamID) if r.relays(m) and r.reachable]

    # tier 3: one RTT for a current answer, dispatched CONCURRENTLY so its
    # latency overlaps the tier-1/2 connection attempts rather than following them.
    # TTL = 0 over an open session is a direct request; the receiver answers with a
    # GOSSIP_EXCHANGE drawn from its pool for tree m within tau_sched (§3.2.1).
    AsyncSendShuffle(AnySurvivingActivePeer(), ttl=0, wanted_trees=bit(m))

SendNeighborRequest(BestCandidate(candidates), tree_id=m, priority=HIGH)

# tier 4: only if every candidate above is unreachable
if not Connected:
    QueryDHT(StreamID, wanted_trees=bit(m))
```

### Keeping the Cache Warm

The cached list is refreshed whenever the peer queries the DHT for a thin pool, and the Stream Record arrives with every such response. At $90\text{ s}$ that cache is a *best-effort* pool, not a guarantee: in a small swarm with turnover, some entries will be dead, which is precisely why tier 3 exists behind it.

A peer whose per-tree pool is persistently thin ($|\mathcal{P}_m| < 3$ for some subscribed tree) therefore re-queries `GET_PEERS(WantedTrees = \text{bit } m)` for that tree, at most every $30\text{ s}$ (Ch2 §2.3.2). This costs almost nothing in the regime where it applies — small $N$ means few peers, few guardians, and a small response — and it is the same regime where the cache is the difference between a sub-second reconnect and a visible stall. There is no other periodic `GET_PEERS`: at $N = 10^6$ the pools are full from gossip and the guardians must not be polled by a million peers on a timer.
