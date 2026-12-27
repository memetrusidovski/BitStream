# 3. Rarest-First Pull Heuristics and Buffer Scheduler

The scheduling engine runs every $\tau_{\text{sched}} = 100\text{ ms}$ to evaluate buffer health and dispatch reactive pull requests. This is deliberately faster than the $\tau_{\text{gossip}} = 1000\text{ ms}$ bitfield exchange interval: the scheduler re-evaluates urgency ten times per gossip round against the neighbor availability it already holds, so a block that becomes urgent mid-round is pulled immediately rather than waiting for fresh gossip. It determines chunk urgency based on the approaching playout deadline and chunk rarity based on neighbor bitfields.

```text
Algorithm: Deadline-Aware Swarm Buffer Scheduler
Input: LocalBufferState, ActiveSet, TreeParents, PlayoutDeadline, SegmentID
Output: Pull Requests Dispatched

1:  CurrentTime <- GetMicrosecondTimestamp()
2:  MissingBlocks <- IdentifyMissingBlocks(LocalBufferState, SegmentID)
3:  SortByLayerThenDeadline(MissingBlocks)        // lowest layer first
4:
5:  For each block_index in MissingBlocks do:
6:      Urgency <- (PlayoutDeadline - CurrentTime)
7:      If Urgency <= 0 then:
8:          DropBlock(SegmentID, block_index) // Too late to decode
9:          Continue
10:
11:     // Neighbours whose bitfield shows the block, plus the parent of the block's tree
12:     Candidates <- GetNeighborsWithBlock(ActiveSet, SegmentID, block_index)
13:                   + ParentOfTree(TreeParents, block_index)
14:
15:     If Size(Candidates) > 0 then:
16:         // Provider class first (below), then RTT
17:         BestProvider <- NextProvider(Candidates, AlreadyAsked(SegmentID, block_index))
18:         If BestProvider = WAIT then Continue
19:
20:         // Dispatch PULL request (Type 0x16)
21:         SendPULLRequest(BestProvider, SegmentID, block_index, urgency=Urgency)
22:         RegisterPendingRequest(SegmentID, block_index, BestProvider, CurrentTime)
23:     Else:
24:         // Block is rare: no neighbour's bitfield shows it and its tree has no parent.
25:         SendPULLRequest(AllActiveNeighbors, SegmentID, block_index, urgency=Urgency, flags=BROADCAST_WANT)
```

## Which Blocks Are Missing

The scheduler takes a block in two cases. The chunk of the block is within $W_{\text{pull}}$ of the deadline. Or the chunk is older than the repair that attached the parent of its tree (§4.3.1).

## Base Layer First

A chunk plays its leading complete layers only (Ch4 §4.1), so a block of a layer is worth nothing without every block of the layers below it. Both ends order by layer first and by deadline second:

*   The scheduler requests the missing blocks of the lowest layer first. It sends at most 32 requests in one cycle.
*   A provider serves its queue lowest layer first, then nearest deadline. The provider takes the layer from its own manifest. The request carries no layer field.

With deadline order alone, a provider short of PULL reserve sends half of the base blocks and half of the enhancement blocks of a chunk, and the chunk plays nothing.

## Choice of Provider

A provider **serves** the peer when it sent `CHOKE_STATE(UNCHOKE)` to the peer, or when it is the parent of the block's tree (Ch5 §5.1.2). The scheduler asks one provider for a block at a time, in this order:

| Order | Provider | Reason |
| :---: | :--- | :--- |
| 1 | Serves the peer, and its bitfield shows the block | The request is served within the provider's PULL reserve |
| 2 | Parent of the block's tree, no bitfield for the chunk yet | A parent holds the stripe it pushes. Its first bitfield comes up to $\tau_{\text{gossip}}$ after the attach |
| 3 | Bitfield shows the block, and the provider chokes the peer | The request is the waiting signal of Ch5 §5.1.3. It is served only if a slot is free |
| 4 | Parent of the block's tree, bitfield lacks the block | The bitfield is up to $\tau_{\text{gossip}}$ old |

Within one class the lowest RTT wins. Providers within 20 ms of the lowest RTT share the load at random. Each provider is asked once in a round. A new round starts when every candidate was asked.

**Retry wait.** After a request the scheduler waits 300 ms before the next request for the same block, then 600 ms, then 1200 ms. The wait keeps the queue of a serving provider free of duplicates. A request to a provider of order 3 starts no wait. If a provider of order 1, 2 or 4 is left in the round, the scheduler asks it in the next cycle.

Before these rules a peer that had lost a base-tree parent asked the choking neighbours first and its new parent last. In one run of 80 viewers where half left at once, 32 % of the lost base blocks had every request choked. Another 40 % had no request to any holder.
