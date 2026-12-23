# 3. Verification Frame Layout

```text
BLOCK_TRANSMISSION Frame (Type 0x10):
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|   Version     |  Type (0x10)  |          Payload Length       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                       Segment Sequence Number                 |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|   Block Index (16-bit)        | Proof Path Length (H)         |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
|        Merkle Proof Path (H * 32 bytes of Sister Hashes)      |
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
|          Block Payload Data (16 KB, binary-encoded)           |
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

**Who can supply a block.** These rules hold for every frame that feeds block verification:

*   A peer handles a `RAPTORQ_SYMBOL` only from a current or draining parent, or from a peer it sent a `PULL_REQUEST` for that block.
*   A `BLOCK_PROOF` on a tree stream counts only from the current or draining parent of that tree. On any other stream it counts only from a peer that was sent a `PULL_REQUEST` for that block.
*   A `MANIFEST` counts only from a current or draining parent, from a peer that was sent a `MANIFEST_REQUEST`, or from a peer that was sent a `NEIGHBOR` seat request in the last 30 s. A peer can grant a seat after the requester took another parent; it pushes until its receipt deadline, and its manifests open those chunks to the PULL zone.
*   A block that fails verification is blamed on the sender of its proof only if that sender also supplied every symbol of the block.
*   A peer holds at most 256 blocks whose `MANIFEST` has not arrived, each for 4 s, and refuses new ones while full.

*   **Block Index** is the global index of §1: the upper 4 bits name the chunk, the lower 12 the block within it, so the receiver knows which chunk `MANIFEST` root to verify the proof against. **Proof Path Length** is the chunk tree's depth ($\approx 4$ at 6 Mbps).
