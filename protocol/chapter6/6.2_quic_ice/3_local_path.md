# 3. Peers Behind One NAT

Two peers behind the same NAT reach each other on their local addresses. Their Peer Records carry the NAT's public address, and most NATs do not route a packet from the inside back to their own public address (no hairpin). Without a local path, a household or an office with several viewers gets no relaying among them: every viewer pulls the full stream from outside.

## Terms

*   **Public address:** the address in the node's Peer Record, as other peers observe it.
*   **Local address:** the address the node's socket had before it rebound to the reflected address (Ch2 §2.1.3). Only a node that rebound has one.
*   **Local path:** a binding at one node from a peer's public address to that peer's local address.

## Rules

1.  **Trigger.** A node with a local address finds a candidate whose Peer Record carries the node's own public IP. The node sends `PUNCH_REQUEST` (App D §D.4.14) to the candidate's referrer and appends its local address. The `Reachability` of the candidate does not matter.
2.  **Referrer.** The referrer forwards the local address only if the public IP it observes for the requester equals the public IP it holds for the target. Otherwise it forwards the request without the field.
3.  **Target.** The target accepts the local address only if all of these hold:
    *   the target has a local address of its own;
    *   the requester's record carries the target's own public IP;
    *   the local address is in a private range (RFC 1918, `100.64.0.0/10`, `169.254.0.0/16`, `fc00::/7`, `fe80::/10`) and is not the target's own address.

    The target then binds a local path to the requester, marks it *unconfirmed*, and sends its `PING` over it.
4.  **Requester.** The `PING` arrives from a private source address the requester has no path for. The requester binds a confirmed local path if the `PING` is signed by a NodeID it sent a local-address punch for inside the punch validity window ($1$ s, Appendix B). It answers with a `PONG` over the path and sends its `PROBE`.
5.  **Confirmation.** The target confirms its path when a frame signed by the requester's NodeID arrives over it. The target sends its `PING` a second time after $1$ s without confirmation, so one lost packet does not leave the requester with a path the target lacks. An unconfirmed path is dropped after $2$ s.
6.  **Use.** While a path is bound, the node sends every frame and opens every session for the peer's public address to the local address instead. It treats everything that arrives from the local address as coming from the public address. Records, receipts, gossip and the dynamic puzzle (Ch2 §2.2.1) keep the public address. No other peer sees the local one.
7.  **Expiry.** A node drops a confirmed path after $\tau_{\text{local}} = 60$ s without a frame from the peer, and holds at most 64 paths.
8.  **First contact.** A node has a plain frame or a session request for a peer behind its own NAT, and no path is bound. The node holds the item and sends the punch of rule 1. It holds at most 8 items per peer for at most $300$ ms. When the path binds, the items go over it. When the time ends first, they go to the public address, and the node holds nothing for that peer for $\tau_{\text{local}}$. Without this rule every first query to such a peer is lost, and a join behind a shared NAT takes about 1.5 s longer.

A peer behind a carrier-grade NAT shares its public IP with strangers. Their local addresses do not route to each other, so the `PING` of rule 3 is lost and both sides fall back to the ordinary punch.

## What the local address reveals

The requester's local address reaches two parties: the referrer and the target. The referrer already knows the requester's public IP. The address tells it the layout of the requester's home network (for example `192.168.1.23`), which is the same disclosure a WebRTC host candidate makes. A node that does not accept this sets `local_path = false`, sends no local address, and loses relaying inside its own network.

## Abuse

A hostile referrer can append any private address to a forward. The target then sends one `PING` to that address. The limits:

*   The target answers a forward only from a guardian it registered with or a peer it holds a session with (App D §D.4.14).
*   One `PING` per requester NodeID per second, at most 64 requesters per second.
*   The `PING` has a fixed layout and carries nothing the referrer chose.
*   The sender of the forward sees no answer, so the `PING` does not scan the target's network for it.
*   The unconfirmed path diverts only traffic for one public address behind the target's own NAT, for at most $2$ s.

A host on the same network that replays a peer's signed `PING` from its own address can make the requester bind the path to itself. The session handshake proves the NodeID (App D §D.4.3), so the host gains a dropped connection and no data. A host on the local network can already do this by other means.
