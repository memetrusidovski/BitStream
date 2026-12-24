# 4. Address Cookies

A plain-UDP source address is a claim. The dynamic puzzle (§2.2.1) shows that the sender spent work for an address, not that the sender receives packets there. An attacker can solve the puzzle for the address of a victim and send requests in the victim's name. Three attacks follow, and the cookie closes all three:

*   **Amplification.** A `FIND_NODE` or `GET_PEERS` answer is several times the size of the request, and the answer goes to the victim.
*   **False state.** A `REGISTER_PEER` or `JOIN` in the victim's name makes other nodes store and dial the victim's address.
*   **Replay.** A captured request stays valid, because the Validation Block names no receiver and no time limit.

## The Rule

A node serves the requests below only if the sender has shown that it receives packets at its source address:

`JOIN`, `REGISTER_PEER`, `GET_PEERS`, `FIND_NODE`, `FIND_VALUE`, `STORE_RECORD`, `PUNCH_REQUEST` (both forms).

A sender shows this in one of two ways: an open QUIC session with the node, or a valid cookie. `FIND_NODE` has one exception, given below. `PING` and `PROBE` need neither. Their answers are smaller than the request and leave no state.

## The Exchange

```text
Requester                                Responder
    |  GET_PEERS                              |
    |---------------------------------------->|   no cookie: no answer, no state
    |                             COOKIE [8B] |
    |<----------------------------------------|
    |  COOKIE_ECHO [8B][GET_PEERS]            |
    |---------------------------------------->|   cookie valid: serve the request
    |                      GET_PEERS response |
    |<----------------------------------------|
```

The responder answers a request without a valid cookie with `COOKIE` (Appendix D §D.4.21) and does nothing else. `COOKIE` is 12 bytes on the wire, smaller than every request. The requester repeats the request inside `COOKIE_ECHO`, and keeps the cookie for later requests to the same responder.

**`FIND_NODE` without a cookie gets a short answer.** A lookup asks a new contact at every step, and a full exchange at every step adds a round trip to each. The responder therefore answers a `FIND_NODE` from an unproven address with two frames: `COOKIE`, and a `FIND_NODE_RESPONSE` cut to the nearest records that fit. The two frames together are no larger than the request. That is three IPv4 records or two IPv6 records. The lookup goes on with those records, and the repeat with the cookie brings the full answer. `FIND_NODE` leaves no state for its sender, so the short answer gives an attacker nothing.

A responder also sends `COOKIE` together with every `PONG` and every `PROBE_RESPONSE`. A node that sent `PING` or `PROBE` first therefore pays no extra round trip. The two frames together stay smaller than the `PING` or `PROBE` that drew them.

## The Cookie

```python
COOKIE_EPOCH = 30  # seconds

def cookie(secret, epoch, ip, port):
    # ip is 16 bytes; an IPv4 address is written as an IPv4-mapped IPv6 address
    return blake3(secret + u64_be(epoch) + ip + u16_be(port))[:8]

def cookie_valid(c, secret, now, ip, port):
    epoch = now // COOKIE_EPOCH
    return c in (cookie(secret, epoch, ip, port), cookie(secret, epoch - 1, ip, port))
```

*   **The responder keeps no state per requester.** The secret is 32 bytes known only to the responder. The epoch counts the responder's own clock, so the two nodes need no common time.
*   **A cookie is valid for 30 to 60 seconds.** A captured `COOKIE_ECHO` is useless after that time, and useless at once from any other address.
*   **A stale cookie costs one round trip.** The responder answers `COOKIE_ECHO` with a stale cookie the same way as a request with none.

## Requester Rules

*   Accept `COOKIE` only from an address a plain-UDP request went to in the last 5 seconds. An answer does not count: it goes to an unproven address. An attacker that cannot read the path cannot set a cookie at will.
*   Repeat each request once per `COOKIE`. A second `COOKIE` for the same request repeats nothing, so two nodes cannot loop.
*   Keep a bounded number of cookies and of requests to repeat.

## Limits

An attacker that reads the path between two nodes can read the cookie and use it from the requester's address. The cookie raises the cost of the three attacks from "send one packet" to "read the victim's traffic". An attacker with its own address gets its own cookie. The cookie does not limit what a real peer can ask; the rate limits and table bounds do.
