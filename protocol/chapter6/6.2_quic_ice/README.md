# 6.2 QUIC Connection Migration & ICE

This subchapter breaks down the algorithm used to migrate live video sockets across physical network transitions (like WiFi to Cellular) without buffering.

## Deep Dive Topics:
*   [1. Candidate Gathering](1_candidate_gathering.md): STUN/ICE bidirectional probing loops.
*   [2. 64-bit ConnID Migration](2_64bit_connid_migration.md): Seamless physical interface handovers in QUIC.
*   [3. Peers Behind One NAT](3_local_path.md): The local path between two peers that share a public address.
