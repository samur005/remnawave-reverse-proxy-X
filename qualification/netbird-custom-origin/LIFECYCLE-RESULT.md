# Custom fixed-origin NetBird full isolated lifecycle proof

**No production gate, installer manifest, default branch, release or existing peer changes.**

## Exact qualifying artifacts
- Upstream v0.86.1 commit `dbbf6a730b75af45b6b62b0805b5ed6b14f14048`.
- Source-only candidate `5412ed40e27b86ed111447a6a50dabe74169cce3`, derived from exact passing TLS transport proof.
- GitHub Actions [52455424449](https://github.com/samur005/remnawave-reverse-proxy-X/actions/runs/52455424449), job 162271349408, actual success.
- Full patched custom Linux amd64 client SHA256 `849016d34b85a1989fd3afcb26911b0ca8e6a54b08acd340f56458f61d619e86`; stock combined server SHA256 `55dd01d6caf38604c1be023c9fd77d35dff1fed354cd5107490944ff55ca62ca`. Built directly from pinned upstream and exact patch; two independent builds reproduced both hashes. No binaries published.
- Actual independent daemon processes with private configuration/state/log mounts and Unix sockets, separate Linux peer network namespaces and isolated stock combined-server namespace. No manager default route/uplink/IP forwarding; host not used as a third relay. Real trusted fixture TLS and one-off setup keys generated on the disposable server; no user cloud account or production host.
- The stock combined server always advertises local STUN on 3478. Fixed mode accepts only the approved host's exact stock local STUN URI and strips it before any engine update; all foreign STUN and all TURN remain rejected. Actual packet capture saw zero STUN packets; TLS relay traffic saw positive TCP/443. The stock manager requires `NB_DISABLE_GEOLOCATION=true` for isolated no-egress fixture (otherwise its initialization attempts an external GeoLite HEAD download despite disableGeoliteUpdate), verified exact upstream setting. No client egress policy loosened.

## Runtime result
Exact markers:
- `ACTUAL_PINNED_STOCK_COMBINED_MANAGER_TLS_BOOT_PASS`
- `ACTUAL_PEER_DAEMON_SOCKET_PASS` both peers
- `ACTUAL_PEER_MANAGEMENT_SIGNAL_ROUTES_PASS` both peers (canonical route/DNS snapshots preserved)
- `ACTUAL_TWO_UNIQUE_SETUP_KEY_REGISTRATIONS_PASS`
- `ACTUAL_TWO_PEER_TLS_WEBSOCKET_RELAY_OVERLAY_TCP_PASS`
- `ACTUAL_FORCE_RELAY_NO_STUN_PACKETS_PASS 0`
- `ACTUAL_RECONNECT_NO_REREGISTRATION_PASS` same two peer IDs and overlay IPs after down/up, no setup key reused
- `ACTUAL_FOREIGN_ADVERTISED_STUN_FAIL_CLOSED_PASS` actual server restarted with malicious foreign STUN advertisement; no overlay and previous route/DNS preserved
- `ACTUAL_WRONG_TLS_IDENTITY_FAIL_CLOSED_PASS` actual server on fixed IP with wrong TLS name; no overlay and prior routes/DNS preserved
- `ACTUAL_CUSTOM_CLIENT_FULL_LIFECYCLE_PASS`

Direct application TCP underlay peer-to-peer was deliberately unreachable; successful actual overlay TCP therefore ran via management's allowed TLS WebSocket relay. Exact earlier proof run 52452675933 additionally tested wrong/alternate gRPC and relay endpoint, insecure scheme, wrong TLS identity, relay redirect and config-level hostile relay/TURN/flow/metrics rejection; actual no-egress TLS handshakes passed.

## Remaining release prerequisites
This proves a narrow custom Linux amd64 client in an isolated three-netns lifecycle. It does not prove an integrated Remnawave wizard, actual pinned remote SSH operation, real systemd service installation/restart and per-daemon egress policy of the custom client together, actual backend container overlay/public-path health, rollback/journal/credential lifecycle, independently signed custom-client packaging, ARM64 custom-client compatibility or existing-client migration. No arbitrary Cloud/self-host management origins or endpoint sets are supported.

Before enabling JOIN, integrate the explicitly approved fixed origin ownership/identity contract, independently audit all ancillary/control/peer endpoint paths and ensure strict per-daemon egress remains fail-closed on every startup under the actual custom client. Exercise real isolated SSH targets and backend container, actual route/DNS/public TCP and panel/API health, unique setup key delivery and removal, failure/recovery, preserving preexisting peers. Build/sign/pin the exact custom package and test installation from the same manifest and actual update rollback. Keep INSTALL-only mode for existing users until this separate qualification is completed. No production deployment is authorized by this test.
