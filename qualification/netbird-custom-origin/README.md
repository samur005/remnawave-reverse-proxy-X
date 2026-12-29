# Custom pinned NetBird fixed-origin transport proof — no release

## Exact inputs and evidence

- Upstream v0.86.1 commit `dbbf6a730b75af45b6b62b0805b5ed6b14f14048`.
- Source-only proof commit `cf80a384359228cf778c01925c5c5705a2e7a697` in the Remnawave installer repository. All files under `qualification/netbird-custom-origin/`; no production dispatch, installer manifest, package or gate changes.
- CI [52452675933](https://github.com/samur005/remnawave-reverse-proxy-X/actions/runs/52452675933), job 162262343526: exact upstream clone and patch of six real source files; actual internal and QUIC packages compile. Runtime tests ran in a disposable GH-hosted Linux network namespace with no external default route and deliberately wrong FQDN mapping. The public-form test IP is bound only to loopback in that isolated namespace, not reached externally. No real account or user host enrollment.
- Actual gRPC TLS health handshake through the patched management and signal transport, and actual WebSocket TLS relay handshake through the patched relay transport, passed. Wrong TLS hostname, insecure/control endpoint, wrong origin/port, redirects and prohibited advertised STUN/TURN/flow/metrics rejected by the tests. Runtime markers:
  - `EXACT_UPSTREAM_ADVERTISED_CONFIG_AND_DIALERS_BUILD_PASS`
  - `ACTUAL_PINNED_TLS_GRPC_MANAGEMENT_SIGNAL_HANDSHAKE_PROOF_PASS`
  - `ACTUAL_PINNED_TLS_WEBSOCKET_RELAY_HANDSHAKE_PROOF_PASS`
  - `ACTUAL_PINNED_MANAGEMENT_SIGNAL_AND_WSS_PROOF_PASS`
- Earlier stock confined daemon accepted fixed IP/private DNS and zero forbidden canary packets but did not enroll (timeout 124, management/signal/overlay false, server peer count 0). The targeted redacted handshake/syscall diagnostic was stopped by Docker Hub 429 before fixture startup in run 52452021482. Therefore stock login failure root cause remains unconfirmed; do not claim that bypassing the stock root socket-mark dialer fixes actual registration.

## What the proof implements

The dedicated proof has no unconfigured fallback: require explicitly approved single public IPv4 plus one canonical self-hosted DNS name. Management and signal gRPC permit only exact TLS FQDN:443, pass through to the fixed literal IPv4 at the actual TCP dial, retain the approved TLS identity/SNI and system trust, preserve sweeper's outer registration/wrapping. Management/signal gRPC cannot use an insecure or arbitrary ancillary component. This proof uses standard direct control dial rather than the stock root socket hook; actual route/mark behavior must be independently verified before use.

The actual WebSocket relay transport validates the advertised secure relay origin and optional stock IP/SNI substitution, dials fixed approved IPv4 and preserves TLS hostname/HTTP Host. Redirects are refused. QUIC relay is explicitly disabled in this narrow TLS-WebSocket proof, not silently switched to insecure transport. Only force-relay mode is contemplated; peer WireGuard transport implementation itself is unchanged, but no actual peer tunnel was demonstrated by this proof.

Initial and dynamic NetBird control-config validation reject absent mandatory signal/relay settings, insecure/foreign signal, foreign relay URL/port, STUN/TURN, flow and enabled metrics. Relay overrides must validate. This is a narrow known self-hosted control/relay environment; dynamic Cloud/foreign endpoint lists are not supported. It requires a management server intentionally configured to advertise only the approved TLS signal and WebSocket relay, without external STUN/TURN/flow/metrics. Actual server configuration ability, defaults, lifecycle and subsequent advertised endpoint updates have not yet been qualified.

## Explicit limits and next gates

The successful tests prove the patched real upstream transport entrypoints against local TLS test servers, not a full custom NetBird binary, genuine management setup-key login, signal protocol, relay traffic, or two-peer overlay. No JOIN gate can be opened. Before any production use:

1. Build/package the full exact custom client for supported architecture, pin its signature/digest, and audit every additional dial path and management-advertised endpoint including peer relay IDs, relay manager candidates, peer networking, updater/telemetry/remote jobs, authentication/IdP and cache restore. Ensure no environment fallback or arbitrary raw sockets. Keep per-daemon kernel egress defense in depth and prove effective on every startup; do not allow global firewall/DNS/routes changes.
2. Provision a disposable trusted fixed self-hosted server explicitly serving all mandatory allowed endpoints at the same IP/FQDN over authenticated TLS; no arbitrary external management or Cloud account. Establish actual login/signaling/relay sessions with one-off keys, and verify invalid setup key, wrong cert/origin, malicious dynamic configuration and DNS rebinding are rejected before any forbidden packets. Use exact redacted diagnostics, no keys/log bodies.
3. Real two independent systemd peers, pinned SSH host identity, force-relay proof of overlay application TCP from actual Remnawave backend, preserved old public TCP/health and original route/DNS hashes, rollback and credential/marker cleanup, reconnect and daemon service restart. Verify legitimate peer transport is preserved without any widened control egress.
4. Only after full integration and negative tests review the dedicated installer/UI contract, operation journal, rollback of unit config and explicit allowlisted fixed origin ownership. Preserve existing installed or connected peers. Keep JOIN gate disabled until this evidence exists and is independently reviewed.

No production, default branch, releases, or existing peers changed. The current safe mode remains INSTALL-only.
