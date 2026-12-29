# NetBird JOIN security qualification status (pinned client v0.86.1)

JOIN remains disabled. INSTALL is an independent capability; these changes do not alter its qualification or release pins.

## What this candidate changes

Before a new JOIN plan is saved, before any target is changed on apply, and again on the joining host before creating the operation marker or setup-key file, check that **all** A/AAAA results are globally routable, unscoped and not transition/translation addresses. Reject missing, mixed public/private, multicast, loopback, metadata, CGNAT, mapped, link-local, NAT64/6to4/Teredo and malformed destinations. Already connected peers are not checked or changed by these new checks. No host DNS resolver configuration or routing/firewall settings are changed.

This closes the observed split-horizon preflight gap, **not** DNS rebinding. A later resolver result in the daemon can differ. The preflight must never be used to set JOIN_RELEASE_VERIFIED.

## Why an exact outbound binding cannot be established by the current wrapper

Inspect the pinned upstream sources:

- [client/internal/connect.go](https://github.com/netbirdio/netbird/blob/v0.86.1/client/internal/connect.go) — management's configured Host is passed to its own gRPC client; signal client uses the URI delivered in NetBirdConfig; relay URLs/tokens are parsed from LoginResponse.
- [client/internal/engine.go](https://github.com/netbirdio/netbird/blob/v0.86.1/client/internal/engine.go) — later management updates replace STUN/TURN and relay configurations. Those fields may change after initial JOIN.
- [shared/management/client/grpc.go](https://github.com/netbirdio/netbird/blob/v0.86.1/shared/management/client/grpc.go) and [shared/signal/client/grpc.go](https://github.com/netbirdio/netbird/blob/v0.86.1/shared/signal/client/grpc.go) — independent client dialing, not using the wrapper's socket.getaddrinfo.
- [Official NetBird ports/firewalls documentation](https://docs.netbird.io/about-netbird/ports-and-firewalls) — control-plane management, signal and relay endpoints, plus STUN/TURN; peer traffic and public control endpoints must not be conflated.

A shell-level DNS precheck, TLS probe, /etc/hosts modification, HTTP proxy environment or management URL restriction alone does not constrain every later gRPC/relay/STUN/TURN dial. TLS authenticates the certificate identity, not the public address of every connection, and does not replace egress policy. Network names may change, and a management service can advertise different endpoints or protocols. Arbitrary self-hosted JOIN, and even Cloud JOIN with arbitrary setup keys/configuration, must remain unavailable until enforceable policy is shown.

## Narrow future mode

An externally administered, isolated, trusted management environment, explicitly approved by the operator, with mandatory control-plane egress enforcement for management, signal, relay, STUN/TURN and any advertised ancillary endpoints. Permit only expected public destinations and secure transports while preserving legitimate authenticated overlay peer paths. Resolve/validate and bind at actual dial time or keep a separately enforced fail-closed egress boundary that continues to constrain subsequent reconnection/config updates. Never alter remote host's working defaults or weaken TLS, SSH host authentication or existing access policies. A stock NetBird binary and this wrapper alone do not currently establish this boundary.

Alternative: implement and review a custom NetBird client integrating endpoint authorization and address binding inside the dialers and management update processing. Verify all enabled ancillary endpoint classes, and reject any unsupported endpoint source before dialing. This is a separate upstream-pinned client build and qualification effort, not a toggle in this installer.

## Required independent tests before enabling JOIN

1. Real two-peer systemd environment, exact pinned clients and TLS management, unique setup keys, pinned SSH host identity; verify registration, bidirectional overlay TCP and the original public control path from actual panel container; panel health and previous routes/DNS unchanged.
2. Reject mixed/public-private DNS on any target before all writes, stale DNS plan, rebind before initial dial and subsequent reconnect, redirected and management-advertised private/wrong-origin signal/relay/STUN/TURN and ancillary endpoints. Verify using network observation that no prohibited outbound packets occur, not merely a failed status.
3. Wrong/untrusted TLS certificate and identity; proper valid TLS success. Reject invalid setup key, preserve existing peer, clean temporary key/operation marker, restore original routes/DNS and verify the public path after rollback.
4. Real supported architectures and package/version integrity. Only qualify what passes; do not modify production route/DNS/firewall, installer release gates or publish on the basis of fixture-only overrides.

The existing local isolated real TLS setup-key proof covered the lower-level JOIN command and state, not the complete actual two-peer, end-to-end control-plane endpoint policy. The new DNS guard is defensive preflight and the gate remains false.
