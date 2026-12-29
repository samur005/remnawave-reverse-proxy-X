# Fixed self-hosted NetBird JOIN prototype — release blocked

This is an isolated source/lab candidate, **not** a supported production feature.
The existing INSTALL-only AMD64/ARM64 wizard remains unchanged. Do not add this
module to the installer manifest or set either JOIN gate.

## Scope under evaluation

- One operator-approved fixed public IPv4 and one canonical self-hosted HTTPS FQDN.
- Management, signal, relay, STUN/TURN/control-plane services must be intentionally
  served by that same public address (prefer one TLS reverse proxy on TCP 443).
  The operator must control and trust this self-hosted server and its TLS identity.
  Cloud endpoints, load-balanced dynamic IPs, extra control-plane destinations,
  certificates without the correct hostname and arbitrary DNS are out of scope.
- Only newly wizard-installed, disconnected NetBird clients; existing peers never
  modified. Explicit per-target approval, distinct one-off setup keys. Force relay;
  remote jobs disabled; default/client/server routes and host DNS not modified.
- Render a *daemon-local* systemd IP allow/deny policy, private read-only hosts,
  resolver/nsswitch files and reduced capabilities/address families. No host-global
  route, DNS, or firewall changes. An unknown/unsupported unit, kernel or enforcement
  state must cause refusal before any credential or registration action.

The systemd cgroup policy permits the fixed address only; it does **not** by itself
limit approved-address ports, cryptographic protocols, or identities. Require the
trusted self-hosted server to advertise only intended TLS endpoints and independently
qualify their actual connections. Do not accept arbitrary self-hosted operators or
treat a post-connect status as a pre-connect restriction. Stock client relay/control
dialers must not be able to bypass the cgroup, including any raw socket, subprocess,
control protocol update, DNS retry/reconnect, or alternate address-family path.

## Evidence and blockers

- Source at 34ec61fd1f10f26058f6f058113833c125c1c014. Actual GH-hosted installer full
  host suite passed 303/303, focused 2/2 (many input cases). Run 52450106505 job
  162253865411, and run 52450409972 job 162254887185.
- Actual installed pinned NetBird daemon started under the candidate policy.
  Host DNS deliberately resolves the management name to a different isolated
  RFC5737 address. The service-local hosts policy resolved to the approved
  fixture address. Allowed TCP succeeded, forbidden loopback and alternative
  address TCP/UDP attempts from actual service ExecStartPre reached **zero**
  independently validated canary listeners. Existing route/DNS hash and global
  resolver files unchanged. Runtime marker
  ACTUAL_DAEMON_CGROUP_ADDRESS_AND_PRIVATE_DNS_PASS.
- Exact stock CLI supports force-relay and allow-remote-jobs flags. Actual JOIN
  under confinement did not succeed: command exit 124 after the bounded timeout.
  No qualified registration, management/signal/relay status or overlay data path.
  The isolated signed Debian second kernel guest previously reached multi-user
  and SSH service active, but QEMU port-forward banner timed out.
- This is therefore **not** a qualified end-to-end policy or user-facing JOIN.

## Additional release prerequisites

1. Independently prove kernel egress/ingress filters are actually installed for the
   exact daemon and all children, not merely declared in a unit. Enforce fail-closed
   on every startup/restart, kernel capability change, drop-in collision and
   unqualified host. Use startup guard plus actual allow/deny canary test. Prove
   no global resolver/firewall/routing change; preserve current connected clients.
2. Confirm configuration identity, actual TLS authentication, management/signal/relay
   connections, advertised control endpoint rejection and reconnect under malicious
   split DNS, mixed DNS, DNS rebinding and alternate private/metadata IPs. Observe
   actual zero forbidden packets, not just command failure.
3. Real independent systemd peers, pinned SSH target identities, actual one-off keys,
   force-relay traffic proof from the backend container, original TCP path and health
   preserved. Verify no residual key, invalid-key rollback, daemon restart,
   persistent policy intact and exact route/DNS hashes preserved.
4. Only integrate after the fixed mode's concrete setup and rollback lifecycle pass;
   if stock NetBird needs unrestricted loopback/raw or control-plane address freedom,
   do not loosen the guard to make a test green. Instead consider a separately
   pinned custom NetBird client with dial-level endpoint authorization, or leave
   JOIN disabled and continue to offer INSTALL-only mode.

Sources: pinned NetBird v0.86.1 [force relay CLI](https://github.com/netbirdio/netbird/blob/v0.86.1/client/cmd/system.go),
[management/signal connections](https://github.com/netbirdio/netbird/blob/v0.86.1/client/internal/connect.go),
[dynamic STUN/TURN/relay configuration](https://github.com/netbirdio/netbird/blob/v0.86.1/client/internal/engine.go);
systemd [unit-scoped IPAddressAllow/Deny](https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control)
and [BindReadOnlyPaths](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec).

## Same-address authoritative DNS fallback (final variant)

Source-only candidate `94cfbc731abfa3d941de08d8ca7f6066e85c69f4` keeps the exact same IP cgroup boundary. Unit-local resolver now points to the one approved management IP; administrator would have to provide nonrecursive authoritative DNS for the one approved FQDN on that IP, with no global DNS changes. Daemon force-relay is also enforced via environment. No additional IP permission is granted.

Actual run [52451331785](https://github.com/samur005/remnawave-reverse-proxy-X/actions/runs/52451331785) job 162257897696: 303/303 full host tests and 2/2 focused. Real daemon unit passed allowed same-IP DNS, private resolver, route/DNS and canary negative checks. Observed 22 daemon connect syscalls to the approved isolated address, 0 to denied fixture address and 0 loopback. No forbidden canary packets. Nevertheless JOIN exited 124; management=false, signal=false, overlay=false, actual management API peer count=0. Repeated diagnostic run 52450800878 had the same no-registration failure without DNS fallback. The stock mode remains unqualified. Do not loosen egress to obtain successful enrollment and do not turn on JOIN. A custom pinned client with verified dial-level destination and TLS identity policy, including relay/STUN/TURN and dynamically advertised endpoint types, is the next separate engineering approach.
