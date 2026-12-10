# Instance configurability implementation target

Status: implemented 2026-12-08; broader cross-client/release acceptance remains open.
The form, bundles, profiles and daemon implement this target. It uses the user's
reference screenshot with WireGuard and authenticator settings excluded for now.

## Basic options

Keep every currently editable InstanceForm setting visible in the basic form:

| Existing option | Purpose / reference mapping |
| --- | --- |
| Name | Instance display name |
| Description | Instance description |
| Endpoint | External hostname/IP used by VPN clients; separate from local Bind Address |
| Port | OpenVPN listening port |
| Subnet | Screenshot's Virtual Network |
| Allowed destinations | Explicit route allowlist and firewall access policy |
| DNS servers | Screenshot's DNS Server; retain support for multiple addresses |
| Max clients | Screenshot's Max Clients |
| Keepalive interval | Screenshot's Ping Interval |
| Keepalive timeout | Screenshot's Ping Timeout |

Source of truth for this baseline: webapp/src/control/forms.py, InstanceForm.
Do not duplicate these controls in the advanced section or replace existing values
with the screenshot's examples.

## Advanced Options

Create/edit forms have an **Advanced Options** disclosure button using native HTML
details/summary, keyboard accessible without JavaScript. Its section is collapsed
by default and contains the following additional controls. Existing fixed runtime
behavior is the baseline; making a behavior configurable requires actual support
through the full webapp-to-daemon pipeline.

| Additional option | Implementation target |
| --- | --- |
| Protocol | UDP by default or TCP, with matching server/client grammar. Standard Compose publishes both protocols; existing deployments must update their own publications. |
| Bind Address | Optional daemon-local listener address; empty retains current all-interface binding. Keep independent of external client Endpoint. |
| Enable IPv6 | Off by default; derives fd42:HHHH:LLLL::/64 from the IPv4 pool address, with IPv6 client addressing, approved routes and firewall/NAT. Deployment forwarding/reachability is required. |
| DH Param Bits | Automatic dh none by default; optional 2048/3072/4096-bit FFDHE parameters in dh.pem, with matching server/client TLS group selection. This does not set ECDHE curve size. |
| Encryption Cipher | Validated supported data-cipher selection/policy, reflected in server and client configurations; retain current cipher policy by default. |
| Hash Algorithm | Explicit SHA-256/384/512 enables control-channel tls-auth with a private per-instance key and matching client profiles. GCM authenticates data independently; default preserves existing behavior. |
| DNS Search Domain | Validated search suffix supplied to supported clients. |
| Tunnel MTU | Optional tunnel-interface MTU, consistently applied to server/client configuration. |
| MSS MTU | Optional TCP segment-size adjustment for traffic inside the tunnel. |
| Fragment MTU | Optional OpenVPN UDP fragmentation threshold, validated against transport and MTU settings. |
| Allow Multiple Devices | Configurable per-user simultaneous-device policy; preserve separate per-device certificates and current behavior when unset. |
| Max Devices | Per-user simultaneous-device cap, distinct from instance-wide Max Clients; coordinate with Allow Multiple Devices and enforce at connection time. |
| Enable Debugging Output | Opt-in diagnostic verbosity with bounded output and protection of credentials/peer information; off by default. |
| Block Outside DNS | Optional supported-client DNS leak prevention; validate DNS reachability and document platform scope. |
| Inter-Client Routing | Optional communication between clients of the same instance, enforced in routing/firewall; preserve current client isolation by default. |
| Multihome | Optional UDP listener behavior for multiple local/external addresses; validate with binding and address-family settings. |
| Allow Attached Network Routing | Default off; preserve blocking for all directly attached networks unless enabled, then allow only approved destinations. See the dedicated network-policy target. |

Device caps use the private Unix management interface and certificate-bound user
mappings. Debugging exposes counters, not raw peer output. Block Outside DNS targets
Windows OpenVPN clients; other clients ignore the unsupported option. Broader
client/DNS acceptance remains release work. WireGuard/authenticator controls are excluded.

The screenshot's **Restrict Routing** overlaps existing Allowed destinations and
mandatory firewall enforcement. Keep that protection rather than add a duplicate
control that silently disables the allowlist. It remains separate from the new
attached-network exception.

## Form behavior and delivery

- The reveal button must be keyboard accessible, report expanded/collapsed state,
  and toggle the section without submitting the form. Fit the existing
  server-rendered UI and content-security policy.
- Collapse the section on initial create/edit. Automatically reveal it when an
  advanced field has a validation error. Keep errors attached to their fields.
- Collapsing the section must preserve entered values. Basic-only edits must
  preserve previously saved advanced settings; absent fields must not silently
  reset them. New/unset values retain current behavior, except explicit new opt-ins
  default off as specified above.
- Persist validated settings in the DB and revisioned bundles, with matching daemon
  validation, permitted OpenVPN grammar, profiles and firewall changes. Keep unknown
  or unsupported values rejected; do not expose decorative controls with no effect.
- Preserve instance-local application/restart behavior, revocation enforcement,
  private control API protection and subnet/port reservations. Include these settings
  in durable daemon snapshots so offline recovery retains the same policy.
- Public Endpoint and router/host port forwarding remain operator controlled.
  Advanced controls do not implicitly publish container ports or attach networks.

## Acceptance

Verify basic fields remain visible; advanced fields start hidden and can be toggled
without losing input or submitting; advanced validation errors become visible; and
editing basic fields preserves existing advanced values. Check keyboard operation
and initial collapsed state on both create/edit forms.

Basic-only configurations retain current behavior. Rejected changes must produce
safe, specific UI errors and must not partially apply a snapshot. The outstanding
field propagation checks are specified below; broader runtime/platform acceptance
is separate release work.
Run the dedicated attached-network allow/deny and offline-persistence scenarios in
the [project plan](project-plan.md#planned-allow-attached-network-routing).

## Open task: field-to-configuration propagation checks

- [ ] Check every editable Basic and Advanced option against its intended output.

For each text/number/select field, enter one representative valid non-default value
through the management form and assert that the exact value reaches its intended
configuration output. For each checkbox, check both on and off: assert the expected
true/false policy value or presence/absence of its corresponding directive. Use a
few compatible configurations where options cannot be combined.

Compare explicit expected values against the daemon's accepted saved policy and
generated server.conf, as applicable. Check client-profile settings such as Endpoint
in the generated profile, and management-only Name/Description in saved metadata;
do not require invented OpenVPN directives for fields that belong elsewhere. Include
policy-only controls such as Inter-Client Routing and Allow Attached Network Routing,
and the enabled Block Outside DNS directive. Verify generated key/material references
without printing private contents.

Completion requires a field checklist showing an explicit assertion for all ten
basic and seventeen advanced controls. Existing tests may satisfy individual entries;
add the missing propagation assertions. This task checks field/value delivery only.
It does not require every algorithm/size choice, exhaustive option combinations,
traffic/packet behavior, Windows DNS enforcement, or another restart/failure matrix.
