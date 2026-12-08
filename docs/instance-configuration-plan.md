# Instance configurability implementation target

Status: planned, requested 2026-12-08. This defines future configuration work;
the current form and daemon behavior have not changed. The target uses the user's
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

Add an **Advanced Options** button to create/edit forms. Its section is collapsed
by default and contains the following additional controls. Existing fixed runtime
behavior is the baseline; making a behavior configurable requires actual support
through the full webapp-to-daemon pipeline.

| Additional option | Implementation target |
| --- | --- |
| Protocol | OpenVPN transport selection; retain UDP by default. TCP needs listener, reservation, publication and profile support before being selectable. |
| Bind Address | Optional daemon-local listener address; empty retains current all-interface binding. Keep independent of external client Endpoint. |
| Enable IPv6 | Optional IPv6 addressing, routing, profiles and firewall support; off by default. Implement the whole data path before enabling the control. |
| DH Param Bits | Optional finite-field DH parameter size where applicable. Current generated configuration uses dh none; keep that default and do not imply this controls ECDHE. |
| Encryption Cipher | Validated supported data-cipher selection/policy, reflected in server and client configurations; retain current cipher policy by default. |
| Hash Algorithm | Validated authentication digest where applicable; explain that AEAD/GCM authenticates data without a separate data-channel digest. Screenshot SHA-1 is not a requested default. |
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
  in planned durable daemon snapshots so offline recovery retains the same policy.
- Public Endpoint and router/host port forwarding remain operator controlled.
  Advanced controls do not implicitly publish container ports or attach networks.

## Acceptance

Verify basic fields remain visible; advanced fields start hidden and can be toggled
without losing input or submitting; advanced validation errors become visible; and
editing basic fields preserves existing advanced values. Check keyboard operation
and initial collapsed state on both create/edit forms.

Test defaults and advanced-setting round trips on SQLite and MySQL. Verify generated
server/client configurations and actual daemon behavior for every added capability,
including TCP/IPv6/device limits and platform-specific DNS behavior before those
controls ship. Basic-only configurations retain current behavior. Rejected changes
must produce safe, specific UI errors and must not partially apply a snapshot.
Run the dedicated attached-network allow/deny and offline-persistence scenarios in
the [project plan](project-plan.md#planned-allow-attached-network-routing).
