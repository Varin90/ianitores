# Instance configuration reference

Status: implemented 2026-12-08.
The form, bundles, profiles and daemon implement these controls. The mapping uses the user's
reference screenshot with WireGuard and authenticator settings excluded.

## Basic options

Every basic InstanceForm setting remains visible in the form.
The form also includes the daemon assignment, fixed after instance creation;
see [daemon management](daemon-management.md).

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

The source of truth is InstanceForm in webapp/src/control/forms.py. Screenshot
examples do not set the defaults. Basic controls appear once in the form.

## Advanced Options

Create/edit forms have an **Advanced Options** disclosure button using native HTML
details/summary, keyboard accessible without JavaScript. Its section is collapsed
by default and contains the following additional controls. Settings pass through
the typed webapp-to-daemon pipeline.

| Additional option | Behavior |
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
| Allow Attached Network Routing | Default off; preserve blocking for all directly attached networks unless enabled, then allow only approved destinations. The control API and VPN-pool overlap checks remain protected. |

Device caps use the private Unix management interface and certificate-bound user
mappings. Debugging exposes counters, not raw peer output. Block Outside DNS targets
Windows OpenVPN clients; other clients ignore the unsupported option.
WireGuard/authenticator controls are excluded.

The screenshot's **Restrict Routing** overlaps existing Allowed destinations and
mandatory firewall enforcement. The allowlist remains mandatory. Attached-network
routing is a separate explicit exception.

## Form behavior and delivery

- Native disclosure is keyboard accessible and toggles the section without
  submitting the form, within the server-rendered UI and content-security policy.
- The section starts collapsed on create/edit and opens for advanced validation
  errors. Errors stay attached to their fields.
- Collapsing preserves entered values. Basic-only edits preserve saved advanced
  settings. New/unset values retain the documented defaults.
- Validated settings persist in the DB and revisioned bundles, with corresponding
  daemon validation, permitted OpenVPN grammar, profiles and firewall policy.
  Unknown or unsupported values are rejected.
- Instance-local application/restart behavior, revocation enforcement, private
  control API protection and subnet/port reservations remain enforced. Durable
  snapshots retain configuration and policy for offline recovery.
- Public Endpoint and router/host port forwarding remain operator controlled.
  Advanced controls do not implicitly publish container ports or attach networks.

## Validation evidence

Historical component tests covered basic visibility, initially collapsed advanced
controls, advanced-error disclosure, hidden-value preservation, generated profiles
and safe delivery messages. The Docker traffic pipeline exercised attached-network
default rejection, explicit opt-in, safe disabling and offline policy persistence,
alongside selected UDP/TCP/IPv6 and advanced settings. Those checks do not establish
an explicit requested-value assertion for every field.
