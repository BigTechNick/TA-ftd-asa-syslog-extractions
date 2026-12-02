# FTD and ASA Syslog Field Extractions Add-on for Cisco Secure Firewall

Version 1.1.5. App ID (folder name): `TA-ftd-asa-syslog-extractions`.

Search-time field extractions for Cisco Secure Firewall Threat Defense (FTD)
and ASA syslog message IDs, sourcetype `cisco:asa`, that neither the Splunk
Add-on for Cisco ASA nor the Cisco Security Cloud app extracts. Install it
alongside either of them: it adds fields and leaves their parsing as it is.

Since 1.1.0 it also fixes CIM mappings of the **Cisco Security Cloud** app's FTD
syslog (`cisco:ftd:syslog`), eStreamer (`cisco:sfw:estreamer`) and ASA session
data, and switches off six of that app's event types that put most firewall
traffic into the wrong data models. See [CIM fixes for the Cisco Security Cloud
app](#cim-fixes-for-the-cisco-security-cloud-app). Without the Cisco Security
Cloud app those settings do nothing.

> Independent project, not affiliated with or endorsed by Cisco. Cisco and
> Cisco Secure Firewall are trademarks of Cisco Systems, Inc. See NOTICE.

## Where to install

| Splunk instance | Install? |
|---|---|
| Search heads (including Splunk Cloud and Enterprise Security) | Yes |
| Heavy forwarders, indexers | No (search-time settings only) |

Requirements:

* FTD or ASA syslog indexed with sourcetype `cisco:asa`, the sourcetype the
  Splunk Add-on for Cisco ASA and Cisco Security Cloud use for these messages
  (Cisco Security Cloud puts only FTD's 430xxx events in `cisco:ftd:syslog`).
* The Splunk Add-on for Cisco ASA or Cisco Security Cloud on the same search
  heads, for the rest of the parsing and the CIM mappings.
* For the CIM fixes: the Cisco Security Cloud app (tested with 4.1.3) on the same
  search heads.

Nothing to configure. The extractions are exported to all apps.

## What it adds

| Message ID | Event | Fields |
|---|---|---|
| 104001 / 104002 / 104004 | Failover: switching to active / standby / OK | failover_unit, failover_state, reason |
| 105003 / 105004 | Failover interface monitoring waiting / normal | failover_unit, interface, monitor_status |
| 105006 / 105007 | Failover link status up / down | failover_unit, link_status, interface |
| 106010 | Deny inbound protocol | vendor_action, direction, transport / protocol_number, src_*, dest_* |
| 106021 | Reverse-path-check deny | vendor_action, transport, src_ip, dest_ip, src_interface |
| 106102 | VPN filter ACL hit | rule, vendor_action, transport, user, src_*, dest_*, hit_count |
| 109201 / 109207 / 109210 | UAUTH entry added, updated, removed | user, assigned_ip, session_id, uauth_result |
| 199016 / 199017 / 199018 | FTD Linux and chassis (FXOS) syslog; sudo; chassis audit | process_name, process_id; sudo: src_user, user, tty, pwd, command; FPRM: fprm_severity, fprm_event; audit: fprm_audit_type, fprm_audit_user, fprm_audit_action, fprm_audit_cause, fprm_audit_id, and user, src_ip, command, session_id, reason for sign-ins, commands and session ends |
| 199022 / 199024 | Configuration backup started / finished | backup_status, backup_time, backup_target |
| 121003 | Chassis telemetry request | telemetry_msg_id, telemetry_message, sse_connector_status, telemetry_blade_config, telemetry_result |
| 202010 | PAT / NAT pool exhausted | reason, nat_pool, nat_pool_ip, nat_port_range, transport, src_*, dest_* |
| 209003 / 209005 | Fragment limits exceeded | reason, fragment_limit, src_ip, dest_ip, transport, fragment_id |
| 209006 | Fragment dropped, queue threshold exceeded | vendor_action, transport, src_ip, src_port, dest_ip, dest_port, src_interface |
| 210005 | LU allocate failure | lu_object, transport, src_*, dest_* |
| 210007 | LU allocate xlate failure | nat_type, transport, src_*, dest_*, src/dest_translated_ip and _port |
| 210022 | LU missed updates | lu_missed_updates |
| 302013 / 302014 (Probe) | FTD "Probe" TCP connection built / torn down (`Built inbound Probe TCP connection ...`), which the add-ons' 302013 / 302014 rules miss | action, direction, transport, session_id, src_* / dest_* (with translated addresses), duration, bytes, reason, ftdx_connection_type |
| 302014 / 302016 (user with . or @) | TCP / UDP teardown whose destination user has a dot or an @ (remote access VPN users such as `LOCAL\jane.doe@example.com`), which Cisco Security Cloud's 302014 / 302016 rule does not parse | action, transport, session_id, src_* / dest_*, src_nt_domain, src_user, dest_nt_domain, dest_user, duration, bytes, reason |
| 302017 / 302018 | GRE connection built / torn down | vendor_action, direction, transport, connection_id, src_*, dest_*, gre_call_id, duration, bytes |
| 302037 / 302038 | IP-in-IP connection built / torn down | vendor_action, direction, transport, connection_id, src_*, dest_*, duration, bytes |
| 305006 | NAT translation creation failed | nat_type, transport, src_*, dest_*, icmp_type, icmp_code |
| 313008 | IPv6-ICMP denied | vendor_action, transport, icmp_type, icmp_code, src_ip, src_interface |
| 317077 / 317078 | Route added / deleted | route_action, route_type, route_network, route_mask, route_next_hop, route_distance, route_metric, route_interface |
| 411001 / 411002 | Interface line protocol up / down | interface, interface_status |
| 410001 | DNS packet dropped | vendor_action, transport, dns_message_type, src_*, dest_*, reason |
| 447001 | ASP punt queue full | queue_name, queue_length, queue_limit |
| 508001 | DCERPC unknown version | reason, dcerpc_version, src_*, dest_* |
| 508002 | DCERPC low endpoint port | dcerpc_endpoint_port, src_*, dest_* |
| 607002 | SIP inspection | sip_action_class, sip_action, sip_type, sip_code, src_*, dest_*, sip_detail |
| 713050 | IPsec connection terminated | group, src_ip (peer), reason, remote_proxy, local_proxy |
| 713257 | IKE phase 1 attribute mismatch | ike_phase, reason, ike_received, ike_configured |
| 713259 | IKE session torn down | group, src_ip (peer), reason |
| 713904 | IKE packet dropped | group, src_ip (peer), ike_message |
| 716164 | SAML relay state integrity failure | reason, src_ip (client) |
| 717004 | PKCS #12 export failed | trustpoint |
| 720027 / 720028 / 720032 / 720037 / 720039 / 720040 | VPN failover status and progression | ha_component, failover_unit, ha_my_state, ha_peer_state, ha_event, ha_op, ha_id, ha_seq, ha_group |
| 721002 / 721003 | WebVPN failover status and progression | ha_component, failover_unit, ha_event, ha_my_state, ha_peer_state |
| 721016 / 721018 | WebVPN session created / deleted | user, src_ip, session_action, webvpn_role |
| 722013 | AnyConnect client (SVC) message | group, user, src_ip, svc_message_id, svc_severity, svc_message |
| 722035 | AnyConnect large packet | group, user, src_ip, packet_size, packet_threshold |
| 750xxx / 751xxx | IKEv2 (except 751025, 751026) | src_ip / src_port (remote peer), dest_ip / dest_port (firewall), ike_username, ike_message, reason |
| 752xxx | Tunnel manager | crypto_map, crypto_map_seq |

`src_*` / `dest_*` = `_interface`, `_ip` and `_port`, where the message has them.

## CIM fixes for the Cisco Security Cloud app

Tested with Cisco Security Cloud 4.1.3 and Splunk Common Information Model 8.8.0.

| Data | Problem in Cisco Security Cloud | Fix |
|---|---|---|
| `cisco:ftd:syslog` action (Network_Traffic, Intrusion_Detection) | Raw FTD values: Allow, Block, Block with reset, Trust, Fastpath, InlineResult Alert / Block; empty on file events | Lookup from the vendor value (`ftdx_vendor_action`) to `allowed` / `blocked`; file events (430004 / 430005) from `FileAction` |
| `cisco:ftd:syslog` src (Network_Traffic, Intrusion_Detection, Alerts) | Aliased from ReferencedHost (the HTTP Host / TLS SNI name, i.e. the destination); empty on most events | Initiator IP (`SrcIP`, `InitiatorIP`) |
| `cisco:ftd:syslog` signature, severity (Intrusion_Detection, Alerts) | Not set; severity is aliased from EventPriority, which syslog does not carry | signature from `Message`; severity from `Priority` (1 high, 2 medium, 3 low, 4+ informational) |
| `cisco:ftd:syslog` 430002 / 430003 | Every connection tagged `certificate` and `ssl` (Certificates), every connection end tagged `session` (Network_Sessions) | Event types switched off; connections stay in Network_Traffic |
| `cisco:ftd:syslog` 430004 | File events tagged `endpoint` `filesystem` (Endpoint) | Event type switched off |
| `cisco:sfw:estreamer` file events | Tagged `endpoint` `filesystem` (Endpoint); tagged `malware` `attack` `alert` when SHA_Disposition is Malware **or Unknown** (most files) | Event types switched off; `ftdx_estreamer_malware` tags only Malware verdicts and FileMalwareEvent |
| `cisco:sfw:estreamer` action | Fastpath and other access control actions left raw | Same action lookup; CIM values such as `success` on VPN events pass through |
| `cisco:asa` action (Network_Traffic) | Empty on the message IDs this add-on extracts (106010, 106021, 106102, 302017 / 302018, 302037 / 302038, 313008, Probe 302013 / 302014, 302014 / 302016 with a dotted or @ destination user); `flow` (not a CIM value) on 419002 duplicate SYNs | The raw decision word is extracted as `action`, which Cisco's own action lookup maps to `allowed` / `blocked` / `teardown`; 419002 is `blocked` (the firewall drops the duplicate SYN) |
| `cisco:asa` Network_Sessions | 725003 / 725007 (SSL session resume / terminated, no user) tagged as sessions | `ftdx_asa_network_sessions`: Cisco's list without those two |
| `cisco:asa` VPN session ends (Network_Sessions) | 113019 (VPN session disconnected) and 716002 (WebVPN session terminated) have action `blocked` from Cisco's message ID lookup, though nothing was denied, and no `end` tag | action `ended`; eventtype `ftdx_asa_session_end` adds the `end` tag (Session_End) |
| `cisco:asa` VPN session starts (Network_Sessions) | 113039 (AnyConnect parent session started) and 716001 (WebVPN session started) have no `start` tag, so Session_Start had no VPN starts to pair with the ends | eventtype `ftdx_asa_session_start` adds the `start` tag (Session_Start). Per-tunnel SVC messages (722022 / 722023 / 722028 / 722037) are left without start / end: one session opens several tunnels |
| `cisco:asa` 716058 (Network_Sessions) | AnyConnect session lost connection, waiting to resume: action `blocked` from Cisco's message ID lookup, though nothing was denied | action `paused` |

Event types switched off (`disabled = 1`): `cisco_syslog_ConnectionEvent_begin_connect`,
`cisco_syslog_ConnectionEvent_end_connect`, `cisco_syslog_FileEvent`,
`cisco_estreamer_FileEvent`, `cisco_estreamer_FileEvent_malware`,
`cisco_asa_network_sessions`.

Why it works this way: Splunk ranks an app's `default` settings by folder name, and
`CiscoSecurityCloud` outranks `TA-ftd-asa-syslog-extractions`, so this add-on cannot change a
setting Cisco sets. Every fix therefore uses a setting Cisco does not set: `disabled` on its
event types, and calculated fields and a lookup, which Splunk applies after Cisco's field
aliases and calculated fields.

Side effects to know about:

* Cisco's own `Cisco_Security` data model still finds these events by `EventType`; only a
  label in it that names `cisco_asa_network_sessions` no longer applies to the sessions.
* The vendor value the action lookup reads is in `ftdx_vendor_action`. A vendor value the
  lookup does not list leaves `action` empty (CIM `unknown`); events with no vendor value keep
  Cisco's `action`.
* `Monitor` maps to `allowed` (the rule logs and lets the connection continue).
* Searches that use `tag=` (not data model searches) can show "The event type '...' does not
  exist or is deactivated" for the switched-off event types, because Cisco's tags.conf still
  names them. The message is cosmetic: results and data models are not affected.
* Splunk Cloud (and other search head clusters that update apps with "preserve lookups") keeps
  an app's existing lookup files when the app is upgraded. A release that changes the action
  table therefore ships it under a new file name (1.1.3: `ftdx_cim_action_v2.csv`); the old
  file may stay in the app folder, unused. Check the table after an upgrade with
  `| inputlookup ftdx_cim_action_lookup | stats count` (1.1.3: 54 rows).

After upgrading Cisco Security Cloud, check that the event types are still switched off and that
nothing else sets the fields:

```
splunk btool eventtypes list --debug | grep -B1 "disabled = 1"
splunk btool props list cisco:ftd:syslog --debug | grep -E "EVAL-(src|severity|ftdx_vendor_action)|LOOKUP-ftdx|FIELDALIAS-ftdx"
```

## Not covered on purpose

* An add-on already extracts them: 111008, 113009, 302010, 711004, 713049, 713120,
  733100, 734001, 737003, 737006, 737016, 737026, 737034, 746014, 746015, 746016,
  751025, 751026, 771002.
* Nothing worth extracting: 752011, 880002.

## Design notes

* Each extraction is anchored on its own message ID (`%FTD-<level>-<id>:` or
  `%ASA-<level>-<id>:`), so it runs only on that message.
* Class names are unique (`EXTRACT-ftdx_<id>`), so they add to other apps'
  extractions and never replace them.
* `user` is not set when FTD logs `'<unknown>'` (106102). IKEv2 usernames go to
  `ike_username`, because FTD often logs the peer address or `Unknown` there.
* 199017 sets `process_name` on every message, and the sudo fields on sudo
  messages.

## Check after installing

Extractions:

```
index=<your firewall index> sourcetype="cisco:asa" earliest=-1h
| rex "%(?:FTD|ASA)-\d-(?<mid>\d{6})"
| search mid IN (106010, 106021, 106102, 202010, 210007, 302017, 302037, 305006, 713050, 722013)
| stats count dc(src_ip) dc(dest_ip) by mid
```

CIM fixes (run from the app the data model acceleration uses, Splunk_SA_CIM, or any app):

```
index=<your firewall index> sourcetype="cisco:ftd:syslog" earliest=-15m
| stats count by action
```

```
index=<your firewall index> sourcetype="cisco:ftd:syslog" earliest=-15m
| eval src_is_ip=if(match(src, "^\d+\.\d+\.\d+\.\d+$"), "yes", "no")
| stats count by src_is_ip
```

```
| tstats count from datamodel=Certificates where sourcetype="cisco:ftd:syslog" earliest=-1h
```

Data model summaries built before the upgrade keep the old tags until they are rebuilt or age
out, so check `tstats` over a window that starts after the upgrade.

## Release notes

### 1.1.5

* `cisco:asa`: VPN session starts 113039 (AnyConnect parent session started) and 716001 (WebVPN
  session started) now have the `start` tag (new eventtype `ftdx_asa_session_start`), so they
  count as Session_Start and pair with the 1.1.4 session ends (113019 / 716002). The per-tunnel
  SVC messages (722022 / 722023 / 722028 / 722037) are deliberately not tagged start / end.
* `cisco:asa`: 716058 (AnyConnect session lost connection, waiting to resume) now has action
  `paused` instead of `blocked`.

### 1.1.4

* `cisco:asa`: VPN session ends 113019 (VPN session disconnected) and 716002 (WebVPN session
  terminated) now have action `ended` instead of `blocked` (nothing was denied; the session ended),
  and the `end` tag (new eventtype `ftdx_asa_session_end`), so they count as Session_End in
  Network_Sessions.

### 1.1.3

* `cisco:asa`: TCP / UDP teardowns (302014 / 302016) whose destination user has a dot or an @,
  typical of remote access VPN users, now have action, addresses, ports, users, duration and
  bytes. Cisco Security Cloud's 302014 / 302016 rule does not parse these lines at all.
* The action table is now `ftdx_cim_action_v2.csv` (same 54 rows as 1.1.2). Splunk Cloud keeps
  an app's existing lookup files on upgrade, so stacks upgraded from 1.1.0 kept the 1.1.0 table,
  without the pass-through rows (`success` on eStreamer VPN logins stayed empty). The new file
  name makes the upgrade install the current table.

### 1.1.2

* `cisco:asa`: FTD "Probe" connections (302013 / 302014 with `Probe`), which the Cisco add-ons do
  not parse, now have action, addresses, ports, duration and bytes.
* `cisco:asa`: CIM action for the message IDs this add-on extracts (106010, 106021, 106102,
  302017 / 302018, 302037 / 302038, 313008), through Cisco Security Cloud's own action lookup,
  and `blocked` instead of `flow` for 419002 (duplicate TCP SYN).
* `cisco:asa`: GRE and IP-in-IP teardowns (302018, 302038) now give the duration as hours,
  minutes and seconds, so Cisco Security Cloud's duration (in seconds) is set; before, it was empty.

### 1.1.1

* The action lookup reads the vendor value from a new field, `ftdx_vendor_action`, instead of
  `action`. 1.1.0 read and wrote `action`, which Splunk reports as a lookup reference cycle
  ("Cannot expand lookup field 'action'") on searches that filter on `action`.
* CIM action values (`success`, `failure`, `created` ...) now pass through the lookup. 1.1.0
  emptied them, for example `success` on eStreamer VPN login events.

### 1.1.0

* CIM fixes for the Cisco Security Cloud app's `cisco:ftd:syslog`, `cisco:sfw:estreamer`
  and `cisco:asa` session data (action, src, signature, severity; six over-broad event types
  switched off, two narrower replacements).
* No change to the 1.0.0 extractions.

### 1.0.0

* First release.

## Support

Community-supported, best effort, through Splunkbase. Licensed under Apache 2.0.
