#!/usr/bin/env python3
"""
cim_fix_test.py - offline checks for the 1.1.0 CIM fixes for the Cisco Security Cloud app.

The fixes only work if they never reuse a setting the Cisco Security Cloud app sets (Cisco's
default settings outrank this add-on). This checks that, and that the action lookup and the
replacement event types say what the README says.
"""
import csv
import os
import re
import sys

APP = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "TA-ftd-asa-syslog-extractions")

# Keys the Cisco Security Cloud app (4.1.3) sets in these stanzas that this add-on must not reuse.
CISCO_EVALS = {
    "cisco:ftd:syslog": {
        "AC_RuleAction", "ClientApplication", "InitiatorIP", "InitiatorPort", "IntrusionRuleMessage",
        "ResponderIP", "ResponderPort", "action", "bytes", "client_version", "dest", "dest_ip",
        "duration", "gid", "id_orig_h", "id_resp_h", "ids_type", "logtype", "msg", "refs", "sid",
        "vendor_product",
    },
    "cisco:sfw:estreamer": {"action"},
}
CISCO_PREFIXES = ("FIELDALIAS-syslog_", "FIELDALIAS-estreamer_", "LOOKUP-cisco_", "REPORT-", "EXTRACT-extract_")

DISABLED = {
    "cisco_syslog_ConnectionEvent_begin_connect", "cisco_syslog_ConnectionEvent_end_connect",
    "cisco_syslog_FileEvent", "cisco_estreamer_FileEvent", "cisco_estreamer_FileEvent_malware",
    "cisco_asa_network_sessions",
}

# Action values seen from Cisco Security Cloud for cisco:ftd:syslog and cisco:sfw:estreamer, and
# the values Cisco's own lookups produce, with the CIM value each must end up as.
EXPECTED = {
    "Allow": "allowed", "Trust": "allowed", "Fastpath": "allowed", "Monitor": "allowed",
    "Alert": "allowed", "Block": "blocked", "Block with reset": "blocked",
    "Interactive Block": "blocked", "Interactive Block with Reset": "blocked",
    "allowed": "allowed", "blocked": "blocked", "teardown": "teardown", "unknown": "unknown",
    "Would block": "allowed", "Dropped": "blocked", "Malware Block": "blocked", "Detect": "allowed",
    "Yes": "blocked", "No": "allowed", "N/A": "unknown",
    "success": "success", "failure": "failure", "created": "created", "modified": "modified",
}
CIM_ACTIONS = {"allowed", "blocked", "teardown", "unknown", "success", "failure", "error", "created",
               "deleted", "modified", "updated", "read", "acl_modified", "cleared", "deferred"}
VENDOR_INPUTS = {
    "cisco:ftd:syslog": "coalesce(AccessControlRuleAction, InlineResult, FileAction)",
    "cisco:sfw:estreamer": "coalesce(InlineResult, FileAction, AC_RuleAction, blocked)",
}

FAILS = []


def check(ok, msg):
    print(("PASS  " if ok else "FAIL  ") + msg)
    if not ok:
        FAILS.append(msg)


def conf(name):
    out, stanza = {}, None
    path = os.path.join(APP, "default", name)
    for line in open(path, encoding="utf-8"):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("[") and s.endswith("]"):
            stanza = s[1:-1]
            out.setdefault(stanza, {})
        elif "=" in s:
            k, v = (x.strip() for x in s.split("=", 1))
            out[stanza][k] = v
    return out


def main():
    props = conf("props.conf")
    for stanza, evals in CISCO_EVALS.items():
        keys = props.get(stanza, {})
        check(bool(keys), f"props.conf has [{stanza}]")
        for key in keys:
            reused = (key.startswith("EVAL-") and key[5:] in evals) or key.startswith(CISCO_PREFIXES)
            check(not reused, f"[{stanza}] {key} is not a key Cisco Security Cloud sets")
    ftd = props["cisco:ftd:syslog"]
    check(ftd.get("EVAL-src", "").startswith("coalesce(SrcIP"), "src comes from the initiator IP first")
    check("ReferencedHost" not in ftd.get("EVAL-src", ""), "src never falls back to ReferencedHost")
    check(ftd.get("FIELDALIAS-ftdx_signature") == "Message ASNEW signature", "signature from Message")
    sev = ftd.get("EVAL-severity", "")
    check(all(x in sev for x in ('"high"', '"medium"', '"low"', '"informational"')), "severity uses CIM words")
    for stanza in CISCO_EVALS:
        check(props[stanza].get("EVAL-ftdx_vendor_action") == VENDOR_INPUTS[stanza],
              f"[{stanza}] ftdx_vendor_action from the vendor fields")
        check(props[stanza].get("LOOKUP-ftdx_cim_action") == "ftdx_cim_action_lookup vendor_value AS ftdx_vendor_action OUTPUT action",
              f"[{stanza}] action goes through the lookup from ftdx_vendor_action")
        evals = {k[5:]: v for k, v in props[stanza].items() if k.startswith("EVAL-")}
        for key, value in props[stanza].items():
            if not key.startswith("LOOKUP-"):
                continue
            m = re.match(r"\S+\s+(.*?)\s+OUTPUT(?:NEW)?\s+(.*)$", value)
            ins = {x.split()[-1] for x in m.group(1).split(",")}
            outs = {x.split()[-1] for x in m.group(2).split(",")}
            check(not ins & outs, f"[{stanza}] {key}: no field is both input and output (reference cycle)")
            for field in ins:
                check(not any(o in re.findall(r"\w+", evals.get(field, "")) for o in outs),
                      f"[{stanza}] {key}: input {field} is not calculated from an output field")

    asa = props.get("cisco:asa", {})
    evals = sorted(k for k in asa if k.startswith(("EVAL-", "LOOKUP-", "FIELDALIAS-")))
    check(evals == ["EVAL-action"], f"[cisco:asa] sets only EVAL-action besides extractions {evals}")
    check(asa.get("EVAL-action") == 'case(message_id=="419002", "blocked", message_id=="113019" OR message_id=="716002", '
          '"ended", message_id=="716058", "paused", true(), action)',
          "[cisco:asa] EVAL-action changes only 419002 (blocked), 113019 / 716002 (ended) and 716058 (paused), "
          "keeps every other action")
    ets = conf("eventtypes.conf")
    check(ets.get("ftdx_asa_session_end", {}).get("search") ==
          '(sourcetype="cisco:asa") (message_id="113019" OR message_id="716002")', "ftdx_asa_session_end covers 113019 and 716002")
    tg = conf("tags.conf").get("eventtype=ftdx_asa_session_end", {})
    check(all(tg.get(t) == "enabled" for t in ("network", "session", "end")), "ftdx_asa_session_end is tagged network, session, end")
    check(ets.get("ftdx_asa_session_start", {}).get("search") ==
          '(sourcetype="cisco:asa") (message_id="113039" OR message_id="716001")', "ftdx_asa_session_start covers 113039 and 716001")
    tg = conf("tags.conf").get("eventtype=ftdx_asa_session_start", {})
    check(all(tg.get(t) == "enabled" for t in ("network", "session", "start")),
          "ftdx_asa_session_start is tagged network, session, start")
    tunnel = {"722022", "722023", "722028", "722037"}
    for name in ("ftdx_asa_session_start", "ftdx_asa_session_end"):
        found = set(re.findall(r'message_id="(\d+)"', ets.get(name, {}).get("search", "")))
        check(not found & tunnel, f"{name}: no per-tunnel SVC message IDs (722022 / 722023 / 722028 / 722037)")

    transforms = conf("transforms.conf")
    lk = transforms.get("ftdx_cim_action_lookup", {})
    check(lk.get("case_sensitive_match") == "false", "lookup matches without regard to case")
    rows = list(csv.DictReader(open(os.path.join(APP, "lookups", lk.get("filename", "missing.csv")), encoding="utf-8")))
    check(rows and list(rows[0]) == ["vendor_value", "action"], "lookup header is vendor_value,action")
    table = {}
    for r in rows:
        key = r["vendor_value"].lower()
        check(key not in table, f"lookup value {r['vendor_value']!r} listed once")
        table[key] = r["action"]
    bad = sorted(v for v in set(table.values()) if v not in CIM_ACTIONS)
    check(not bad, f"lookup outputs only CIM actions {bad or ''}")
    for raw, want in EXPECTED.items():
        check(table.get(raw.lower()) == want, f"{raw!r} -> {want}")

    et = conf("eventtypes.conf")
    for name in sorted(DISABLED):
        check(et.get(name) == {"disabled": "1"}, f"{name} only sets disabled = 1")
    mal = et.get("ftdx_estreamer_malware", {}).get("search", "")
    check("SHA_Disposition=Malware" in mal and "Unknown" not in mal, "eStreamer malware: Malware verdict only")
    check("EventType=FileMalwareEvent" in mal, "eStreamer malware: includes FileMalwareEvent")
    ses = et.get("ftdx_asa_network_sessions", {}).get("search", "")
    ids = set(re.findall(r'message_id="(\d+)"', ses))
    check(ids and not ids & {"725003", "725007"}, "ASA sessions: no 725003 / 725007")
    check({"722028", "722029", "722030", "722031", "722037", "751025"} <= ids, "ASA sessions: VPN session IDs kept")

    tags = conf("tags.conf")
    for stanza in tags:
        name = stanza.split("=", 1)[1]
        check(name.startswith("ftdx_") and name in et, f"tags.conf [{stanza}] is one of this add-on's event types")
    check(tags.get("eventtype=ftdx_estreamer_malware") == {"alert": "enabled", "attack": "enabled", "malware": "enabled"},
          "eStreamer malware tags: alert attack malware")
    check(tags.get("eventtype=ftdx_asa_network_sessions") == {"network": "enabled", "session": "enabled"},
          "ASA sessions tags: network session")

    print("\nALL PASSED" if not FAILS else f"\n{len(FAILS)} failed")
    sys.exit(1 if FAILS else 0)


if __name__ == "__main__":
    main()
