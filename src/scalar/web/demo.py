"""Isolated, explicitly labeled sample data for UI evaluation without appliances."""

from __future__ import annotations

import json
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

from fastapi import FastAPI
from sqlalchemy import create_engine

from scalar.config import Config
from scalar.control import ControlError
from scalar.detect.findings import Finding
from scalar.detect.rules import load_rules
from scalar.detect.severity import Severity
from scalar.parse.nslog import parse_line
from scalar.store.database import Database, IndexedEvent
from scalar.store.snapshots import FileSnapshotStore, approve_config
from scalar.trace.index import ConfigIndexer
from scalar.web.app import create_app

# Sample configurations: a London ADC pair serving portal.example.com through content switching
# (with GSLB to New York) and StoreFront, and a New York gateway pair with a Citrix Gateway and
# the New York site VIP. Names and addresses are documentation ranges only.
LONDON = r"""add server web01 10.20.4.11
add server web02 10.20.4.12
add server web03 web03.internal.example.com
add server 10.20.5.20 10.20.5.20
add server sf01 10.20.8.11
add server sf02 10.20.8.12
add serviceGroup sg_app HTTP -maxClient 0 -usip NO
add serviceGroup sg_app_dr HTTP
add serviceGroup sg_storefront SSL
add service svc_static 10.20.5.20 HTTP 80 -gslb NONE
add lb monitor mon_http HTTP-ECV -send "GET /health" -recv OK -interval 10
add lb monitor mon_storefront STOREFRONT -storename Store -interval 15
add lb vserver lb_app HTTP 0.0.0.0 0 -persistenceType COOKIEINSERT -timeout 30 -lbMethod ROUNDROBIN -backupVServer lb_app_dr
add lb vserver lb_app_dr HTTP 0.0.0.0 0 -lbMethod LEASTCONNECTION
add lb vserver lb_default HTTP 0.0.0.0 0
add lb vserver lb_storefront SSL 203.0.113.30 443 -persistenceType SOURCEIP -timeout 60
add cs vserver cs_portal SSL 203.0.113.10 443 -cltTimeout 180
add cs action act_app -targetLBVserver lb_app
add cs policy pol_app -rule "HTTP.REQ.HOSTNAME.SET_TEXT_MODE(IGNORECASE).EQ(\"portal.example.com\") && HTTP.REQ.URL.PATH.STARTSWITH_ANY(\"ps_app_paths\")" -action act_app
add cs policy pol_api -rule "HTTP.REQ.HEADER(\"X-Api-Key\").EXISTS" -action act_app
add responder action ra_legacy redirect "\"https://portal.example.com/app/\"" -responseStatusCode 302
add responder policy rs_legacy "HTTP.REQ.URL.PATH.STARTSWITH(\"/old\")" ra_legacy
add rewrite action rw_hsts insert_http_header Strict-Transport-Security "\"max-age=31536000\""
add rewrite policy rwp_hsts true rw_hsts
add policy patset ps_app_paths
bind policy patset ps_app_paths "/app" -index 1
bind policy patset ps_app_paths "/portal" -index 2
add ssl certKey wildcard.example.com -cert wildcard.pem -key wildcard.key
add gslb site site_lon 203.0.113.250
add gslb service gs_nyc 198.51.100.10 SSL 443 -siteName site_nyc
add gslb vserver gslb_portal SSL -lbMethod ROUNDTRIP
add dns addRec storefront.example.com 203.0.113.30
bind serviceGroup sg_app web01 8080
bind serviceGroup sg_app web02 8080
bind serviceGroup sg_app -monitorName mon_http
bind serviceGroup sg_app_dr web03 8080
bind serviceGroup sg_storefront sf01 443
bind serviceGroup sg_storefront sf02 443
bind serviceGroup sg_storefront -monitorName mon_storefront
bind lb vserver lb_app sg_app
bind lb vserver lb_app_dr sg_app_dr
bind lb vserver lb_default svc_static
bind lb vserver lb_storefront sg_storefront
bind cs vserver cs_portal -policyName pol_app -priority 100
bind cs vserver cs_portal -policyName pol_api -priority 110
bind cs vserver cs_portal -lbvserver lb_default
bind cs vserver cs_portal -policyName rs_legacy -priority 50 -gotoPriorityExpression END -type REQUEST
bind cs vserver cs_portal -policyName rwp_hsts -priority 100 -gotoPriorityExpression NEXT -type RESPONSE
bind gslb vserver gslb_portal -serviceName gs_nyc
bind gslb vserver gslb_portal -domainName portal.example.com -TTL 5
bind ssl vserver cs_portal -certkeyName wildcard.example.com -SNICert
bind ssl vserver lb_storefront -certkeyName wildcard.example.com
"""
NEW_YORK = r"""add server nyc01 10.40.1.11
add server nyc02 10.40.1.12
add serviceGroup sg_nyc HTTP
add lb monitor mon_nyc HTTP -httpRequest "HEAD /health" -interval 5
add lb vserver lb_portal_nyc SSL 198.51.100.10 443 -lbMethod LEASTRESPONSETIME
add vpn vserver gw_citrix SSL 198.51.100.20 443 -Listenpolicy NONE
add vpn sessionAction sa_storefront -wihome "https://storefront.example.com/Citrix/StoreWeb" -storefronturl "https://storefront.example.com"
add vpn sessionPolicy sp_storefront "HTTP.REQ.HEADER(\"User-Agent\").CONTAINS(\"CitrixReceiver\")" sa_storefront
add authentication vserver aaa_gateway SSL 198.51.100.21 443
add ssl certKey wildcard.example.com -cert wildcard.pem -key wildcard.key
bind serviceGroup sg_nyc nyc01 8080
bind serviceGroup sg_nyc nyc02 8080
bind serviceGroup sg_nyc -monitorName mon_nyc
bind lb vserver lb_portal_nyc sg_nyc
bind vpn vserver gw_citrix -staServer "http://10.40.9.9"
bind vpn vserver gw_citrix -policy sp_storefront -priority 100
bind authentication vserver aaa_gateway -policy auth_ldap -priority 100
bind ssl vserver lb_portal_nyc -certkeyName wildcard.example.com
bind ssl vserver gw_citrix -certkeyName wildcard.example.com
"""
PREVIEW_DNS = {"portal.example.com": ["203.0.113.10"],
               "storefront.example.com": ["203.0.113.30"],
               "gateway.example.com": ["198.51.100.20"]}


async def preview_dns(host: str) -> list[str]:
    """The preview never queries real DNS: a fixed map stands in for it."""
    if host in PREVIEW_DNS:
        return PREVIEW_DNS[host]
    raise LookupError(f"{host}: not in the preview's sample DNS")


def preview_app() -> FastAPI:
    temporary = tempfile.TemporaryDirectory(prefix="scalar-ui-preview-")
    root = Path(temporary.name)
    names = ["adc-lon-01", "adc-lon-02", "gw-nyc-01", "gw-nyc-02"]
    cfg = Config.model_validate(
        {
            "paths": {"state_dir": str(root), "vault": str(root / "unused-vault")},
            "devices": [
                {
                    "name": name,
                    "nsip": f"192.0.2.{10 + number}",
                    "spki_pin": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                }
                for number, name in enumerate(names)
            ],
            "ha_pairs": [
                {"name": "london-adc", "nodes": names[:2]},
                {"name": "new-york-gateway", "nodes": names[2:]},
            ],
            "syslog": {
                "admin_networks": ["198.51.100.0/24"],
                "admin_users": ["ops.admin", "sc_nitro"],
            },
            "notify": {
                "smtp": {
                    "host": "smtp.example.invalid",
                    "sender": "monitor@example.invalid",
                    "recipients": ["operations@example.invalid"],
                },
                "siem": {"host": "cribl.example.invalid"},
                "webhook": {"url": "https://hooks.example.invalid/sample"},
            },
        }
    )
    database = Database(create_engine(f"sqlite:///{root / 'preview.db'}"))
    database.initialize()
    now = datetime.now(UTC)
    samples = [
        (
            "config-saved-tamper",
            "Saved configuration changed outside the normal save path",
            Severity.CRITICAL,
            "config_change",
        ),
        (
            "mgmt-from-unexpected-ip",
            "Management activity from an unexpected address",
            Severity.HIGH,
            "log_rule",
        ),
        (
            "exposure-CVE-2025-5777",
            "Firmware build potentially exposed to CitrixBleed 2",
            Severity.HIGH,
            "exposure",
        ),
        ("config-peer", "HA peers have diverging configuration", Severity.MEDIUM, "config_change"),
        ("config-running", "Running configuration updated", Severity.LOW, "config_change"),
        ("credential-age", "Monitoring credential is due for rotation", Severity.LOW, "health"),
        (
            "session-reuse",
            "Gateway session observed from a second IP",
            Severity.HIGH,
            "session_reuse",
        ),
        ("config-saved", "Saved configuration updated", Severity.INFO, "config_change"),
    ]
    for number in range(34):
        rule, title, severity, category = samples[number % len(samples)]
        device = names[number % len(names)]
        observed = now - timedelta(minutes=number * 17 + 4)
        database.save_finding(
            Finding(
                f"preview-{number}",
                rule,
                title,
                severity,
                category,
                device,
                f"{title} on {device}. Sample record for the preview workspace.",
                observed,
                evidence={
                    "sample": True,
                    "source": "nslog",
                    "remote_ip": "198.51.100.42",
                    "command": "set lb vserver storefront -state ENABLED",
                },
                cve=("CVE-2025-5777",) if category == "exposure" else (),
            ),
            ["smtp", "siem", "webhook"] if number == 0 else [],
            now,
        )
        event = parse_line(
            "nslog",
            f"{observed:%Y/%m/%d:%H:%M:%S} GMT {device} 0-PPE-0 : "
            f"default GUI CMD_EXECUTED {1000 + number} 0 : User ops.admin "
            '- Remote_ip 198.51.100.42 - Command "show ns config" - Status "Success"',
            device,
        )
        database.ingest([IndexedEvent(event, "preview-only", observed)], [])
    for delivery in database.pending(now):
        database.delivery_result(
            delivery, "Connection to SMTP relay timed out" if delivery.sink == "smtp" else None, now
        )
    snapshots = FileSnapshotStore(root / "configs")
    indexer = ConfigIndexer(snapshots, database)
    for name in names:
        config = f"set ns hostName {name}\n" + (LONDON if name.startswith("adc") else NEW_YORK)
        snapshots.put(name, "running", config, at=now - timedelta(days=2))
        changed = config.replace("bind serviceGroup sg_app web02 8080\n",
                                 "bind serviceGroup sg_app web02 8080 -state DISABLED\n")
        snapshots.put(name, "running", changed, at=now - timedelta(hours=3))
        snapshots.put(name, "running", changed + "set lb vserver lb_default -lbMethod ROUNDROBIN\n",
                      at=now - timedelta(minutes=12))
        snapshots.put(name, "saved", config, at=now - timedelta(days=2))
        indexer.sync(name)
    for name, position in ((names[0], -1), (names[1], 0)):
        approve_config(snapshots, name, snapshots.history(name, "running")[position].sha256,
                       "ops.admin@web", "Matches change record CHG-1042")
    database.acknowledge("preview-1", "ops.admin@web", "Planned maintenance from the VPN range")
    def coverage(number: int) -> list[dict[str, object]]:
        shell = 0 if number == 3 else 310  # one device never sent shell logs
        sources = [("ns.log", True, 9400), ("shell (bash.log/sh.log)", True, shell),
                   ("web access/error", True, 2600), ("auth.log", False, 120),
                   ("notice.log", False, 0)]
        return [{"source": source, "expected": expected, "lines": lines + number * 40 * bool(lines),
                 "last_received": (now - timedelta(minutes=2)).isoformat() if lines else None}
                for source, expected, lines in sources]

    def posture(number: int) -> dict[str, object]:
        train, build = ("14.1", "73.64") if number < 2 else ("13.1", "64.23")
        vulnerable = number >= 2
        return {"assessed_at": (now - timedelta(hours=5)).isoformat(),
                "version": f"{train} {build}", "train": train,
                "worst": "vulnerable" if vulnerable else "fixed",
                "lifecycle": "end_of_maintenance" if train == "13.1" else "supported",
                "min_safe_build": "64.43" if train == "13.1" else "73.64",
                "actionable": ["CVE-2026-120868", "CVE-2026-141120"] if vulnerable else [],
                "needs_attention": [], "warnings": []}

    status = {
        "state": "healthy",
        "updated_at": now.isoformat(),
        "started_at": (now - timedelta(days=12)).isoformat(),
        "warnings": [],
        "devices": {
            name: {
                "nitro": {
                    "last_ok": (now - timedelta(seconds=20)).isoformat(),
                    "failures": 0,
                    "last_error": "",
                },
                "syslog": {
                    "last_received": (now - timedelta(seconds=15)).isoformat(),
                    "lines": 12460 + number * 2958,
                    "last_error": "",
                    "source_coverage": coverage(number),
                    "missing_sources": ["shell (bash.log/sh.log)"] if number == 3 else [],
                },
                "exposure": {"last_ok": (now - timedelta(hours=5)).isoformat(),
                             "posture": posture(number)},
            }
            for number, name in enumerate(names)
        },
        "notifications": {
            "smtp": {"failing": True, "failing_since": (now - timedelta(minutes=40)).isoformat(),
                     "alerted": True, "last_failure": now.isoformat()},
            "siem": {"failing": False, "failing_since": None, "alerted": False,
                     "last_failure": None},
            "webhook": {"failing": False, "failing_since": None, "alerted": False,
                        "last_failure": None},
        },
    }
    (root / "status.json").write_text(json.dumps(status))

    class PreviewControl:
        async def call(
            self, actor: str, action: str, parameters: dict[str, object] | None = None
        ) -> dict[str, object]:
            if action == "settings.get":
                return {
                    "document": cfg.model_dump(mode="json"),
                    "revision": "preview",
                    "pending_apply": False,
                    "schema": Config.model_json_schema(),
                    "host_managed": ["paths", "admin_group"],
                }
            if action == "users.list":
                return {
                    "items": [
                        {"name": "preview-admin", "role": "admin", "enabled": True},
                        {"name": "preview-operator", "role": "operator", "enabled": True},
                    ]
                }
            if action == "credentials.list":
                return {
                    "items": [
                        {
                            "name": "sc_nitro",
                            "username": "sc_nitro",
                            "has_ssh_key": False,
                            "updated": now.isoformat(),
                            "users": names,
                        }
                    ],
                    "blocked": [],
                }
            if action == "vault.status":
                return {"entries": 1, "key_id": "preview-only", "backup_available": False}
            if action == "platform.status":
                return {"administration": "preview", "paused": False, "setup_error": ""}
            if action == "audit.list":
                return {"items": []}
            if action == "rules.list":
                return {
                    "items": [
                        {
                            "id": rule.id,
                            "title": rule.title,
                            "severity": str(rule.severity),
                            "sources": sorted(rule.sources),
                        }
                        for rule in load_rules()
                    ]
                }
            raise ControlError("Actions are disabled in the preview", 409)

    app = create_app(cfg, database, demo=True, control=PreviewControl(), resolver=preview_dns)
    app.state.preview_directory = temporary
    app.state.preview_database = database
    return app
