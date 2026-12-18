"""Watch one device's configuration and turn every change into a finding.

Each tick:
1. Cheap probe: NITRO ``nsconfig`` (lastconfigchangedtime, lastconfigsavetime, configchanged).
2. If those moved, or a full refresh is due, fetch the running and saved configs.
3. Compare the redacted, comment-free form with the previous snapshot. Comment-only changes
   (like the "Last modified" header) are not changes.
4. Findings:
   * running config changed          -> config-running (severity from the risk rules)
   * saved config changed            -> config-saved
   * saved has lines running lacks   -> config-saved-tamper (critical: ns.conf edited on disk,
                                        persists across reboot, never seen in running)
   * running != saved                -> config-drift (unsaved changes), once per drift state
The first tick only records a baseline. Running/saved changes carry their attribution and the
audit feed's status (from_config_diff), looked up only when such a change is found.

Any ConfigReader works for tick(): NITRO (transport/nitro.py) or read-only SSH
(transport/ssh.py). Sources that deliver one file at a time (the drop folder,
collect/dropfolder.py) use ingest() instead: change, risk and forensic findings for that kind,
but no drift or tamper check, which need a paired capture and the appliance's save state.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol

from scalar.detect.config_diff import ConfigDiff, diff_lines
from scalar.detect.config_forensics import analyze_config
from scalar.detect.config_risk import RiskRules
from scalar.detect.findings import (
    AuditStatus,
    Finding,
    finding_document,
    finding_from_document,
    from_config_diff,
    from_forensic_report,
)
from scalar.detect.severity import Severity
from scalar.parse.nsconf import config_lines
from scalar.store.snapshots import Snapshot, SnapshotStore

log = logging.getLogger(__name__)

MARKER_KEYS = ("lastconfigchangedtime", "lastconfigsavetime", "configchanged")

class ConfigReader(Protocol):
    """A live source of a device's configuration (NitroClient, SshClient)."""

    async def config_state(self) -> dict[str, Any]: ...
    async def running_config(self) -> str: ...
    async def saved_config(self) -> str: ...


# (device, since) -> "user@ip: command" strings from the audit log, or None when the log
# pipeline isn't available (then changes are not escalated as unattributed).
AttributionSource = Callable[[str, datetime], list[str] | None]
# (device, reader or None) -> the audit feed's status for this device and when its audit log
# last arrived, or (None, None) when unknown (no escalation). See from_config_diff.
AuditStatusSource = Callable[[str, ConfigReader | None],
                             Awaitable[tuple[AuditStatus | None, datetime | None]]]


@dataclass(frozen=True, slots=True)
class _Audit:
    """What the audit log says about one tick's running/saved changes."""

    attribution: list[str] | None = None
    status: AuditStatus | None = None
    unavailable_since: datetime | None = None


def _header(text: str) -> str:
    """The "#NS<release> Build <build>" line of a config, or ""."""
    for line in text.splitlines()[:20]:
        line = line.strip()
        if line.startswith("#NS"):
            return line[:120]
        if line and not line.startswith("#"):
            break
    return ""


def _norm(text: str) -> tuple[list[str], str]:
    lines = config_lines(text)
    return lines, hashlib.sha256("\n".join(sorted(lines)).encode("utf-8", "replace")).hexdigest()


@dataclass
class ConfigPoller:
    device: str
    store: SnapshotStore
    rules: RiskRules
    full_refresh: timedelta = timedelta(hours=6)
    attribution: AttributionSource | None = None
    # With an audit_status source, attribution is looked up only while the feed is available.
    audit_status: AuditStatusSource | None = None

    async def tick(self, client: ConfigReader, now: datetime | None = None) -> list[Finding]:
        now = now or datetime.now(UTC)
        state = self.store.get_state(self.device)
        if state.get("pending_findings"):
            return [finding_from_document(doc) for doc in state["pending_findings"]]
        inflight = state.get("inflight")
        if inflight is None:
            probe = await client.config_state()
            marker = {key: str(probe.get(key)) for key in MARKER_KEYS}
            marker.update({key: str(value) for key, value in probe.items()
                           if key not in MARKER_KEYS and key.startswith("probe_")})
            last_full = state.get("last_full")
            due = last_full is None or now - datetime.fromisoformat(last_full) >= self.full_refresh
            if not due and marker == state.get("marker"):
                return []
            inflight = self._inflight(await client.running_config(),
                                      await client.saved_config(), marker, now)
            state["inflight"] = inflight
            self.store.set_state(self.device, state)
        return await self._complete(state, inflight, client)

    async def ingest(self, kind: str, text: str, meta: dict[str, str],
                     now: datetime | None = None, *, baseline_folder: str | None = None,
                     skip: list[str] | None = None) -> list[Finding]:
        """Record one config of one kind delivered as a file. ``meta["file"]`` (a key for
        the file) is remembered in the same state write that stores the findings, so a file is
        never ingested twice; until acknowledge(), the findings are returned again instead.

        With ``baseline_folder`` the file is the quiet baseline for this kind from that folder
        (no findings, even against snapshots from an earlier source). Its baseline marker and
        the ``skip`` keys (older files, kept as history) are committed in that same write, so a
        restart either redoes the whole decision or finds it done."""
        if kind not in ("running", "saved"):
            raise ValueError(f"unknown config kind {kind!r}")
        now = now or datetime.now(UTC)
        state = self.store.get_state(self.device)
        if state.get("pending_findings"):
            return [finding_from_document(doc) for doc in state["pending_findings"]]
        inflight = state.get("inflight")
        if inflight is None:
            inflight = self._inflight(text if kind == "running" else None,
                                      text if kind == "saved" else None, dict(meta), now)
            if baseline_folder is not None:
                inflight["baseline"] = {"kind": kind, "folder": baseline_folder,
                                        "skip": list(skip or [])}
            state["inflight"] = inflight
            self.store.set_state(self.device, state)
        return await self._complete(state, inflight, None)

    def ingested(self) -> set[str]:
        """File keys ingest() has completed or kept as history at a baseline."""
        state = self.store.get_state(self.device)
        keys = set(state.get("ingested", []))
        inflight = state.get("inflight") or {}
        if file := inflight.get("marker", {}).get("file"):
            keys.add(file)  # being processed: tick() resumes it
        return keys

    def baselined_kinds(self, folder: str) -> set[str]:
        """Kinds (running, saved) that already have a baseline from this drop folder. Kept
        apart from the pruned file keys; a different folder starts over."""
        state = self.store.get_state(self.device)
        if state.get("baseline_folder") != folder:
            return set()
        return set(state.get("baselined_kinds", []))

    def prune_ingested(self, present: set[str]) -> None:
        """Forget ingested keys of files no longer in the folder (bounds the state)."""
        state = self.store.get_state(self.device)
        known = state.get("ingested", [])
        kept = [key for key in known if key in present]
        if len(kept) != len(known):
            state["ingested"] = kept
            self.store.set_state(self.device, state)

    def _inflight(self, running: str | None, saved: str | None, marker: dict[str, str],
                  now: datetime) -> dict[str, Any]:
        inflight: dict[str, Any] = {"running": running, "saved": saved, "marker": marker,
                                    "at": now.isoformat(), "previous": {}}
        for kind in ("running", "saved"):
            previous = self.store.latest(self.device, kind)
            inflight["previous"][kind] = ({"sha256": previous.sha256,
                                            "at": previous.at.isoformat(),
                                            "meta": previous.meta} if previous else None)
        return inflight

    async def resume(self) -> list[Finding]:
        """Finish an ingest() interrupted by a crash, or return unacknowledged findings."""
        state = self.store.get_state(self.device)
        if state.get("pending_findings"):
            return [finding_from_document(doc) for doc in state["pending_findings"]]
        inflight = state.get("inflight")
        return [] if inflight is None else await self._complete(state, inflight, None)

    async def _complete(self, state: dict[str, Any], inflight: dict[str, Any],
                        client: ConfigReader | None) -> list[Finding]:
        previous_snapshots = []
        for kind in ("running", "saved"):
            document = inflight["previous"][kind]
            previous_snapshots.append(Snapshot(
                self.device, kind, document["sha256"], datetime.fromisoformat(document["at"]),
                document["meta"]) if document else None)
        observed = datetime.fromisoformat(inflight["at"])
        baseline = inflight.get("baseline")
        findings = await self._evaluate(inflight["running"], inflight["saved"],
                                        inflight["marker"], state, observed,
                                        (previous_snapshots[0], previous_snapshots[1]), client,
                                        quiet=baseline is not None)
        marker = inflight["marker"]
        if file := marker.get("file"):
            skipped = set(baseline["skip"]) if baseline else set()
            ingested = [key for key in state.get("ingested", [])
                        if key != file and key not in skipped]
            # Bounded by the folder: the collector prunes keys of files that are gone.
            state["ingested"] = [*ingested, *sorted(skipped), file]
            state["last_ingest"] = observed.isoformat()
            if baseline:
                kinds = (set(state.get("baselined_kinds", []))
                         if state.get("baseline_folder") == baseline["folder"] else set())
                state.update(baseline_folder=baseline["folder"],
                             baselined_kinds=sorted(kinds | {baseline["kind"]}))
        else:
            state.update(marker=marker, last_full=observed.isoformat())
        state["pending_findings"] = [finding_document(finding) for finding in findings]
        state.pop("inflight", None)
        self.store.set_state(self.device, state)
        return findings

    def acknowledge(self) -> None:
        state = self.store.get_state(self.device)
        if "pending_findings" in state:
            state.pop("pending_findings")
            self.store.set_state(self.device, state)

    async def _audit(self, client: ConfigReader | None, since: datetime) -> _Audit:
        status, unavailable_since = (await self.audit_status(self.device, client)
                                     if self.audit_status else (None, None))
        who = None
        if self.attribution and (self.audit_status is None or status is AuditStatus.AVAILABLE):
            who = await asyncio.to_thread(self.attribution, self.device, since)
        return _Audit(who, status, unavailable_since)

    def _change(self, diff: ConfigDiff, kind: str, snapshot: Snapshot, audit: _Audit) -> Finding:
        return from_config_diff(self.device, diff, kind=kind, attribution=audit.attribution,
                                snapshot_id=snapshot.sha256[:12], attribution_status=audit.status,
                                audit_unavailable_since=audit.unavailable_since)

    async def _evaluate(self, running: str | None, saved: str | None, marker: dict[str, str],
                        state: dict[str, Any], now: datetime,
                        previous: tuple[Snapshot | None, Snapshot | None] | None = None,
                        client: ConfigReader | None = None, *,
                        quiet: bool = False) -> list[Finding]:
        """Record and compare whichever of running/saved is given. Drift and the tamper check
        need both from one capture. ``quiet``: record only (a new source's baseline)."""
        prev_r, prev_s = previous if previous is not None else (
            self.store.latest(self.device, "running"), self.store.latest(self.device, "saved"))
        findings: list[Finding] = []
        paired = running is not None and saved is not None
        file_meta = {key: value for key, value in marker.items() if key not in MARKER_KEYS}
        meta_marker = marker if paired or "file" not in marker else file_meta

        captured: dict[str, tuple[list[str], str, bool, Snapshot, Snapshot | None]] = {}
        for kind, text, prev in (("running", running, prev_r), ("saved", saved, prev_s)):
            if text is None:
                continue
            lines, norm = _norm(text)
            header = _header(text)
            changed = prev is None or prev.meta.get("norm") != norm
            # A firmware upgrade changes only the "#NS<release> Build" comment, which the norm
            # ignores: keep that snapshot (firmware is read from it) without a change finding.
            upgraded = prev is not None and self._previous_header(prev) != header
            snap = (self.store.put(self.device, kind, text,
                                   {"norm": norm, "header": header, **meta_marker},
                                   now)[0] if changed or upgraded else prev)
            assert snap is not None
            captured[kind] = (lines, norm, changed, snap, prev)

        baseline = quiet or ((prev_r is None or prev_s is None) if paired else all(
            entry[4] is None for entry in captured.values()))
        if baseline:
            log.info("%s: baseline recorded (%s)", self.device, ", ".join(
                f"{len(entry[0])} {kind} lines" for kind, entry in captured.items()))
        else:
            audit: _Audit | None = None  # looked up once, for the first running/saved change
            since = prev_r.at if paired and prev_r is not None else None
            for kind, (lines, _norm_value, changed, snap, prev) in captured.items():
                if not changed or prev is None:
                    continue
                text = running if kind == "running" else saved
                assert text is not None
                prev_text = self.store.content(prev.sha256)
                diff = diff_lines(config_lines(prev_text), lines, self.rules)
                if not diff.empty:
                    audit = audit or await self._audit(client, since or prev.at)
                    findings.append(self._change(diff, kind, snap, audit))
                findings.extend(from_forensic_report(
                    analyze_config(text, previous_text=prev_text, device=self.device),
                ))
                if kind == "saved" and paired:
                    findings += self._tamper_check(captured["running"][0], lines,
                                                   snap.sha256[:12], marker, prev.meta)

        if not paired:
            return findings
        r_lines, r_norm = captured["running"][0], captured["running"][1]
        s_lines, s_norm = captured["saved"][0], captured["saved"][1]
        drift_id = f"{r_norm[:12]}-{s_norm[:12]}"
        if r_norm != s_norm:
            if state.get("drift_reported") != drift_id:
                diff = diff_lines(s_lines, r_lines, self.rules)
                if not diff.empty:
                    findings.append(from_config_diff(self.device, diff, kind="drift",
                                                     attribution=None, snapshot_id=drift_id))
                state["drift_reported"] = drift_id
        else:
            state.pop("drift_reported", None)
        return findings

    def _previous_header(self, prev: Snapshot) -> str:
        """The firmware header of a stored snapshot. Snapshots from before the header was
        recorded in their metadata are read back, so an upgrade is not missed."""
        if (header := prev.meta.get("header")) is not None:
            return str(header)
        try:
            return _header(self.store.content(prev.sha256))
        except (OSError, ValueError) as exc:
            log.warning("%s: previous snapshot %s unreadable (%s); firmware header unknown",
                        self.device, prev.sha256[:12], type(exc).__name__)
            return ""

    def _tamper_check(self, r_lines: list[str], s_lines: list[str], snap_id: str,
                      marker: dict[str, str], prev_meta: dict[str, Any]) -> list[Finding]:
        """A normal `save config` writes the running config, so after a save every saved
        line exists in running. Saved-only lines mean ns.conf was edited outside the CLI."""
        save_time = marker.get("lastconfigsavetime", "")
        if save_time in ("", "None"):
            return []  # the source cannot tell when ns.conf was last saved: no basis
        extra = sorted(set(s_lines) - set(r_lines))
        save_time_moved = prev_meta.get("lastconfigsavetime") != save_time
        appliance_says_saved = marker.get("configchanged", "").lower() in ("false", "0")
        # Save-then-modify within one poll interval also leaves saved-only lines, but then
        # the save time moved and the appliance reports unsaved changes. Only flag when the
        # appliance's own state contradicts the file.
        if not extra or (save_time_moved and not appliance_says_saved):
            return []
        diff = diff_lines(r_lines, s_lines, self.rules)
        f = from_config_diff(self.device, diff, kind="saved", attribution=None,
                             snapshot_id=snap_id)
        return [Finding(
            dedup_key=f"config-saved-tamper|{self.device}|{snap_id}",
            rule_id="config-saved-tamper",
            title="Saved config (ns.conf) contains lines that are not in the running config",
            severity=Severity.CRITICAL,
            category="config_change",
            device=self.device,
            summary=(f"{len(extra)} line(s) in ns.conf on {self.device} are not in the "
                     "running config"
                     + ("" if save_time_moved else " and the last-save time did not change")
                     + ". They will be applied at the next reboot. Check for persistence."),
            evidence={**f.evidence, "save_time_moved": save_time_moved},
            mitre=("T1037", "T1554"),
        )]
