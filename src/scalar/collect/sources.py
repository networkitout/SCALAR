"""Per-device collection sources: which transport supplies config and firmware.

=================  ===============================  ======================================
config_source      ns.conf (running / saved)        firmware version / exposure gates
=================  ===============================  ======================================
nitro (default)    NITRO nsrunningconfig/nssaved    NITRO nsversion / live NITRO queries
ssh                show ns runningConfig / ns.conf  show ns version / the collected config
dropfolder         files from backup tooling        the ns.conf header / the config
=================  ===============================  ======================================

With ``nitro: true`` (the default) on an ssh or dropfolder device, firmware and exposure gates
still come from NITRO, and FIM and log pulls stay available. With ``nitro: false`` the
NITRO-only features report ``not available for this source`` instead of failing.
"""

from __future__ import annotations

from dataclasses import dataclass

from scalar.collect.features import detect_features, features_from_config
from scalar.config import ConfigSource, Device
from scalar.detect.exposure import DeviceFeatures
from scalar.parse.version import NsVersion, parse_version, version_from_config
from scalar.runtime import Runtime
from scalar.store.snapshots import SnapshotStore
from scalar.transport.nitro import NitroClient
from scalar.transport.ssh import SshClient


class SourceUnavailable(Exception):
    """The feature needs NITRO, and NITRO is off for this device."""


class NotCollectedYet(ValueError):
    """No configuration has been collected yet, so the firmware build is unknown."""


def unavailable(d: Device, feature: str) -> str:
    return (f"{feature} uses NITRO and is not available for this source "
            f"({d.config_source} with NITRO off)")


def require_nitro(d: Device, feature: str) -> None:
    if not d.nitro:
        raise SourceUnavailable(unavailable(d, feature))


def describe(d: Device) -> dict[str, object]:
    """What a device is collected from, for status, the dashboard and /api/v1."""
    return d.source_summary()


def config_reader(rt: Runtime, d: Device) -> NitroClient | SshClient:
    """The live reader for tick()-style polling (not for dropfolder devices)."""
    if d.config_source is ConfigSource.SSH:
        return rt.ssh_client(d)
    if d.config_source is ConfigSource.NITRO:
        return rt.nitro_client(d)
    raise ValueError(f"{d.name}: config_source {d.config_source} has no live reader")


def latest_config(store: SnapshotStore, device: str) -> str | None:
    """The most recently collected config text, running or saved (running on a tie), so a
    firmware upgrade seen in either is not hidden by an older file of the other kind."""
    snapshots = [snapshot for kind in ("running", "saved")
                 if (snapshot := store.latest(device, kind)) is not None]
    if not snapshots:
        return None
    if all(snapshot.meta.get("file_modified") for snapshot in snapshots):
        # Both from drop-folder files: when the file was written decides, not when it was
        # ingested, so a delayed older backup cannot hide a newer one.
        newest = max(snapshots, key=lambda snapshot: (
            str(snapshot.meta["file_modified"]), snapshot.at, snapshot.kind == "running"))
    else:
        newest = max(snapshots, key=lambda snapshot: (snapshot.at, snapshot.kind == "running"))
    return store.content(newest.sha256)


@dataclass(frozen=True, slots=True)
class Firmware:
    version: NsVersion
    raw: str
    features: DeviceFeatures
    version_source: str  # "nitro" | "ssh" | "config header"
    features_source: str  # "nitro" | "config"
    complete: bool = True  # False: feature gates unknown until a config is collected


async def firmware(rt: Runtime, store: SnapshotStore, d: Device) -> Firmware:
    """The firmware build and exposure gates of ``d`` from its configured source. Raises
    ValueError when nothing has been collected yet (dropfolder) or a string does not parse."""
    if d.nitro:
        async with rt.nitro_client(d) as client:
            raw = await client.version_string()
            return Firmware(parse_version(raw, d.firmware_variant), raw,
                            await detect_features(client), "nitro", "nitro")
    if d.config_source is ConfigSource.SSH:
        async with rt.ssh_session(d) as ssh:  # the poller's connection when it has one
            raw = await ssh.version_string()
        # Feature gates describe what runs now: the running config only. A newer saved file
        # can lack a feature that is still active. Without one the gates stay unknown.
        running = store.latest(d.name, "running")
        text = store.content(running.sha256) if running is not None else None
        features = features_from_config(text) if text else DeviceFeatures()
        return Firmware(parse_version(raw, d.firmware_variant), raw, features, "ssh", "config",
                        complete=text is not None)
    text = latest_config(store, d.name)
    if text is None:
        raise NotCollectedYet(f"{d.name}: no configuration has been collected from the drop folder "
                         "yet, so the firmware build is unknown")
    version = version_from_config(text, d.firmware_variant)
    return Firmware(version, version.raw, features_from_config(text), "config header", "config")
