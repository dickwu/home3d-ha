"""Constants for the Home3D integration."""

from __future__ import annotations

from typing import Final

DOMAIN: Final = "home3d"
VERSION: Final = "0.1.0"
USER_AGENT: Final = f"Home3D-Plugin/{VERSION}"

# Off until commands and LAN access are released. Read as ``const.ENABLE_…`` at run time.
ENABLE_CONTROL = False  # command.execute, stepup.request
ENABLE_LAN = False      # TLS listener and Bonjour: while off, the plugin opens no listening socket

CONF_BACKEND_URL: Final = "backend_url"
CONF_REALTIME_URL: Final = "realtime_url"
CONF_LAN_HOST: Final = "lan_host"
CONF_LAN_PORT: Final = "lan_port"
CONF_ADVERTISE: Final = "advertise"
CONF_SHARE_PRESENCE: Final = "share_presence"  # option: cameras, people and device trackers
CONF_ALARM_CODES: Final = "alarm_codes"        # option: entity_id -> local HA alarm PIN (never sent over wire)

ADVERTISE_LAN: Final = "lan"            # HA's shared zeroconf instance
ADVERTISE_OFF: Final = "off"

# Local development ports from the contract; the public service has no domain yet.
DEFAULT_BACKEND_URL: Final = "http://127.0.0.1:18480"
DEFAULT_REALTIME_URL: Final = "ws://127.0.0.1:18481"
DEFAULT_LAN_HOST: Final = "0.0.0.0"
DEFAULT_LAN_PORT: Final = 18443

SERVICE_TYPE: Final = "_home3d._tcp.local."
PROTOCOL_VERSION: Final = "1"

# Lifetimes and limits (seconds unless noted)
CHALLENGE_TTL: Final = 60
COMMAND_MAX_TTL: Final = 120
CLOCK_SKEW: Final = 300
SENSITIVE_OFFLINE_LIMIT: Final = 24 * 3600
ORDINARY_OFFLINE_LIMIT: Final = 7 * 24 * 3600
HEARTBEAT_INTERVAL: Final = 30
CONTACT_FRESH: Final = 90  # three heartbeats without a signed answer count as offline
TUNNEL_IDLE_TIMEOUT: Final = 75
BACKOFF_MIN: Final = 1.0
BACKOFF_MAX: Final = 60.0
FROZEN_RETRY: Final = 60.0
STATE_FLUSH_INTERVAL: Final = 0.1
REGISTRY_DEBOUNCE: Final = 0.5
REGISTRY_ACK_TIMEOUT: Final = 10.0
SERVICE_TIMEOUT: Final = 15

LAN_MAX_CONNECTIONS: Final = 64
LAN_MAX_PRELOGIN: Final = 16
LAN_PRELOGIN_TIMEOUT: Final = 5.0
MAX_MESSAGE_BYTES: Final = 64 * 1024
# A policy repeats every entity for every member: 5,000 entities x 5 members are 4.6 MiB.
TUNNEL_MAX_MESSAGE_BYTES: Final = 32 * 1024 * 1024
STATE_BATCH_BYTES: Final = 256 * 1024
REGISTRY_BYTES: Final = 3_500_000  # the gateway closes the tunnel above 4 MiB
MAX_CONTROL_QUEUE: Final = 64
MAX_CHALLENGES: Final = 256
MAX_CHALLENGES_PER_DEVICE: Final = 8
DEDUPE_TTL: Final = 600
MAX_DEDUPE: Final = 4096
MAX_DEDUPE_PER_DEVICE: Final = 512

# Contract limits of registry.sync
MAX_MIRRORED_ENTITIES: Final = 5_000
MAX_AREAS: Final = 200
MAX_FLOORS: Final = 50

MAX_EVENTS: Final = 500
EVENT_BATCH: Final = 100

HISTORY_MAX_ENTITIES: Final = 20
HISTORY_MAX_RANGE: Final = 31 * 24 * 3600
HISTORY_STATISTICS_AFTER: Final = 10 * 24 * 3600  # the recorder keeps plain states for 10 days
HISTORY_MAX_POINTS: Final = 2_000
HISTORY_MAX_INFLIGHT: Final = 4
HISTORY_TIMEOUT: Final = 30.0

TEMP_MIN_C: Final = 10.0
TEMP_MAX_C: Final = 30.0

# Answers to a login that waiting won't change, each with a repair issue of the same name.
LINK_PROBLEMS = ("link_frozen", "wrong_link")
