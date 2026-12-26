# Home3D for Home Assistant

Connects your Home Assistant to the Home3D app, so that the people you choose can see your home on a 3D model.

Home3D shows states, history and events. Owners and admins can also sync room assignments and tags with HA.
Device service calls remain disabled by default.
It needs Home Assistant 2026.11 or newer.

## Install

1. In HACS, add `https://github.com/dickwu/home3d-ha` as a custom repository of type **Integration** and install **Home3D**.
   Or copy `custom_components/home3d` into the `custom_components` folder of your Home Assistant configuration.
2. Restart Home Assistant.
3. Go to **Settings > Devices & services > Add integration** and choose **Home3D**.
4. Scan the QR code with the Home3D app, or type the code into the app. It works once, for 10 minutes.
5. Select **Submit** in Home Assistant and check the name of the home and the owner before you confirm.

If the dialog says that this build has no server keys, you have a copy made from the source code.
Install an official release instead.

## What leaves your home

The integration opens one encrypted connection to the Home3D server. It opens no port and does not search your network.

| Data | When |
| --- | --- |
| Floor, area, entity and label names, assignments, grouping change times and HA user IDs when available | After every change |
| States, with the attributes the app needs | Only while somebody is looking, and only for entities that somebody may see |
| Events of locks, doors, garage doors, motion, smoke, gas and water sensors | When they happen, for the event log |
| History | When a member asks for it; it is read from your own recorder and never goes back further than that member may see |

Cameras, people and device trackers are left out. To list them too, open the integration's **Configure** dialog.
Coordinates, access tokens and lock codes are never sent.

Entities need a unique ID to appear in Home3D.

## Grouping sync

With remote access enabled, an owner or admin can move a device to another HA area from Home3D.
An entity-only move changes that entity. A device move affects other entities inheriting the device area.
Missing rooms and their floors are created by name. Custom tags add or remove entity labels.
Removing a tag leaves the label available in HA and preserves any labels inherited from the device.
Hiding a card and changing a group display name affect only Home3D.

HA registry changes sync automatically. **Pull from HA** requests a fresh registry snapshot.
The server signs each request, and the integration checks the current membership, permissions and target.
The latest change wins separately for rooms and tags. Managers can review failures in the grouping sync log.

Before the first write of each integration session and UTC day, Home3D saves all five live registries
under `/config/home3d-backups/<UTC timestamp>/` (relative to your HA configuration directory).
It retains the latest 30 snapshots. They include private registry information and stay local.
A failed backup blocks the change. Removing Home3D leaves these snapshots in place.

## Turn it off

The switch **Allow remote access** stops states, events, history and grouping commands at once. The server cannot switch it back on.
While it is off, the app shows the home as offline.
The connection stays open for changes of who may see what, and the names in the first row of the table are still sent.
To stop everything, disable or remove the integration.
Removing the integration deletes its keys and link data from Home Assistant.

## "Home3D is paused: the owner has to confirm"

Every connection uses a new token. If an old one shows up, a backup was restored or a copy of your Home Assistant is
running somewhere, so Home3D stops until the owner confirms the connection in the app.
If nobody restored a backup, look for the copy first.

## Development

```sh
export HOME3D_SCRATCH=/tmp/home3d-phase1/ha      # venvs, config, logs, tokens
tools/setup_venv.sh 2026.12.3 $HOME3D_SCRATCH/venv-2026.12
$HOME3D_SCRATCH/venv-2026.12/bin/python tools/run_tests.py -q
tools/live_check.sh                              # macOS: a real Home Assistant, on 127.0.0.1 only
```

`tools/live_ha.sh` and `tools/ha_admin.py --help` start and drive that Home Assistant by hand.

License: Apache-2.0

## Contract sync

`contract/` is a read-only snapshot synced from `wu/home3d-backend`.
To refresh after contract changes:

```sh
tools/sync_contract.sh /path/to/home3d-backend
tools/sync_contract.sh --check
```
