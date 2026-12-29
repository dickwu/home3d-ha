# Home3D: Home Assistant automation support — architecture review and phased plan

Proposal for Peilin's approval. Nothing implemented, pushed or deployed.
Read-only review on the MacBook: home3d-backend main caab0c4, home3d-ios main 1a75a04, home3d-ha main 09f195c. All three were clean and none has an upstream branch, so nothing was pulled. HA API facts were checked against current home-assistant/core source.

## 1. Architecture review

- **Path to HA.** The app uses backend REST and the `/app` WebSocket; the backend reaches the plugin over the authenticated `/tunnel`. The plugin's LAN server exists, but device commands (`command.execute`, `stepup.request`) are compiled off (`ENABLE_CONTROL = False`).
- **Read precedent.** `history.query` → `history.result`/`error`. The plugin itself checks remote access and per-member visibility.
- **Write precedent.** Grouping writes (room, tags, name) use the backend-signed `home3d.grouping.v1` envelope in `grouping.execute`. The plugin checks link, tunnel epoch, expiry (2-minute queue), `policy_epoch`, owner/admin role and remote access, and re-checks just before applying. It serializes writes, dedupes by `command_id`, rate-limits, backs up registries before writing, and replies `grouping.result`. The backend audits `grouping.updated`. Automation writes should copy this pattern.
- **Trust.** The plugin accepts backend keys only via `trust_roots.json` certificates. Unknown tunnel message types are ignored.
- **Roles.** owner/admin have full control; adult, child, tenant, guest and panel follow rules and floor scope. Layout editing is owner/admin by role alone. Offline, sensitive actions need owner/admin and signed backend contact within 24 h.
- **Alarm PIN pattern.** Disarm and mode changes are hard-coded sensitive and need Face ID plus `home3d.approval.v1`. PINs are transient or stored only in the plugin, and always redacted.
- **3D mapping.** Layout pins (`LayoutPin.entityID`) place HA entities in the scene; deep links use the entity_id. Registry sync carries `ha_device_id`, so an entity resolves to its HA device.
- **Gap.** automation, script and scene entities are not mirrored, and no automation config leaves HA today.
- **Contract/CI.** Backend `contract/` is the source; iOS and HA sync it and pin `SYNC_SOURCE.json`. HA CI: contract check, gitleaks, hassfest, HACS, ruff, pytest (HA ≥ 2026.11; locally 2026.11 and 2026.12). Backend CI: `contract/check.py` and Rust tests on PostgreSQL. iOS: contract check and `tools/run_tests.sh` (core, iPhone, iPad, release).

## 2. HA APIs

| Need | HA API | HA admin-only |
|---|---|---|
| Read/save/delete automation, script, scene config | REST `/api/config/{automation\|script\|scene}/config/{key}`; internally the config editor | yes |
| Validate blocks | WS `validate_config` (structured errors per section) | yes |
| Traces | WS `trace/list`, `trace/get`, `trace/contexts` | yes |
| Related items (3D) | WS `search/related` | no |
| Device triggers/conditions/actions | WS `device_automation/{trigger,condition,action}/list` and `…/capabilities` | no |
| Suggestions, selectors | WS `get_triggers_for_target`, `get_conditions_for_target`, `get_services_for_target`, `get_services` | no |
| Blueprints | WS `blueprint/list`, `blueprint/import`, `blueprint/substitute` | yes |
| Enable/disable, run | `automation.turn_on/turn_off/trigger`, `script.turn_on`, `scene.turn_on` | — |

**How the plugin calls them.** The plugin runs inside HA, so it should call HA's internal helpers (config editor, trace store, search, device automation, blueprints, validation) directly, not open a loopback WebSocket with a stored admin token. These helpers are not public API, so each gets a thin adapter tested on HA 2026.11 and 2026.12.

**No arbitrary proxy.** The tunnel exposes only named operations (`automation.list`, `automation.save`, `trace.get`, `blueprint.list`, …), each with its own schema, size limit and role check. The app can never supply a WS command type, REST path, arbitrary service call or file path. Most of these HA APIs are admin-only, so the plugin's own role check is the real boundary.

## 3. Data flow and contract changes

- **Tunnel read:** `automation.query {request_id, member_id, device_id, op, args}` → `automation.result`, like `history.query`.
- **Tunnel write:** `automation.execute {command}`, new envelope `home3d.automation.v1` binding link_id, tunnel_epoch, policy_epoch, actor, device_id, command_id, op, target, base_hash, payload hash, expires_at; same idempotency, locking and re-authorization as grouping.
- **REST** under `/v1/homes/{home_id}/ha/`: `automations[/{id}]`, `scripts`, `scenes`, `traces`, `blueprints`, `related?entity_id=`, `device-automations?device_id=`, `validate`, `capabilities`. Writes send `If-Match: "<hash>"`; stale gives `412 version_conflict`. New codes: `read_only_yaml`, `validation_failed`, `unsupported_ha`, `confirmation_required`. Optional app event `automations.changed`.

Per operation:
- **List:** id, entity_id, name, enabled, last_triggered, mode, source (ui/yaml/blueprint), editable.
- **Detail:** config JSON, `hash` (SHA-256 of canonical JSON), editable.
- **Create/edit/duplicate:** full config plus base_hash → plugin checks role, hash, editability → HA validation → config editor save (HA writes YAML and reloads) → new config and hash.
- **Enable/disable/run/delete:** matching service, or hash-checked delete. Run is owner/admin only.
- **Traces:** list runs, fetch one run; trim large traces, strip secrets.
- **3D related:** tapped pin entity_id → its `ha_device_id`; related search on both; return referencing automations, scripts, scenes.
- **Create from device:** that device's triggers/conditions/actions and capabilities plus target suggestions, editor opens prefilled.
- **Blueprints:** list, import URL (allowlisted), substitute for preview, save automation with `use_blueprint`.

## 4. Cross-cutting design

- **Validation:** HA decides. `validate_config` gives live feedback; save validation errors map to block paths so the UI highlights the block. Plugin limits: config ≤ 256 KiB, depth ≤ 20.
- **Round trip:** order-preserving JSON (`JSONValue` exists in iOS). The node tree keeps every original key; unknown keys and block types stay intact and show as read-only cards with YAML. YAML automations the editor cannot address (packages, or no id) are read-only. Aliases (`trigger`/`triggers`, `service`/`action`, `platform`) are kept as written.
- **Schema-driven editor:** a block catalog (fields, selector, nesting slots) generated from HA descriptions where possible, hand-written for building blocks; unknown types use the read-only card. Selectors: entity, device, area, floor, label, target, time, duration, number, boolean, select, text, template, nested lists, object. Blueprint input selectors use the same renderers.
- **Concurrency:** hash on every detail; mismatch returns the current version and offers reload or save-as-copy; unsaved edits are kept.
- **Permissions:** backend returns 403 to non owner/admin writes; the plugin independently requires owner/admin, and checks policy epoch, standing and remote access. UI hiding is cosmetic.
- **Member visibility:** configs and traces can name hidden entities (open question 1). Proposal: show members only items whose referenced entities are all visible to them.
- **Audit:** backend records actor, device, op, target, before/after hash, result, and blueprint import host. No config bodies; alarm `code` redacted.
- **Safety:** saving or running configs with sensitive actions (alarm disarm/mode change, unlock/open, garage/gate open, restart/stop, shell/python) asks for confirmation listing them; alarm actions follow alarm role rules (open question 2). Blueprint import makes HA fetch a URL: https only, host allowlist, reject redirects to private addresses.
- **Offline:** cached reads marked stale; writes, runs and imports refused when the tunnel is down or remote access is off; no offline edit queue; LAN not used.
- **i18n:** new `Automations.xcstrings` (zh-Hans, en), checked by `StringCatalogTests`; untranslated blocks show the HA type key.
- **iPhone/iPad:** iPhone pushes list → detail → editor, block editor in sheets. iPad uses list | editor | inspector/trace columns beside 3D. Both get an "Automations" section on the 3D device sheet.
- **Accessibility:** VoiceOver labels including nesting depth, reordering via accessibility actions, Dynamic Type, clear state/error indicators, Reduce Motion.

## 5. Milestones

- **P0 Contract and plugin adapter** (backend, HA): messages, REST skeleton, signed write envelope, operation whitelist, HA adapters, HA version capability probe. *Accept:* contract checks pass in all repos; unknown ops, non-admin writes, stale policy and expired commands refused; green on HA 2026.11 and 2026.12. *Risk:* medium (internal HA APIs).
- **P1 Read-only list/detail/traces + 3D related** (all repos): lists and details for automations, scripts, scenes; YAML view; trace timeline; device sheet section; member read rules. *Accept:* read-only flags correct for YAML items; traces match HA; device tap lists referencing items; member writes get 403. *Risk:* low–medium.
- **P2 Editor core + all triggers:** node tree and round trip, hash conflicts, validation display, create/duplicate/enable/disable/delete/save; all trigger types (state, numeric_state, time, time_pattern, sun, event, zone, template, device, mqtt, webhook, homeassistant, calendar, tag, sentence, …); create-from-device prefill. *Accept:* fixtures round-trip unchanged including unknown keys; stale hash shows conflict; invalid trigger shows HA error on its block. *Risk:* high (fidelity).
- **P3 Conditions and actions, nested:** conditions incl. and/or/not, template, device, trigger; actions incl. service with target/data, delay, wait_template, wait_for_trigger, if/then/else, choose, repeat (count/while/until/for_each), parallel, sequence, variables, stop, event, scene, device actions; run with confirmation. *Accept:* nested fixtures round-trip; moving blocks across nests keeps data; dangerous actions confirmed. *Risk:* high (nesting UI on iPhone).
- **P4 Scripts and scenes:** script fields, modes, sequence; scene entity states; run. *Accept:* create/edit/duplicate/delete with same conflict and permission rules. *Risk:* medium.
- **P5 Blueprints:** list, inputs rendered by selector, allowlisted import, substitute preview, create from blueprint, edit inputs. *Accept:* allowed import works, other hosts refused; blueprint automations editable via inputs with config preserved. *Risk:* medium (URL fetch).
- **P6 Polish:** zh/en, iPad layout, accessibility, manager audit view, large configs, error states, demo data, acceptance checklist. *Accept:* snapshots on iPhone/iPad, zh/en, light/dark, large text; all suites green. *Risk:* low.

Each milestone splits into small commits per repo, contract first.

## 6. Test strategy

- **HA pytest (2026.11, 2026.12):** adapters, whitelist rejection, role/policy/expiry/remote-access checks, idempotent retries, hash conflicts, YAML read-only detection, round-trip fixtures, validation error mapping, trace trimming/redaction, blueprint allowlist, related search.
- **Backend:** REST authorization per role, home isolation (RLS), envelope contents, offline errors, audit rows.
- **Contract:** `contract/check.py`, fixtures for new messages, `sync_contract.sh --check`.
- **iOS:** Home3DCore unit tests (node tree, round trip, conflicts, permissions, fixtures); UI tests on iPhone and iPad simulators (list, editor, 3D related, member read-only); snapshot tests; `StringCatalogTests`.
- **Live:** optional loopback HA (`tools/live_check.sh`); never the real home without approval.

## 7. Open questions

1. Members are read-only, but may they see automations that reference entities hidden from them, or should those be hidden or masked? May members view traces?
2. For automations with alarm disarm or other sensitive actions, is a confirmation dialog enough for owner/admin, or should saving/running require Face ID approval like the alarm panel?

## 8. Decisions (Peilin, 2026-12-29)

The plan is approved. Start with P0 using Codex. These decisions resolve section 7 and supersede any conflicting earlier text in this plan.

1. Members see ALL automations/scripts/scenes, even those that reference entities hidden from them; hidden entities (and their names/states/attributes in config) are masked/redacted by the plugin before leaving HA.
2. Members may view run history and traces, with the same masking rule.
3. Saving or running a config containing sensitive actions (alarm disarm/mode change, unlock/open, garage/gate open, restart/stop, shell/python, etc.) requires Face ID approval via the existing home3d.approval.v1 flow, same as the alarm panel — not just a confirmation dialog.
4. Editing is owner/admin only; members read-only. Editor is fully visual. 3D integration: view and create by device. Scope includes automations, scripts, scenes, blueprints, runs/traces.
