# Home3D wire contract

Version 1 (Phase 1). The backend, the Home Assistant plugin and the iOS app are all built against this file.
A change here lands in the same commit as the code that implements it.

`b64u` = base64url without padding. IDs are opaque ASCII strings such as `home_…`, `floor_…`, `mem_…`, `dev_…`.
Times are Unix seconds unless a field says otherwise. Unknown JSON fields and unknown message types are ignored.

Related files: `PERMISSIONS.md` (rule evaluation), `openapi.yaml` (REST), `messages.schema.json` (WebSocket frames),
`vectors/` (signature and permission vectors), `fixtures/` (sample payloads every client must decode).

## 1. Encoding and signatures

- `lp(x)` = u32 big-endian byte length of x, then x (UTF-8 for strings).
- **TLV** = `lp(domain)`, then for each field in the declared order `lp(name) lp(value)`. Integers are ASCII decimal.
  `params` (string→string) is one field: `u32be(count)`, then `lp(key) lp(value)` per pair, sorted by key bytes.
- **P-256** (`deviceKey`, `approvalKey`): ECDSA over SHA-256. Public key = 65-byte X9.63 uncompressed. Signature = raw 64-byte `r||s`.
  High-S is accepted, so a signature is never used as a unique ID. Nonces prevent replay.
- **Ed25519** (`link_key`, backend signing key, root keys): 32-byte public key, 64-byte signature.
- **Envelope**: `{"d":domain,"k":kid,"b":b64u(body JSON bytes),"s":b64u(sig)}`, Ed25519 over `lp(domain) lp(body bytes)`.
  The verifier passes the domain it expects and verifies the received bytes before parsing them.

| Domain | Kind | Signer | Fields or body |
|---|---|---|---|
| `home3d.device-register.v1` | TLV | deviceKey | challenge_id, device_pubkey, approval_pubkey |
| `home3d.session.v1` | TLV | deviceKey | device_id, nonce |
| `home3d.request.v1` | TLV | approvalKey | scope, device_id, method, path, body_sha256, nonce, expires_at |
| `home3d.pair-claim.v1` | TLV | approvalKey | session_id, home_id, link_id, member_id, device_id, device_pubkey, approval_pubkey, link_pubkey, spki_sha256 |
| `home3d.link-proof.v1` | TLV, Ed25519 | link_key | link_id, nonce |
| `home3d.approval.v1` | TLV | approvalKey | home_id, link_id, member_id, device_id, command_id, entity_id, action, params, nonce, expires_at |
| `home3d.lan-login.v1` | TLV | deviceKey | link_id, device_id, nonce, spki_sha256 |
| `home3d.backend-key.v1` | envelope | root key | kid, pubkey, seq, not_before, not_after |
| `home3d.policy.v1` | envelope | backend | see section 6 |
| `home3d.revocations.v1` | envelope | backend | home_id, link_id, seq, devices[], members[] (only grows) |
| `home3d.watch.v1` | envelope | backend | link_id, tunnel_epoch, command_id (watch ID), expires_at, resend, entities[] |
| `home3d.contact.v1` | envelope | backend | link_id, tunnel_epoch, nonce |
| `home3d.command.v1` | envelope | backend | link_id, tunnel_epoch, command_id, member_id, device_id, entity_id, action, params, expires_at, approval? |
| `home3d.lan-grant.v1` | envelope | backend | home_id, link_id, member_id, device_id, device_pubkey, kind, issued_at, expires_at |
| `home3d.stepup.v1` | envelope | link_key (kid `link`) | home_id, link_id, home_name, member_id, device_id, command_id, entity_id, entity_name, area, floor, state, action, params, nonce, expires_at |

**Backend key trust.** Two root keys (`root-online`, `root-offline`) sign the backend signing key. The plugin ships the root
public keys in `trust_roots.json` and accepts a backend key only with a valid `home3d.backend-key.v1` certificate, inside its
validity period, whose `seq` is not lower than the one it holds. A build with no roots refuses to pair. The repository ships no
roots until the key ceremony has been held.

## 2. Accounts and devices (REST on `serve`)

Errors are `{"message": code}` with the HTTP status. Login is per device: each installation makes `deviceKey` and `approvalKey`.

1. `POST /v1/auth/email/start {email, locale?}` → always `202 {challenge_id, expires_in: 600, resend_in: 60}`, whether or not the
   address has an account. The 6-digit code is made in the mail job and only its keyed hash is stored. 5 tries per challenge.
2. `POST /v1/auth/email/verify {challenge_id, code, sig, device: {name, platform, device_pubkey, approval_pubkey}}` →
   `200 {access_token, expires_at, user, device}`. `sig` = `home3d.device-register.v1`. Wrong code: `422 bad_code`. Used up, expired or
   unknown: `410 expired`.
   Social sign-in uses the same device registration signature (`challenge_id` = client raw `nonce`, whose base64url SHA-256 is
   embedded in the OIDC token's `nonce` claim):
   - `POST /v1/auth/apple {identity_token, nonce, sig, device}` (verified against Apple JWKS, `aud = ca.lifefarmer.home3d`).
   - `POST /v1/auth/google {id_token, nonce, sig, device}` (verified against Google JWKS, `aud ∈ HOME3D_GOOGLE_CLIENT_IDS`, `email_verified = true`).
   A verified non-private-relay email from Google or Apple automatically links to an existing account with that verified email
   (emitting `identity.linked` audit events in the user's homes); unverified emails and Apple private-relay addresses never link by
   email and instead key strictly on `(provider, sub)`. New devices signing in via Google or Apple follow the same confirmation and
   72-hour pending rules as email OTP. Linked methods are listed by `GET /v1/me/identities`, added while signed in by `POST /v1/me/identities/{provider}`
   (`provider` in `apple`, `google`, `email`; confirmed device + approval signature required; same JWKS/nonce/aud or email OTP
   verification as sign-in; returns `409 identity_in_use` if already owned by another account, idempotent `200` if already linked
   to this account, and emits `identity.linked` with `method: "manual"`; an account has at most one email sign-in
   identity, so linking an email while the account already has a different email identity returns
   `409 email_already_linked`), and unlinked by
   `DELETE /v1/me/identities/{identity_id}` (confirmed device + approval signature required; returns `409 last_identity` if it is
   the account's last remaining sign-in method, and emits `identity.unlinked` audit events).
3. `device.status`: `active`, or `pending` when the account already belongs to a home. A pending device sees no homes: every route
   except `/me`, `/me/devices` (own row only) and `/auth/*` returns `403 device_pending`. It becomes active when an active
   device approves it, or once `pending_until` (72 hours after signing in) has passed.
   `device.activation` says how it got in, and `device.confirmed` whether more than the mailbox speaks for it:

   | `activation` | Meaning | `confirmed` |
   |---|---|---|
   | `first_device` | The account had no other device and no home | yes |
   | `approved` | Another device of the account approved it | yes |
   | `strong_login` | Signed in with a passkey | yes |
   | `legacy` | From before this was recorded, and it hadn't waited | yes |
   | `wait` | Nobody approved it: still waiting, or the 72 hours went by | no |
   | `no_home` | The account had other devices, but no home to protect | no |

   **An unconfirmed device can't shut the owner out.** It gets `403 device_unconfirmed` for revoking any device but itself (the same answer
   for one that doesn't exist), approving a device and adding a passkey. Deleting the account, leaving or deleting a home, pairing a plugin
   and signed changes in a home without a plugin are refused the same way as long as the account has a confirmed device; without one it
   may, or nobody could end the account. A home the device made itself is exempt. Nor is it an approver when its account becomes admin.
   It may always sign out or revoke itself. Any later route that changes a way to sign in or to recover the account needs the same check.
   It becomes confirmed when a confirmed device calls `POST /v1/me/devices/{device_id}/approve`, which works on waiting and on unconfirmed
   active devices. Signing in again with Apple or a passkey makes a confirmed device too, if the account already had one of them. Time alone
   never confirms a device, and an account whose confirmed devices are all gone has no way back yet.
   The plugin isn't involved: its lists only ever see a revocation that was allowed.
4. Access tokens live 15 minutes. `POST /v1/auth/challenge {device_id}` → `{nonce, expires_in: 60}` (same answer for an unknown device),
   then `POST /v1/auth/token {device_id, nonce, sig}` → `{access_token, expires_at}`. `sig` = `home3d.session.v1`.
   `401` = the device was revoked or signed out; the app must sign in again.
5. Requests carry `Authorization: Bearer <access_token>`.

`POST /v1/auth/apple` and `/v1/auth/passkey/*` exist behind server switches. While a switch is off the route returns 404 and
`GET /v1/meta` reports it as `false`; the app hides the button.

**Signed requests.** Management changes need the approval key. `POST /v1/approvals/challenge {}` → `{nonce, expires_at}` (60 s, single use,
bound to the device). Then send the request with `X-Home3D-Approval: <nonce>.<expires_at>.<sig>`, where `sig` covers
`home3d.request.v1` with: `scope` = the home ID for `/v1/homes/{home_id}/…`, otherwise the user ID; `method` upper case; `path` the
request path without query; `body_sha256` = b64u(SHA-256(exact body bytes)). Missing or wrong: `403 approval_required` / `bad_signature` /
`replayed` / `expired`. The device must be an approver of that home. Before a home has a plugin, the owner's active device counts.
Operations marked **[signed]** in `openapi.yaml` need this.

**Who may grant what.** Nobody becomes `owner` through an invitation or a role change; transferring a home is a separate owner-signed operation
(Phase 2). Only the owner may give or take the `admin` role, or remove an admin. Nobody can change their own role, scope or rules.
Wall panels (`panel`) are enrolled separately and can't be invited.

## 3. Homes, floors and sync

- Every home route is under `/v1/homes/{home_id}/…`. Not a member, unknown home, unknown object, or an object on a floor the member can't
  see: `404 not_found`, always the same body. Visible but not allowed: `403 forbidden`.
- Creating a home also creates the floor `1F` (`level_index` 0) and one hidden `whole_house` floor.
- `GET …/sync?since=<cursor>` returns everything the app shows apart from live state. Unchanged: `{cursor, unchanged: true}`.
  Otherwise a full replacement (fixture `sync.json`). It holds only what the member may see.
  - `floors`: visible `level` floors, top first. Never contains `whole_house`.
  - `home.policy_epoch` and `floors_version` are null unless the member is owner or admin: a counter that moves would say something changed elsewhere.
  - `multi_floor`: true when the member can see more than one floor. False → the app shows **no** floor control anywhere.
  - `entities[].floor_id`: null when the area has no floor. `shared: true`: visible although its floor isn't; `floor_id` and `area_id` are null
    and the app lists it under "共用 / Shared" without naming a floor.
  - `setup.confirm_main_floor` (owner and admins): floors came from Home Assistant and nobody has confirmed the main floor yet.
- Floor name, order, elevation, ceiling height and basement presets are changed directly by an admin with `If-Match: "<version>"`
  (`412 version_conflict` when stale) and are audited. Anything that affects permissions goes through `POST …/admin/changes` **[signed]**.
- `POST …/floors {name, level_index | position, ceiling_height_m?, basement_exposure?}` (owner and admins; others `403 forbidden`, non-members `404`)
  adds a floor. `level_index` counts from the main floor: `1` goes right above it and pushes the floors from there up by one, `-1` right below.
  `0` or a level that would leave a gap is `422`. `position` is `top` or `bottom`. A name the home already uses, ignoring case, is `409 name_taken`.
  The name counts as edited (`name_overridden`). When it is the second floor, areas without a floor in Home Assistant stay on the first one,
  unless floors already limit someone; then an admin assigns them.
  Open apps get `sync.changed`.
- `level_index` is unique per home, the main floor is 0. `PUT …/floors/order {main_floor_id, floor_ids (top first)}` rewrites all indices and
  elevations in one transaction. Default elevation: ceiling height (2.4 m if unknown) + 0.3 m slab per floor.

- When a home gets its second floor, its existing models are marked unconfirmed. Until an admin says that each one shows only its own floor
  (`model.confirm_floor`), floor scopes, floor rules and floor-limited invitations are refused with `409 floor_unconfirmed`.

**Home Assistant floors.** The plugin reports them; Home3D never writes to Home Assistant.

| Situation | Backend does |
|---|---|
| First floors appear in HA | The implicit `1F` is linked to the likely main floor (level 0, else 1, else lowest ≥ 0, else highest). The rest are created. `confirm_main_floor` is set |
| New HA floor later | Linked to the floor made here that matches it, else created and linked at its level |
| Floor made in Home3D | Stays as it is through every sync, unlinked. Home Assistant isn't told |
| Renamed in HA | Followed, unless the name was edited in Home3D (`name_overridden`) |
| Deleted in HA | Unlinked only. The floor and its models stay |
| Area moved to another floor | No floor rule, restricted member or invitation in the home: followed at once. Otherwise the area is `pending` until an admin confirms **[signed]**; see `PERMISSIONS.md` |

A new HA floor matches an **unlinked** floor by, in this order:

1. Name, ignoring case and spaces around it.
2. Level. The linked floor nearest to the main one says how the two count (HA level minus `level_index`); a floor with the resulting level
   matches. If nothing is linked yet, HA level 0 is the main floor, and so is level 1 if HA has more than one floor but none at 0.

A match keeps the floor, its models, its rules and a name typed in Home3D. If floors already limit someone, an area that was confirmed on
another floor becomes `pending` instead of moving along. A wrong match is undone with `floor.unlink_ha` and `floor.link_ha`.

## 4. Pairing

- code = 16 characters of Crockford base32 (80 bit), valid 10 minutes, one use. It never reaches the backend.
- `code_hash` = b64u(SHA-256("home3d.pair-lookup.v1" || code)).
- `mac_key(side)` = HKDF-SHA256(ikm=code, salt="", info="home3d.pair-mac.v1." + side, 32), side = `plugin` | `app`.
- `plugin_mac` = b64u(HMAC(mac_key("plugin"), TLV("home3d.pair-plugin.v1", link_id, link_pubkey, spki_sha256))).
- `app_mac` = b64u(HMAC(mac_key("app"), TLV pair-claim)).
- QR text (not a URL): `HOME3D1:<code>`. The app accepts it with or without the prefix, spaces, hyphens and lower case.

| Call | By | Result |
|---|---|---|
| `POST /v1/plugin/pairing-sessions {code_hash, link_id, link_pubkey, spki_sha256, plugin_mac, version}` | plugin | `201 {session_id, expires_at}` |
| `GET /v1/plugin/pairing-sessions/{session_id}` | plugin, every 2 s | `{status: pending\|claimed\|expired, claim?, backend_key: envelope}` |
| `POST /v1/pairing/lookup {code_hash}` | app | `{session_id, link_id, link_pubkey, spki_sha256, plugin_mac}` |
| `POST /v1/homes/{home_id}/link/claim {session_id, member_id, device_id, device_pubkey, approval_pubkey, sig, app_mac}` | app, owner only | `200 {link_id}`; `409 already_linked` once the linked plugin has connected. Until then the owner may claim again, which replaces the unfinished pairing |

`claim` = `{home_id, home_name, owner_name, member_id, device_id, device_pubkey, approval_pubkey, sig, app_mac}`. The plugin checks `app_mac`, `sig` and the
backend key certificate, shows the home and owner names, and links only after the Home Assistant admin confirms. The app checks
`plugin_mac` before it signs. The app then waits for `link.status == "linked"` and the first entities in `sync`.

## 5. Tunnel: `GET /tunnel` (WebSocket, JSON text frames, on `realtime:serve`)

1. backend → `link.challenge {nonce}`
2. plugin → `link.proof {link_id, nonce, sig, version, token}`; `token` is the last stored rotation token or null.
3. backend → `link.ok {home_id, tunnel_epoch, next_token}`, or `error {code}` and close. The newest authenticated tunnel wins.
4. The plugin saves `next_token` to disk, then sends `link.token_stored {token_sha256}`. Only then does the old token stop working.

**Anti-clone.** The backend accepts the current or the not yet confirmed token. Any other token, or none when one is expected, means a
restored backup or a copy: the link becomes `frozen`, every tunnel of it closes with `link_frozen`, and the app shows it. The owner clears it
with the change `link.unfreeze` **[signed]**; the next login is then accepted whatever token it shows. The plugin keeps retrying every 60 s.

| From | Messages |
|---|---|
| backend → plugin | `trust.push {backend_key}`, `revocations.push {revocations}`, `policy.push {policy}`, `watch.set {watch}`, `registry.applied {revision}`, `event.applied {event_ids}`, `history.query {request_id, member_id, entity_ids, start, end, max_points}`, `health.ack {t, ack}`, `drain {within_ms}`; Phase 2: `stepup.request`, `command.execute` |
| plugin → backend | `health {t, nonce, remote_access?}`, `policy.applied {policy_epoch}`, `registry.sync {…}`, `state.batch {states}`, `event.batch {events}`, `history.result {request_id, series}`, `error {code, request_id?}`; Phase 2: `stepup.challenge`, `command.result`, `audit.batch` |

- `health` every 30 s with a fresh nonce. 75 s without data = reconnect, backoff 1 → 60 s with jitter. Only a backend-signed message
  moves the plugin's `last_contact`.
- `health.remote_access: false` = Home Assistant's admin has switched remote access off. The plugin says so at once, and again when it is back on.
  The tunnel stays up. The backend forgets all states and tells apps `home.status {online: false, reason: "remote_access_off"}`. Left out = on.
- The backend reads at most 50 frames a second from a plugin, 500 at once, and counts every 16 KB of a frame as one more. Faster senders wait.
- **registry.sync** `{revision, floors: [{ha_floor_id, name, level}], areas: [{ha_area_id, name, ha_floor_id}], entities: [{uid, entity_id, name,
  device_class, ha_area_id, ha_device_id, ha_device_area_id?, labels?, members?}]}`. `uid` is the entity registry ID and survives a rename. `ha_area_id` is the **effective** area
  (`async_get_effective_area_id`) for permissions. Optional `ha_device_area_id` is the device's area for grouping when it differs.
  Optional `labels` lists up to 32 distinct entity and device label names (200 characters each). Missing fields clear previous values.
  App sync entities expose `device_area_id` only for areas already visible to the member. Shared entities omit both grouping fields.
  `members` lists the entity IDs of a group and is absent otherwise. Sent after every login and at most 1 s after a change in the
  entity, device, area, floor or label registry. `revision` increases by one per change. Not acknowledged within 10 s → sent again (the full, current registry).
- Only entities in the registry (with a `unique_id`) are sent, in the domains `light switch input_boolean climate cover lock alarm_control_panel sensor binary_sensor fan media_player`.
  `fan` and `media_player` are view-only and send the state string without attributes.
  `camera person device_tracker` only when the plugin option is on (default off). ≤ 5,000 entities, 200 areas, 50 floors.
- **watch.set** lives 90 s and is renewed every 30 s. `resend: true` = send current values of all watched entities; false = only of newly watched
  ones. States leave the home only for watched entities.
- **event.batch** `{events: [{event_id, entity_id, uid, kind, state, previous, ts, severity?}]}` is always sent, watched or not: `alarm_control_panel` state changes (`triggered` = `critical`, `pending` = `high`, others = `normal`), `lock` state changes,
  `cover` with device_class garage/gate/door, `binary_sensor` with device_class door/garage_door/opening/lock/motion/occupancy/smoke/gas/
  moisture/problem. `kind` is the domain. The plugin keeps unacknowledged events (≤ 500, oldest dropped) and sends them again after a login.
- **history.result** `{request_id, series: [{entity_id, points: [[ts, state], …]}]}`, ≤ `max_points` per series, ascending. The plugin answers only for
  entities its own policy table lets that member see; otherwise `error not_visible` for the whole request.
- Limits: tunnel frame ≤ 4 MiB from the plugin, ≤ 32 MiB to it (the compiled policy of a large home), `state.batch` ≤ 256 KiB. Neither side drops a control frame: a tunnel that can't keep up is closed.

## 6. Policy

`home3d.policy.v1` body: `{home_id, link_id, policy_epoch, issued_at, members: {member_id: {role, kind, expires_at, history_from, entities: {entity_id: {level, attrs[],
ha_floor_id?, exception?}}}}}`.

- Missing entity = invisible. `level` ∈ `view control control_sensitive`. `attrs` = attribute names that may leave the home.
- `history_from`: null, or the time before which this member may not see history or events (floor-restricted members).
- `ha_floor_id` (string or null) is present on every row of a member who is floor-restricted or matched by a floor rule. It is the HA floor at compile
  time. `exception: true` marks a cross-floor exception. The plugin check that uses both arrives in Phase 2.
- Visible floors are not part of this table. The backend keeps them to itself.
- The plugin refuses a policy older than the one it holds and always answers with `policy.applied` carrying the epoch it now has.

## 7. App: `GET /app` (WebSocket on `realtime:serve`)

1. `POST …/realtime-ticket {}` → `{ticket, url}` (single use, 30 s).
2. app → `auth {ticket}` → `hello {home_id, member_id, tunnel_epoch}`. `tunnel_epoch` null = plugin offline.
3. app → `subscribe {entities: […] | null}` (null = everything visible) → `snapshot {seq, complete, states}`, then `entities.changed {seq, states}` at most
   every 100 ms. `complete: false` = values are still missing; the app must not present it as the whole home.

| App sends | App receives |
|---|---|
| `resync`, `ping {t}` (every 10 s), `history.query {request_id, entity_ids (≤ 20), start, end}` | `pong {t}`, `home.status {online, tunnel_epoch, reason?}`, `acl.changed {policy_epoch}` followed by a new `snapshot`, `sync.changed {floor_ids}`, `layout.published {floor_id, revision}`, `event.logged {event}`, `history.result {request_id, series}`, `session.revoked`, `drain {within_ms}`, `error {code, request_id?}` |

- `seq` counts the `entities.changed` frames of this connection. `acl.changed.policy_epoch` is null for everyone but owner and admins.
- One device may hold 16 connections, one home 200; the next one gets `error rate_limited`.
- `layout.published` tells owners and admins with access to the floor that a new revision committed. Refresh the floor layout by GET if newer. Keep unsaved edits until the user resolves a conflict. On reconnect fetch the latest revision, as notifications can be missed.
- After `acl.changed` or `sync.changed` the app calls `GET …/sync`. `sync.changed.floor_ids` lists only floors this member can see; null = home-wide.
- No frame for 10 s after a ping: the app greys out its values and reconnects. Backoff 0.5 → 30 s with full jitter; after `drain` at a random
  moment inside `within_ms`. A close without notice is treated the same way.
- One entity in `history.query` that isn't visible refuses the whole request (`error not_visible`). `start` is raised to `history_from`.
- `stepup.request` and `command.submit` (Phase 2) answer `not_allowed` while the server switch `commands` is off.
- Limits: 20 frames/s, burst 40; client frame ≤ 64 KiB; 8 database tasks in flight per home; beyond that `rate_limited`.

## 8. Codes

`bad_request` `bad_code` `bad_signature` `bad_key` `approval_required` `not_approver` `expired` `replayed` `revoked` `device_pending` `device_unconfirmed` `not_found` `not_member` `not_visible`
`forbidden` `not_allowed` `wrong_home` `wrong_link` `link_frozen` `already_linked` `already_member` `owns_homes` `version_conflict` `stale_epoch` `stale_policy` `floor_in_use`
`last_floor` `name_taken` `floor_unconfirmed` `offline` `unavailable` `rate_limited` `email_already_linked`; Phase 2: `state_changed` `offline_limit` `ha_error` `unknown_result`

## 9. Commands and LAN (Phase 2)

Wire member category (`kind` in `home3d.policy.v1` and `home3d.lan-grant.v1`): `resident` (owner, admin, adult, child, tenant), `panel`, or `guest`. REST `home_memberships.kind` remains `person` or `panel`. Only `resident` and `panel` receive the §5.5 offline expired-grant grace.

The code for commands, step-up approval and the LAN server is in the plugin and gateway, tested, and switched off. The rules are those of
Phase 0 (`phase0/contract/PROTOCOL.md` sections 4–6 and 10), including the offline grace for residents and wall panels.

**Alarm control panels.** Actions: `arm_away`, `arm_home`, `arm_night`, `disarm` (optional param `code`). `disarm` and changing arm mode when the current state is not `disarmed` are hard-coded `control_sensitive` in the plugin. The optional `code` parameter is transient: never persisted by the app, backend (`commands.params` stores `[redacted]`) or plugin, never logged or audited, never included in `stepup.request` / `stepup.challenge`, and omitted from `params` when signing/verifying `home3d.approval.v1`.

- **Plugin-stored PIN (`code_source`)**: every `alarm_control_panel` state carries non-secret `attributes.code_source` ∈ `"user"` (default, transient pass-through) | `"plugin"` (owner stored a dedicated PIN locally in HA plugin config). No PIN value ever crosses the wire. When `code_source` is `"plugin"`, disarm/mode-change still requires Face ID + `home3d.approval.v1` approval; the app omits `code` and the plugin injects its stored PIN only when calling HA. Enabling/disabling is owner-only and emits an audited `alarm.code_source_changed` entry.

## 10. Model uploads

`POST …/uploads` → `PUT …/parts/{n}` with `Content-Digest: sha-256=:<base64>:` (RFC 9530) and `Upload-Offset: <n × chunk_size>` → `POST …/complete` →
poll `GET …/uploads/{upload_id}` until `ready` or `failed`. Parts may arrive in any order and be sent again. Chunks are at most 32 MiB; the last one is shorter.
Downloads above 32 MiB need a `Range` of at most 32 MiB (`416` otherwise).

## 11. Local development ports (all 127.0.0.1)

postgres 55432 · redis 56379 · serve 18480 · realtime 18481 · Home Assistant 18123

## 12. Device notifications

The APNs payload follows `DevicePush` in OpenAPI (see `fixtures/device-push.json`).
The stable destination is `home3d://home/<home_id>/floor/<floor_id>/device/<entity_id>`.
Use the HA entity ID, e.g. `light.kitchen`, not its registry UID. The event type
is informational. No URL, state, access token or command travels in the payload.
The sender must authorize the recipient before building a payload. A notification
may outlive membership or a pin. On open, require the current home, visible
floor, authorized entity and matching pin before focusing it. Never run a command.

### Grouping registry synchronization

The authenticated tunnel accepts `grouping.execute` with a backend envelope
`command` signed under `home3d.grouping.v1`. The signed body binds `link_id`,
`tunnel_epoch`, `policy_epoch`, `actor` (owner/admin membership), `device_id`
(App installation), `command_id` (stable across retries), `at_ms` (Unix ms),
`expires_at` (Unix seconds, two-minute queue lifetime) and `field`.

- `pull` requests a fresh full registry even when the digest is unchanged.
- `room`, `tags` and `name` also bind `uid`, `entity_id` and nullable `ha_device_id`.
  A room carries `room: {name, ha_area_id, floor_name, ha_floor_id}`. IDs and
  floor name may be null. An explicit ID must still exist. When no ID is supplied,
  resolve by name before creating missing entries.
  Tags carry `add` and `remove` arrays of entity label names. Keep inherited labels.
  The name command carries an explicit `name` (1–255 trimmed characters without
  control characters, or null to clear the override). Change only the entity
  registry name and report the effective display name on the next snapshot.
- Reply on the current tunnel with `grouping.result`, `command_id`, `status`
  (applied, rejected or superseded) and optional safe `error` code (1–64 lowercase letters or underscores). Replays return
  the previous result. Expired commands must never mutate HA.

Registry entities with a direct area override on a linked device set `entity_only: true`.
Their room command carries a null `ha_device_id` to leave siblings alone.
Registry entities may include `entity_labels` (direct names only, empty when
cleared), `room_at_ms`, `tags_at_ms`, `name_at_ms`, `room_actor`, `tags_actor` and `name_actor` (HA user
IDs when supplied). Compare room, tags and name independently. Echo the originating
timestamp for App writes so a delayed echo cannot undo a more recent edit.
The effective area in registry.sync remains authoritative for authorization.

### Home Assistant automation bridge

Only the authenticated tunnel carries these frames. REST under
`/v1/homes/{home_id}/ha/` derives actor and installation from the session.
No caller-selected service, transport command, URL or file path. P1 implements
the capability probe and the reads specified below. Other recognized operations pass their guards and
return `unsupported_ha` without reading configs or changing HA.

* `automation.query {request_id,member_id,device_id,op,args}`. GET capabilities
  maps to `capabilities` and reports HA version, support and available helpers.
  GET automations/scripts/scenes maps to singular `.list` with {} or `.get`
  with {id}. GET traces maps to trace.list {id} or trace.get {id,run_id}.
  Other reads are blueprint.list {}, related {entity_id}, device-automations
  {device_id} (HA device), and POST validate {config} (managers only).
  Members can see all items and traces. Mask hidden references including names,
  states and attributes inside configs and traces in HA before returning results.
* `automation.execute {command}` uses the backend envelope domain
  `home3d.automation.v1`. Required signed fields are link_id, tunnel_epoch,
  policy_epoch, actor (member ID), device_id, command_id, op, target (id),
  base_hash (unquoted If-Match), payload_json (UTF-8 JSON object serialized
  as a string), payload_hash (b64u SHA-256 of those exact UTF-8 bytes),
  expires_at (at most 120 seconds away). Optional approval is {nonce,expires_at,sig}.
  PUT maps to singular .save with the config object, DELETE to .delete,
  POST to .run or automation.enable/disable. Non-save payload is {}.
  Require active owner/admin and remote access, serialize, rate limit, deduplicate
  command_id and recheck authority before dispatch. Never queue offline.
  Sensitive saves and runs require home3d.approval.v1 with entity_id=target,
  action=op, member_id=actor and params={base_hash,payload_hash}, using the
  enrolled device approval key and a single-use 60-second nonce issued by
  POST /v1/approvals/challenge. Verify the approval in both backend and HA.
  Resolve run contents locally or fail closed. In P0 all runs require approval.
  IDs are 1–128 ASCII letters, digits, underscores or hyphens. If-Match is a
  quoted SHA-256 digest (43 b64u or 64 hex characters). For approval, hash
  the compact UTF-8 payload serialized by the backend (serde_json object).
  The decoded body schema is messages.schema.json#/$defs/automationCommand.
* `automation.result` echoes exactly one request_id (read) or command_id (write)
  and exactly one data object or error code. Config limit 256 KiB, depth 20.
  Errors include bad_request, forbidden, expired, stale_policy, unsupported_ha,
  confirmation_required, read_only_yaml, validation_failed and version_conflict
  (HTTP 412). Audit metadata only, never a config, PIN or approval.

#### P1 read results

REST returns the tunnel data object directly (see fixtures/automation.json).
List and related return HAList. Resolve related in HA using both the visible
entity and its registry device, deduplicating by item. The entity_id prefix
identifies the domain. Use the opaque, cross-domain unique id unchanged for
detail and trace requests. Only automations and scripts have traces.
Enabled applies to automations. Unavailable metadata is null. editable means
manager and editor-addressable, always false for YAML-only items. P1 has no
mutations. HADetail includes the item plus a SHA-256 hex digest of the original
compact UTF-8 JSON config with sorted keys, before redaction. Render the returned
JSON as YAML. Redacted values appear as [redacted].
Trace list returns HARuns newest first. With run_id return HATrace, including
repeated steps in timestamp order. Times are ISO 8601. Only structural paths,
timings, status and error flags leave HA. Omit variables, context, error text
and raw service data. Set truncated when runs or steps were omitted.

#### P2 automation editor

Only owner/admin may validate, request device trigger choices or mutate.
GET device-automations accepts exactly one of device_id or entity_id (a pin,
resolved in HA). Return HADeviceTriggers. Each choice has an insertable
trigger config and HA capability fields (name, required, optional selector).
POST validate returns HAValidation, including the backend-computed payload_hash
of config using the same serialization as save. Show sensitive action names
and obtain approval for that digest before saving. Issues use zero-based dot
paths such as triggers.0.entity_id, retaining the input section spelling.
Create and duplicate use PUT with a fresh target new_<32 lowercase hex digits>,
64 zeroes as base_hash and no config id. HA assigns the suffix as its file id
and refuses collisions. Updates use the opaque catalog id and unmodified file id.
Save, enable and disable return HADetail. Delete returns {}. Never persist
redaction placeholders. Blueprint-backed automations remain outside this editor.
For structured failures the tunnel data object is HAEditorError. REST passes
it through with status 412 (version_conflict, current detail if available)
or 422 (validation_failed, issues). Bare tunnel errors remain supported.

#### P3 nested automation editor and manual run

HADeviceTriggers also returns conditions and actions arrays using the same
config/fields shape. These include device blocks and applicable target
suggestions. Preserve singleton blocks, aliases, unknown keys and list order
across nested edits. Validation paths use dotted keys and zero-based indices,
for example action.0.choose.1.sequence.0.target.

POST automations/{id} with If-Match and {command_id,action:"run",approval}
requires an active owner/admin and home3d.approval.v1 on every run. Confirm
the saved automation and list sensitive actions before signing. Bind
automation.run to the saved hash and the payload hash of UTF-8 {}. HA checks
the current version and dispatches only automation.trigger to the resolved
automation entity. Success returns HADetail and indicates dispatch, not
completion. No caller-supplied variables, service, or condition override.

#### P4 scripts and scenes

POST validate and the corresponding query args accept an optional domain
(automation by default, script or scene). The payload_hash still covers only
config. Use the P2 create, duplicate, conflict and delete conventions on
scripts/{id} and scenes/{id}. HA owns the script mapping key outside config.
Scenes retain their id on update and omit it on create. Preserve script fields,
mode and sequence, and scalar or structured scene entity states and attributes.
Save approval binds script.save or scene.save. Every run follows P3 with
script.run or scene.run and an empty payload, dispatching only the matching
domain's turn_on for the resolved entity. Enable and disable remain exclusive
to automations. Blueprint inputs remain outside this editor.

#### P5 automation blueprints

These editor operations require an active owner/admin with remote access.
GET blueprints (blueprint.list {}) returns HABlueprints. Each path is an
installed automation catalog key only. Never resolve caller paths on disk.
Flatten input sections, retaining HA selector descriptors and defaults.
POST blueprints/substitute (blueprint.substitute {config}) previews the full
automation draft, returning HABlueprintPreview or 422 HAEditorError. Never
execute the preview. Use the installed blueprint for validation and sensitivity
checks. Preserve use_blueprint.path and edit use_blueprint.input in place,
saving the original unexpanded draft through automation.save. Require approval
for blueprint saves and runs. Do not return secrets in previews or inputs.

POST blueprints/import {command_id,url} with If-Match of 64 quoted zeroes
signs blueprint.import with target automation, zero base hash and payload
{url}. Return the installed HABlueprint. Only canonical HTTPS raw.githubusercontent.com
owner/repo/ref/...yaml URLs (ASCII path segments, no dot segments, credentials,
ports, query, fragment or redirects) are allowed. Limit download to 256 KiB.
Install new automation blueprints only, never overwrite. Audit host only
alongside standard operation metadata. No offline queue.
