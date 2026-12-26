# Permission rules

How the backend turns rules into the per-member entity table (`home3d.policy.v1`) and the backend-only set of visible floors.
`backend/crates/home3d-policy` implements it. `contract/policy_reference.py` is an independent Python implementation, and
`vectors/permissions.json` holds cases both must agree on.

## Inputs

- Levels, low to high: `none` < `view` < `control` < `control_sensitive`.
- A **rule** belongs to a role or to one member and targets one object: `entity`, `entity_set`, `area`, `floor`, `domain` or `all`.
  `floor` rules go up to `control`. A `model` rule uses `none`/`view`/`control` and applies to one model.
- An **entity_set** contains entities or whole HA devices. Entities later added to such a device belong to the set automatically.
- `floor_scope` of a member: `*` or a list of floors. An empty list means nothing. Owners and admins always have `*`.
- A **cross-floor exception** is a mark on one member's rule for one entity.

## One entity for one member

**Owner and admin**: `control_sensitive` for controllable domains, `view` for the rest. Rules don't apply to them.

Everyone else:

1. **Scope.** If `floor_scope` is a list and the entity has no floor, its area is pending, or its floor isn't in the list → `none`, unless this
   member has a cross-floor exception for the entity.
2. **Collect** matching rules. If the member and the role both have a rule on the same object, only the member's counts.
   - An entity with no area and no set isn't matched by `domain` and `all`. It is listed as "pending" for admins.
   - For `camera`, `person` and `device_tracker`, rules on `area`, `floor` and `domain` count only when they say `none`, and `all` doesn't count.
3. **Entity rule** present → that level. Exception: a role's entity rule is ignored when the member has a personal `none` on any wider object.
4. Any `none` on `entity_set`, `area`, `floor` or `domain` → `none`. (`all = none` is not decisive.)
5. First tier with a match in the order `entity_set`, `area`, `floor`, `domain`, `all`. Several in one tier: the lowest.
6. Nothing matched → `none`.

Then the caps: sensors and other non-controllable domains at most `view`; members of kind `panel` at most `control`; `floor` rules at most `control`.

**Pending areas.** When HA moved an area and the home has floor rules, restricted members or restricted invitations, the area is pending. Unrestricted
members get the lower result of evaluating it on the confirmed floor and on the reported floor. Restricted members don't see it (step 1).

**Groups.** An entity with `members` gets the lowest of its own result and the result of every member entity. A member that isn't in the
registry counts as `none`. A cycle counts as `none`.

## Visible floors

`floor_scope` minus the floors with an effective `floor = none` rule (the member's rule replaces the role's on the same floor). The value is `*` only if
the scope is `*` and nothing was subtracted. It is computed on its own and never derived from visible entities, so an exception for a
front-door lock doesn't expose the models on that floor. The `whole_house` floor is visible only with `*`.

A model is visible when its floor is visible and its `model` rule allows it (default `view`; `none` hides it). A model that may show more than its floor,
because it was made or begun while the home had one, is visible only with `*` until an admin has confirmed it.

## Floor layout editing

Only the current `owner` and `admin` roles may open the editor, publish, access drafts and underlays,
list history, restore revisions or receive layout events. The permission vectors call this decision
`can_edit_layout`. It is derived from the role alone and never granted by a rule, including a personal
`floor = control` grant. Other members receive 403 on a visible floor. Hidden floors retain 404.
Unknown roles fail closed. The invitation API continues to use `adult` and `child` for ordinary residents.

## Default roles

| Role | Rules |
|---|---|
| `owner`, `admin` | see above |
| `adult` | `all = control`, `domain alarm_control_panel = control` (arm-only; disarm/mode-change require explicit per-member `control_sensitive` grant) |
| `child` | `all = view`, `domain lock = none`, `domain alarm_control_panel = none` |
| `guest` | none |
| `tenant` | `domain alarm_control_panel = none`; choose floors, then `floor = control` for them. An invitation without `floor_scope` means no floor (for every other role: all) |
| `panel` | `all = control` |

## Interpretation notes

Three points are not spelled out in the plan. Each takes the stricter reading:

- A personal `all = none` also disables role entity rules (step 3).
- `none` on an area or domain blocks cameras and people, not only `none` on a floor (step 2).
- An unknown group member hides the group.
