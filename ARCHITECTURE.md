# SeqSetup architecture & conventions

Stack: FastAPI + Jinja2 + jinja2-fragments + Tailwind v4 + Alpine.js + Pydantic v2 + MongoDB.

This is the developer-facing conventions doc. Read this before adding a
new page, route, form, or client-side interaction. AI tools (Claude
Code, Claude Design, etc.) should be pointed at this file via
`CLAUDE.md`.

## Reference implementations

Look at these first when adding new code in their category:

| Need a... | Look at |
|---|---|
| Standalone page (GET only) | `src/seqsetup/routes/profiles.py` + `src/seqsetup/templates/profiles.html` |
| Page with HTMX swap fragments | `src/seqsetup/routes/dashboard.py` + `src/seqsetup/templates/dashboard.html` |
| Admin form with Pydantic + router-level admin guard | `src/seqsetup/routes/local_users.py` + `src/seqsetup/templates/admin/local_users.html` |
| Run-editing handler (load + check + mutate + save) | `src/seqsetup/routes/runs.py:update_run_name` |
| Multi-select with a bulk HTMX action | `src/seqsetup/templates/wizard/_sample_table.html` + `wizard/_bulk_lane_panel.html` + `src/seqsetup/static/js/app.js` (checkboxes, hidden forms, `data-action` delegation — not Alpine) |

## Routing rules

(See section 3 of `docs/design/2026-05-24-htmx-best-practices-redesign-design.md`
for the full rationale.)

1. One `APIRouter` per route module (`router = APIRouter(prefix=..., tags=..., dependencies=[...])`).
2. `app.py` registers each via `app.include_router(router)`. **Order matters** — specific paths before catch-all (e.g. `/runs/new/*` before `/runs/{run_id}`).
3. `ctx` comes from `Depends(get_ctx)`, never closure capture.
4. Admin guards go on the router via `dependencies=[Depends(require_admin_dep)]`. The dep MUST raise (router-level dep return values are ignored).
5. Editable-run handlers: `run: SequencingRun = Depends(get_editable_run)` to load+check; `with saving_run(run, ctx, request):` to persist mutations.
6. Pydantic form models: `form: Annotated[FooForm, Form()]`. Shared validators from `seqsetup.forms.validators`. Per-field clamp-vs-reject is deliberate and documented in the model. Some handlers in `routes/samples.py`, `routes/runs.py` and `routes/run_templates.py` take the whole submitted form instead, from the `submitted_form` dependency (`routes/dependencies.py`): the per-field HTMX ones (`update_sample_settings`) must, to see which fields were sent (CLAUDE.md, Partial updates); the rest only predate this rule. Every handler is a plain `def`, never `async def`: Starlette runs a `def` on a worker thread, and an `async def` held every other request for as long as its save took (review F9; `tests/integration/test_no_handler_blocks_the_loop.py`). The input bounds that matter live in the models either way.
7. Every HTML route: `response_class=HTMLResponse`.
8. HTMX swap fragments share URLs with their full-page counterparts — `Depends(is_htmx_request)` distinguishes.

## Application context

`app.py` creates one `AppContext(db)` and stores it on `app.state.ctx`.
Every repository is initialized there; feature switches live in settings,
so routes do not handle missing repositories. `Depends(get_ctx)` reads the
same context from the request's app. Login routes, authentication middleware,
the JSON API and the sync scheduler use that instance too.

Index assignment goes through `services/index_assignment.py:assign_index`:
assign the index, apply kit defaults and recalculate cycles together. Routes
check the shown rows, kit fingerprint and read-pattern compatibility before
entering `saving_run`; the shared operation performs no database writes.

## Authorization & access model

SeqSetup is **single-tenant by design**: any authenticated user with the
`standard` role may view, edit, export, validate, and (when archived) delete
**any** run in the system, addressed by `run_id`. There is no per-resource
owner field and no per-run ACL — the only authorization boundary is the
`admin` role, which gates configuration and user management (instruments,
auth, LIMS, index-kit upload, local users, API tokens) via
`require_admin_dep`. This is an accepted decision for a trusted laboratory
operator team that collaborates on shared runs; it is documented as a hard
contract in the module docstring of `routes/utils.py` (audit L1).

Who may *edit* a Draft at a given moment is a separate, concurrency
rule, not ownership: one person edits a Draft at a time (the user's
decision, 2026-10-13). `get_editable_run` refuses a change from anyone not
holding the run's edit lock (`services/edit_locks.py`), and anyone may take
the lock over after a confirmation, so no run belongs to anyone. The lock
is checked when a request loads the run, and the save checks only the
run's version; so when someone who did not hold the lock starts editing
(Edit run, on a free run too, or Take over) `routes/edit_lock.py` moves
the run's version on (`RunRepository.mark_changed`, a Draft only) after
writing the lock, and a change of the previous holder's that was already
past its check is refused by the version check. This needs
`get_editable_run` to load the run before it checks the lock, as it does.
Done editing moves nothing, so the holder's own last change on its way is
kept, unless someone starts editing before it lands.

This is a security review decision (2026-06-10): the shared-access model was
reviewed and **kept intentionally**. Introducing per-user run ownership is a
multi-tenant change that must be coordinated across the whole route surface,
the model layer, the JSON API, and the UI — implement it consistently or not
at all. Do not add a one-off ownership check to a single route.

## URL conventions

| Pattern | Example | Counter-example |
|---|---|---|
| Resource-oriented; plural nouns | `/admin/users` | `/admin/user` |
| HTTP method for CRUD | `DELETE /admin/users/{username}` | `POST /admin/users/{username}/delete` |
| State transitions: `POST /resource/{id}/{transition}` | `POST /runs/{id}/archive` | `POST /runs/{id}/set-status-to-ready` |
| Sub-resources for collection ops | `POST /runs/{id}/samples/bulk-delete` | `POST /bulk-delete-samples?run_id=…` |

## Template conventions

| Rule | Example |
|---|---|
| One file per page | `templates/dashboard.html` is the dashboard |
| Pages extend `_app_shell.html` (or `_base.html` for un-shelled pages) | `{% extends "_app_shell.html" %}` |
| HTMX swap targets are `{% block %}` regions inside the page | `{% block dashboard_content %}…{% endblock %}` |
| Block names match the swap target's role | `dashboard_content`, `validation_tabs` — not `block1` |
| A shared partial (used by ≥2 templates) keeps its `_` prefix, stays beside its main user, and is included by path | `wizard/_test_versions_hint.html` is `{% include "wizard/_test_versions_hint.html" %}`d from `runs/_paste_form.html`, `runs/_validate_panel.html` and `wizard/_bulk_lane_panel.html`. There is no `templates/partials/` directory; do not add one |
| Page-specific helpers are local includes inside the page directory | `wizard/_flowcell_select.html` |
| Pages set `page_title` and `active_route` via `{% set %}` | `{% set page_title = "Dashboard" %}` |
| Templates contain NO Python logic beyond filters/iteration | Route builds `kit_rows: list[dict]` → template loops |
| Tailwind classes inline; shared styles in `static/css/components.css` | `<div class="p-4 rounded shadow border bg-white">` |
| HTMX attributes hyphenated (`hx-post`) | (FT-style underscores are gone) |
| Page-level wrapper for HTMX re-target | `id="<page>-page"` (`#dashboard-page`) |
| List row | `id="<resource>-<id>"` (`#user-row-jdoe`) |
| Form field `name=` matches Pydantic model field name 1:1 | `<input name="username">` |

## Client-side JS

1. HTMX, Alpine, custom JS all vendored in `static/js/vendor/` (HTMX + Alpine) or `static/js/components/` (project components).
2. Load order in `_base.html`: HTMX first, `app.js` next, components, **Alpine LAST**. Component files register `Alpine.data(...)` and Alpine boots after.
3. Component files are self-contained: `document.addEventListener('alpine:init', () => Alpine.data('foo', () => ({...})))`. No imports, no cross-file deps.
4. **Authority boundary** (load-bearing rule): Alpine handles UI ephemera only — selected state, drag-over highlights, modal open/closed, filter inputs. The server is the source of truth for every domain fact. Mutations round-trip via HTMX, every time. One exception: the edit-lock heartbeat (`components/edit_lock.js`) posts with a plain `fetch`, because the Check panel and the step bar refresh after every non-GET HTMX request, and a heartbeat once a minute must not re-run the checks. It changes no run.
5. HX-Trigger event names: kebab-case, namespaced (`run-archived`, `toast`). The `toast` event's payload `{kind, message}` is consumed by the toast stack in `_base.html`.

## Alpine patterns

The two component files in `src/seqsetup/static/js/components/` are loaded
by `_base.html` and instantiated by templates:

- **toast_stack** — listens on `@toast.window`, renders a stack. **In use**: `_base.html` has `x-data="toastStack()"`.
- **edit_lock** — the edit-lock heartbeat (rule 4 above): posts with a plain `fetch` and shows the server's message when the lock is gone. **In use**: `runs/_edit_lock_beat.html` has `x-data='editLock(...)'`.

Sample selection, bulk actions and index drag-and-drop use plain checkboxes
and document-level event delegation in `static/js/app.js`. The bulk handlers
parse `sample_ids` with `_parse_sample_ids` in `routes/samples.py`.

## Form-validation reject-vs-clamp policy

Per CLAUDE.md hard rules:
- Strings: **clamp** (strip + truncate). Validator: `strip_and_truncate(max_len)`.
  Exception: the sample text in `SAMPLE_TEXT_LABELS` (`models/sample.py`:
  sample ID, sample name, project, test, worksheet ID) is **rejected** over
  `MAX_SAMPLE_TEXT` (256), never cut — a cut ID is another ID.
- Numbers: **clamp** to valid range. Validator: `clamp(lo, hi)`.
- DNA sequences: **reject** invalid bases. No form takes one; the `Index`
  model refuses them on every assignment (`VALID_DNA_RE`, `models/index.py`).
- Enums (e.g. `UserRole`): **reject** unknown values. (Pydantic default.)
- Password strength: **reject** weak. (Pydantic `Field(min_length=12)`.)

Each form model picks per field. Switching a field clamp→reject is a deliberate semantic change documented in the commit message.

## CSS

- Tailwind v4 utility classes inline in templates.
- `static/css/components.css` contains shared component-level styles
  (`.btn` family, `.sample-table`, `.config-panel`, etc.). Used by
  templates that need consistent component appearance across pages.
- `static/css/input.css` is the Tailwind entry point — imports
  `tailwindcss` and `components.css`.
- Output `static/css/app.css` is gitignored; built by `pixi run css`.
- `pixi run serve` builds CSS first (Phase 0 wiring).

## Stored data

Runs use `draft`, `ready` or `archived` status, and samples store a `lanes`
list. Exports live in immutable file records referenced by the run's
manifest; downloads verify the stored bytes and never generate replacements.
A missing required file, including an empty manifest on a Ready run, is
reported as damaged. API tokens use their stored prefix for lookup, and
index-kit document IDs are `name:version`.

There are no deployed older schemas to migrate. Keep one storage format in
application code and seed that same format in tests.

## Testing

- Unit tests: `tests/unit/`
- Integration: `tests/integration/` (mongomock + Starlette TestClient)
- Browser: `tests/browser/` (Playwright; `pixi run smoke-browser`) — despite the task
  name it runs the whole directory, which covers every page, not a smoke subset
- Every new page gets a smoke test asserting the page renders.
- Every new form route gets a 422 test asserting Pydantic validation errors render as HTML fragments with `HX-Retarget`/`HX-Reswap` for HTMX clients.
