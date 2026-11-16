"""The dashboard's view contract, as one browser test that tries many orders.

The dashboard shows a search box, three tabs and a list of runs with Archive
and Delete buttons, and parts of it are redrawn by answers that land in any
order. Three outside reviews in a row (2026-11-06, rounds 1 to 3) each found
a new order in which the list ended up not showing what the person had asked
for. These are the rules a person can rely on, whatever the order:

- C1, the list follows the page. Once nothing is on its way, the list shows
  what the search box says; with an empty box it shows the tab the person
  asked for last.
- C2, a Yes is carried out and answered. An Archive or Delete the person
  confirmed is always sent, and a refusal of it is always shown.
- C3, a No changes nothing: not the run, not the list, not another action's
  answer.
- C4, the list is not older than the last change. After an Archive or Delete
  succeeded and nothing is on its way, the list shows that change.

The test drives the page only as a person does -- type in the box, click a
tab by its visible name, click Archive or Delete and answer the question --
and judges only what a person sees plus the stored run. It relies on three
hooks every design keeps: the search box ``#dashboard-search``, a row
``#run-item-<run id>``, and a tab control whose visible name starts with
Draft, Ready or Archived. Which tab is shown is told from the rows (the runs
seeded here have one status each and no status word in their names), never
from styling, and no ``hx-*`` attribute is read.

Answers are held and let go in a chosen order. A request is held by kind --
a READ of the list, or a CHANGE (Archive, Delete) -- told from its method
and path by the one table at the top (``LIST_READ_PATHS``,
``CHANGE_REQUESTS``). A design that asks for the list at another address
extends that table, and the extension is recorded in COMPARISON.md as a
cost. "Held" means the request itself waits and the server sees it only when
it is let go (``route.continue_``); in S3 and S4, whose reviews had the server
act before the next click, the server is asked at once and only the answer
waits (``route.fetch`` right after the step, ``route.fulfill`` at release).

Every wait is on an event -- the request a step sends, the network coming to
rest -- with a long timeout, never a fixed pause; this machine is shared and
slow. A step that sends nothing within ``STEP_SEND_MS`` is recorded, not
assumed, and the scenario is still judged at rest.

Named scenarios, each with its review's own steps:
  S1/S1b  a search typed while Archive is on its way (review of a1bc4f6, 1)
  S2      Archive clicked while one search is held and a newer one is typed
          (review of ff4ab48, 1)
  S3      No to a second Archive while the first one's answer is held
          (review of ff4ab48, 2)
  S4      a tab clicked while Archive's answer is held (review of ea526e1, 1)
  S5      a Delete refused by the server after a search removed its row
  S6a/b   a page loaded with no search box (only an unreadable run), a
          readable run appearing through a tab, then Archive / Delete

Generated orders: two- and three-step sequences over {T type a query, X clear
the box, B click a tab, AY Archive+Yes, AN Archive+No, DY Delete+Yes}, each
with its held answers let go in a chosen order, each judged on C1 to C4 at
rest. The comment above ``GENERATED`` says which sequences and orders are
tried and which are left out and why; ``test_how_many_orders`` prints the
count so no cap is silent.
"""

import itertools
import math
import re
import time
from collections import Counter
from urllib.parse import urlsplit

import pytest
from playwright.sync_api import TimeoutError as PlaywrightTimeout, expect

from seqsetup.models.sample import Sample
from seqsetup.models.sequencing_run import InstrumentPlatform, RunCycles, RunStatus, SequencingRun

pytestmark = pytest.mark.browser

# --- The one table a rival may extend. Record every extension in COMPARISON.md.
# A request is a READ of the list when it is a GET whose path matches one of
# these; a CHANGE when its method and path match one of those pairs.
LIST_READ_PATHS = (re.compile(r"^/$"), re.compile(r"^/dashboard(?:/|$)"))
CHANGE_REQUESTS = (
    ("POST", re.compile(r"^/runs/[^/]+/archive$")),
    ("DELETE", re.compile(r"^/runs/[^/]+$")),
)
# What the holder intercepts at all; everything else (scripts, styles, the
# login) is never touched.
ROUTED = re.compile(r"^https?://[^/]+(?:/|/dashboard(?:/[^?]*)?|/runs/[^/?]+(?:/archive)?)(?:\?.*)?$")

STEP_SEND_MS = 20_000     # a step's request should be on its way well within this
REST_MS = 90_000          # the network comes to rest well within this
_TOKENS = itertools.count(1)


def kind_of(method: str, url: str):
    path = urlsplit(url).path
    if method == "GET" and any(p.search(path) for p in LIST_READ_PATHS):
        return "read"
    for verb, pattern in CHANGE_REQUESTS:
        if method == verb and pattern.search(path):
            return "change"
    return None


def _short(url: str) -> str:
    parts = urlsplit(url)
    return parts.path + ("?" + parts.query if parts.query else "")


# --- Holding answers ----------------------------------------------------------

class Hold:
    def __init__(self, kind, method, url, route):
        self.kind, self.method, self.url, self.route = kind, method, url, route
        self.answer = None       # the server's answer, when held in transit
        self.released = False
        self.dead = False        # the page cancelled the request itself
        self.landed = False      # its answer reached the page

    def __repr__(self):
        return f"<{self.kind} {self.method} {self.url}>"


class Traffic:
    """Watches the page's list reads and changes, holds the ones asked for,
    and lets them go on request. ``mode`` is "request" (the request itself
    waits, and the server sees it only when it is let go -- the default) or
    "answer" (the server is asked as soon as the step is routed, from the
    test thread, and only the answer waits; S3 and S4, whose reviews had the
    server act first). Fetch-and-fulfill holds wedged Playwright's teardown
    twice in a long run, so they are kept to those two scenarios."""

    def __init__(self, page, mode="request"):
        self.page = page
        self.mode = mode
        self.holding = False
        self.hold_kinds = {"read", "change"}
        self.held: list[Hold] = []
        self.log: list[str] = []
        self.inflight: dict = {}                   # id(request) -> (seq, is a page load, key)
        self.seq = 0
        self.last_page_load_seq = 0                # seq of the last whole-page load request
        self.awaiting_route: Counter = Counter()   # seen, but its route handler has not run yet
        self.navigations = 0                       # whole-page loads of the main frame
        page.on("request", self._on_request)
        page.on("requestfinished", self._on_finished)
        page.on("requestfailed", self._on_failed)
        page.on("framenavigated", self._on_navigated)
        page.route(ROUTED, self._route)

    # -- events
    def _on_request(self, request):
        kind = kind_of(request.method, request.url)
        if kind is None:
            return
        self.seq += 1
        is_load = bool(request.is_navigation_request()) and request.frame == self.page.main_frame
        if is_load:
            self.last_page_load_seq = self.seq
        self.inflight[id(request)] = (self.seq, is_load, (request.method, request.url))
        self.awaiting_route[(request.method, request.url)] += 1
        self.log.append(f"sent     {kind:6} {request.method} {_short(request.url)}")

    def _on_finished(self, request):
        kind = kind_of(request.method, request.url)
        if kind is None:
            return
        self._done(request)
        self.log.append(f"answered {kind:6} {request.method} {_short(request.url)}")
        for hold in self.held:
            if hold.released and not hold.landed and not hold.dead and (
                    hold.route.request is request or hold.route.request.url == request.url):
                hold.landed = True
                break

    def _done(self, request):
        if self.inflight.pop(id(request), None) is None:
            key = (request.method, request.url)
            for rid, (_seq, _load, k) in list(self.inflight.items()):
                if k == key:
                    del self.inflight[rid]
                    break

    def _in_flight(self) -> int:
        """Requests still on their way. One the old page sent before a
        whole-page load replaced it died with that page and never reports
        back, so it does not count."""
        for rid, (seq, is_load, _k) in list(self.inflight.items()):
            if not is_load and seq < self.last_page_load_seq:
                del self.inflight[rid]
        return len(self.inflight)

    def _on_navigated(self, frame):
        if frame == self.page.main_frame:
            self.navigations += 1
            self.log.append(f"page load {_short(frame.url)}")

    def _on_failed(self, request):
        kind = kind_of(request.method, request.url)
        if kind is None:
            return
        self._done(request)
        self.log.append(f"cancelled {kind:5} {request.method} {_short(request.url)}")
        # A held request the page cancels -- before it is let go, or just
        # after (a request let go that the page had already given up is
        # reported cancelled only then) -- is dead: nothing of it lands.
        for hold in self.held:
            if hold.dead or hold.landed:
                continue
            if hold.route.request is request or (
                    hold.method == request.method and hold.route.request.url == request.url):
                hold.dead = True
                break

    def _route(self, route):
        """Runs inside Playwright's event dispatch, so it only decides: let
        the request through, or keep its route for the test thread. It never
        waits on anything itself -- a blocking call here (route.fetch) once
        wedged Playwright's sync layer for the rest of the session."""
        request = route.request
        kind = kind_of(request.method, request.url)
        if kind is None:
            route.continue_()
            return
        if self.holding and kind in self.hold_kinds:
            self.held.append(Hold(kind, request.method, _short(request.url), route))
            self.log.append(f"HELD     {kind:6} {request.method} {_short(request.url)}")
        else:
            route.continue_()
        self.awaiting_route[(request.method, request.url)] -= 1

    def wait_routed(self, request):
        """The route handler has dealt with ``request``: it was let through,
        or it is held -- and then, in answer mode, the server is asked now
        (``route.fetch`` from the test thread) so only the answer waits."""
        deadline = time.monotonic() + REST_MS / 1000
        key = (request.method, request.url)
        while self.awaiting_route[key] > 0:
            if time.monotonic() > deadline:
                raise AssertionError(f"{key} was never routed:\n" + self.dump())
            self.page.wait_for_timeout(20)
        self._fetch_held()

    def _fetch_held(self):
        if self.mode != "answer":
            return
        for hold in self.held:
            if hold.answer is None and not hold.released and not hold.dead:
                try:
                    hold.answer = hold.route.fetch()   # the server acts now; the answer waits
                    self.log.append(f"fetched  {hold!r} -> {hold.answer.status}")
                except Exception as exc:               # the page cancelled it meanwhile
                    hold.dead = True
                    self.log.append(f"could not fetch {hold!r}: {str(exc).splitlines()[0][:90]}")

    def close(self):
        """Leave nothing pending for the page's close: stop holding, let every
        held answer go, give every cancelled one a terminal action, then
        remove the route and whatever handlers are still in flight."""
        self.stop_holding()
        for hold in self.held:
            if not hold.released:
                self.release(hold)
        try:
            self.page.unroute_all(behavior="ignoreErrors")
        except Exception:
            pass

    # -- holding
    def hold(self, *kinds):
        self.hold_kinds = set(kinds) or {"read", "change"}
        self.holding = True

    def stop_holding(self):
        self.holding = False

    def live(self):
        return [h for h in self.held if not h.released and not h.dead]

    def release(self, hold: Hold) -> bool:
        hold.released = True
        if hold.dead:
            self.log.append(f"let go   {hold!r}: the page had already cancelled it")
            self._settle_route(hold)
            return False
        try:
            if hold.answer is not None:
                hold.route.fulfill(response=hold.answer)
            else:
                hold.route.continue_()      # request mode, or never fetched
        except Exception as exc:   # the page left or cancelled it meanwhile
            hold.dead = True
            self.log.append(f"let go   {hold!r}: not delivered ({str(exc).splitlines()[0][:90]})")
            self._settle_route(hold)
            return False
        self.log.append(f"let go   {hold!r}")
        return True

    @staticmethod
    def _settle_route(hold: Hold):
        """A route the page cancelled is given a terminal action anyway, so
        none is left pending for the page's close."""
        try:
            hold.route.abort()
        except Exception:
            pass

    def _wait_landed(self, hold: Hold):
        """The answer let go has reached the page (or the page cancelled it),
        so the next one let go lands after it: the order chosen is the order
        the answers land in."""
        deadline = time.monotonic() + REST_MS / 1000
        while not (hold.landed or hold.dead):
            self._in_flight()
            if id(hold.route.request) not in self.inflight:
                # A whole-page load replaced the document the request came
                # from; it died with that page, and nothing says so.
                hold.dead = True
                self.log.append(f"{hold!r}: the page left before it landed")
                break
            if time.monotonic() > deadline:
                raise AssertionError(f"{hold!r} never landed:\n" + self.dump())
            self.page.wait_for_timeout(20)

    def release_in(self, order):
        """Let the held answers go in this order, each landing before the
        next is let go. Holding stops first: what a design asks for after
        one lands (a refresh, a page load) is let through at once and races
        the answers still held. A hold taken after the order was chosen is
        let go last, in send order."""
        self.stop_holding()
        self._fetch_held()
        for i in order:
            if self.release(self.held[i]):
                self._wait_landed(self.held[i])
        for hold in self.live():
            if self.release(hold):
                self._wait_landed(hold)

    def release_all(self):
        """Let every held answer go, in the order they were sent."""
        self.release_in(range(len(self.held)))

    def changes_sent_for(self, run_id: str) -> int:
        return sum(1 for line in self.log
                   if line.startswith("sent") and "change" in line and f"/runs/{run_id}" in line)

    # -- rest
    def wait_for_rest(self):
        """Nothing on its way: no held answer, no list read or change in
        flight, and the network idle (Playwright's own 500 ms of quiet)."""
        deadline = time.monotonic() + REST_MS / 1000
        while True:
            self.page.wait_for_load_state("networkidle", timeout=REST_MS)
            assert not self.live(), f"the test left something held: {self.live()}"
            if self._in_flight() == 0:
                return
            if time.monotonic() > deadline:
                raise AssertionError("the page never came to rest:\n" + "\n".join(self.log))
            self.page.wait_for_timeout(50)

    def dump(self) -> str:
        return "\n".join(self.log)


# --- The runs, and the page as a person uses it -------------------------------

class World:
    """Four runs of one status each, named with a token that no other test's
    run carries, and what the person has asked for so far."""

    def __init__(self, app_ctx):
        n = next(_TOKENS)
        self.token = f"CTR{n:03d}"
        self.narrow = f"{self.token} Rune"          # the two Ready runs
        self.ids = {
            "delta": f"ctr{n:03d}-delta",            # Draft, empty: Delete
            "alpha": f"ctr{n:03d}-alpha",            # Ready: Archive
            "beta": f"ctr{n:03d}-beta",              # Ready: Archive
            "omega": f"ctr{n:03d}-omega",            # Archived
        }
        self.names = {
            "delta": f"{self.token} Delta",
            "alpha": f"{self.token} Rune Alpha",
            "beta": f"{self.token} Rune Beta",
            "omega": f"{self.token} Omega",
        }
        self.statuses = {"delta": RunStatus.DRAFT, "alpha": RunStatus.READY,
                         "beta": RunStatus.READY, "omega": RunStatus.ARCHIVED}
        self.app_ctx = app_ctx
        self.asked_tab = "draft"      # the page opens on Draft
        self.confirmed = []           # (key, "archive" | "delete")
        self.noes = []                # keys given a No
        self.dialogs = []
        self.answer_next = True
        self.notes = []

    def seed(self, keys=("delta", "alpha", "beta", "omega")):
        for key in keys:
            run = SequencingRun(
                id=self.ids[key], run_name=self.names[key],
                instrument_platform=InstrumentPlatform.NOVASEQ_X, flowcell_type="10B",
                run_cycles=RunCycles(151, 151, 8, 8), status=self.statuses[key],
                created_by="browser-admin", updated_by="browser-admin",
            )
            if key != "delta":
                run.add_sample(Sample(sample_id=f"{self.token}-{key.upper()}", lanes=[1]))
            self.app_ctx.run_repo.save(run)

    def clean(self):
        for run_id in self.ids.values():
            self.app_ctx.run_repo.collection.delete_one({"_id": run_id})

    def stored(self, key):
        return self.app_ctx.run_repo.get_by_id(self.ids[key])

    def on_dialog(self, dialog):
        self.dialogs.append(dialog.message)
        if self.answer_next:
            dialog.accept()
        else:
            dialog.dismiss()


@pytest.fixture
def world(app_ctx, logged_in_page):
    w = World(app_ctx)
    w.seed()
    logged_in_page.on("dialog", w.on_dialog)
    yield w
    w.clean()


@pytest.fixture
def traffic(logged_in_page):
    t = Traffic(logged_in_page)
    yield t
    t.close()


def tab_control(page, name: str):
    """The tab a person sees as Draft, Ready or Archived -- a button or a
    link whose visible name starts with that word (the count beside it may
    follow). Exactly one must be on the page."""
    control = page.locator("button, a").filter(has_text=re.compile(rf"^\s*{name}\b"))
    expect(control).to_have_count(1)
    return control


def row(page, world, key):
    return page.locator(f"#run-item-{world.ids[key]}")


def box_value(page) -> str:
    box = page.locator("#dashboard-search")
    return box.input_value() if box.count() else ""


def sent_with(page, traffic, kind, action, note_if_not=None, world=None):
    """Do ``action`` and wait for the request of ``kind`` it is expected to
    send. Returns the request, or None when none came within STEP_SEND_MS
    (recorded in the world's notes: a design that queues a step sends it
    later, or never; the scenario is judged at rest either way)."""
    if kind is None:
        action()
        return None
    try:
        with page.expect_request(lambda r: kind_of(r.method, r.url) == kind,
                                 timeout=STEP_SEND_MS) as info:
            action()
        traffic.wait_routed(info.value)
        return info.value
    except PlaywrightTimeout:
        if world is not None:
            world.notes.append(note_if_not or f"no {kind} request within {STEP_SEND_MS} ms")
        return None


def page_load_pending(traffic) -> bool:
    """A held request that is a whole-page load (a tab that is a link). While
    it is pending Playwright cannot drive the old page -- every DOM query waits
    for the load -- so no further step can be staged; the scenario is skipped,
    not judged. A person can still act on the old page then, and what the
    old page sent dies with it when the load lands."""
    return any(h.route.request.is_navigation_request() for h in traffic.live())


def skip_if_page_load_pending(traffic):
    if page_load_pending(traffic):
        traffic.release_all()
        pytest.skip("not stageable here: a tab click is a whole-page load, and the old page "
                    "cannot be driven while that load is held")


def click_tab(page, traffic, world, name):
    skip_if_page_load_pending(traffic)
    world.asked_tab = name.lower()
    # no_wait_after: a tab that is a link starts a page load, which may be
    # held; the click itself must not wait for it.
    return sent_with(page, traffic, "read", lambda: tab_control(page, name).click(no_wait_after=True),
                     world=world,
                     note_if_not=f"the {name} tab click sent no read within {STEP_SEND_MS} ms")


def type_query(page, traffic, world, text):
    skip_if_page_load_pending(traffic)
    return sent_with(page, traffic, "read", lambda: page.fill("#dashboard-search", text), world=world,
                     note_if_not=f"typing “{text}” sent no read within {STEP_SEND_MS} ms")


def press(page, traffic, world, key, button, yes: bool):
    """Click a row's Archive or Delete and answer its question. The question
    must be asked (no vacuous pass)."""
    skip_if_page_load_pending(traffic)
    before = len(world.dialogs)
    world.answer_next = yes
    control = row(page, world, key).get_by_role("button", name=button, exact=True)
    expect(control).to_be_visible()
    kind = "change" if yes else None
    request = sent_with(page, traffic, kind, control.click, world=world,
                        note_if_not=f"{button} on {key} (Yes) sent no change within {STEP_SEND_MS} ms")
    assert len(world.dialogs) == before + 1, (
        f"{button} on {key} asked no question: the click was dropped (C2)\n" + traffic.dump())
    if yes:
        world.confirmed.append((key, button.lower()))
    else:
        world.noes.append(key)
    return request


def open_dashboard(page, base_url, traffic, world):
    page.goto(f"{base_url}/")
    traffic.wait_for_rest()
    world.asked_tab = "draft"


def judge(page, world, traffic, refused=()):
    """C1 to C4 at rest, judged from the rows a person sees and the stored
    runs. Returns the list of broken promises (empty when all hold)."""
    problems = []
    query = box_value(page)
    for key, run_id in world.ids.items():
        run = world.stored(key)
        r = page.locator(f"#run-item-{run_id}")
        shown = r.count() > 0 and r.first.is_visible()
        if run is None:
            if shown:
                problems.append(f"C4: deleted run {key} is still listed")
            continue
        if query:
            should = query.lower() in run.run_name.lower()
            where = f"the search “{query}”"
        else:
            should = run.status.value == world.asked_tab
            where = f"the {world.asked_tab} tab (asked for last)"
        if should and not shown:
            problems.append(f"C1/C4: {key} ({run.status.value}) is missing from {where}")
        if shown and not should:
            problems.append(f"C1/C4: {key} ({run.status.value}) is listed on {where}")
        if shown and query and run.status.value.capitalize() not in r.first.inner_text():
            problems.append(f"C4: the row of {key} does not say {run.status.value.capitalize()}")
    for key, what in world.confirmed:
        run = world.stored(key)
        if traffic.changes_sent_for(world.ids[key]) == 0:
            problems.append(f"C2: the confirmed {what} of {key} was never sent")
        if key in refused:
            continue
        if what == "archive" and (run is None or run.status != RunStatus.ARCHIVED):
            problems.append(f"C2: the confirmed archive of {key} did not happen")
        if what == "delete" and run is not None:
            problems.append(f"C2: the confirmed delete of {key} did not happen")
    for key in world.noes:
        run = world.stored(key)
        if run is None or run.status != world.statuses[key]:
            problems.append(f"C3: a No changed {key}")
        if traffic.changes_sent_for(world.ids[key]) > 0:
            problems.append(f"C3: a No sent a request for {key}")
    return problems


def shown_message(page) -> str:
    """What a person is told: the error banner and the toast stack."""
    text = ""
    for selector in ("#error-banner", "#toast-stack"):
        loc = page.locator(selector)
        if loc.count():
            text += " " + loc.first.inner_text()
    return text


JUDGE_LOOKS = 6       # a second look while the page catches up, 300 ms apart


def settle(page, world, traffic, refused=()):
    """Wait for rest, then judge. The network can be quiet for Playwright's
    half second while the page's own script, starved on a loaded machine,
    has not yet sent the request an answer asks for; so a broken promise is
    looked at again a few times, each after a fresh rest, before it counts
    (a wrong view stays wrong; a late one catches up). The notes say when
    a later look was needed."""
    traffic.stop_holding()
    traffic.wait_for_rest()
    problems = judge(page, world, traffic, refused=refused)
    for look in range(2, JUDGE_LOOKS + 1):
        if not problems:
            break
        page.wait_for_timeout(300)
        traffic.wait_for_rest()
        problems = judge(page, world, traffic, refused=refused)
        if not problems:
            world.notes.append(f"judged clean only on look {look}")
    assert not problems, (
        "\n".join(problems) + "\n\nbox: “" + box_value(page) + "”, asked tab: " + world.asked_tab
        + "\nnotes: " + "; ".join(world.notes) + "\nrequests:\n" + traffic.dump())


# --- Named scenarios ----------------------------------------------------------

def _start_on_ready_tab(page, base_url, traffic, world):
    open_dashboard(page, base_url, traffic, world)
    assert click_tab(page, traffic, world, "Ready") is not None, "the Ready tab click sent nothing"
    traffic.wait_for_rest()
    expect(row(page, world, "alpha")).to_be_visible()
    expect(row(page, world, "beta")).to_be_visible()


@pytest.mark.parametrize("archive_first", [True, False], ids=["S1-archive-answered-first",
                                                               "S1b-search-answered-first"])
def test_S1_a_search_typed_while_archive_is_on_its_way(logged_in_page, base_url, world, traffic, archive_first):
    """Review of a1bc4f6, finding 1: search for a Ready run, Archive it from
    the result, type another search while the Archive is on its way. Each
    answer replaced the #dashboard there was when it was sent, so the second
    to land was lost: with Archive's first, the box read the new query above
    the old query's rows."""
    page = logged_in_page
    open_dashboard(page, base_url, traffic, world)
    assert type_query(page, traffic, world, world.names["alpha"]) is not None
    traffic.wait_for_rest()
    expect(row(page, world, "alpha")).to_be_visible()

    traffic.hold("read", "change")
    assert press(page, traffic, world, "alpha", "Archive", yes=True) is not None, "Archive was not sent"
    type_query(page, traffic, world, world.names["beta"])
    kinds = [h.kind for h in traffic.held]
    assert kinds[0] == "change", traffic.dump()
    if kinds == ["change", "read"]:
        traffic.release_in([0, 1] if archive_first else [1, 0])
    else:
        # A design that holds the search back while the Archive is on its
        # way (ff4ab48 queued it) sends it only after; both orders are then
        # the same one, and the scenario is judged at rest all the same.
        world.notes.append(f"held {kinds}: the new search was not sent while the Archive was on its way")
        traffic.release_all()
    settle(page, world, traffic)
    expect(page.locator("#dashboard-search")).to_have_value(world.names["beta"])


def test_S2_archive_clicked_while_a_search_waits_and_a_newer_one_is_typed(logged_in_page, base_url, world, traffic):
    """Review of ff4ab48, finding 1: on Ready with Alpha and Beta, start a
    search and hold it, type a second one, click Archive on Alpha. The click
    was queued and then dropped when the second search's answer removed its
    button: zero Archive requests, Alpha still Ready."""
    page = logged_in_page
    _start_on_ready_tab(page, base_url, traffic, world)

    traffic.hold("read")
    assert type_query(page, traffic, world, world.names["alpha"]) is not None, "the first search was not sent"
    type_query(page, traffic, world, world.names["beta"])    # a design may queue this one; noted if so
    assert traffic.held, "the first search was not held"
    press(page, traffic, world, "alpha", "Archive", yes=True)   # C2 judges whether it was sent
    traffic.release_all()
    settle(page, world, traffic)
    expect(page.locator("#dashboard-search")).to_have_value(world.names["beta"])


def test_S3_no_to_a_second_archive_while_the_first_answer_is_held(logged_in_page, base_url, world, traffic):
    """Review of ff4ab48, finding 2: confirm Archive for Alpha, let the server
    archive it but hold the answer; click Archive for Beta and say No. The
    second click called off Alpha's answer before the question, so the list
    still offered Archive for Alpha, with no word."""
    page = logged_in_page
    traffic.mode = "answer"
    _start_on_ready_tab(page, base_url, traffic, world)

    traffic.hold("change")
    assert press(page, traffic, world, "alpha", "Archive", yes=True) is not None, "Alpha's Archive was not sent"
    assert world.stored("alpha").status == RunStatus.ARCHIVED, "the server did not act on the held Archive:\n" + traffic.dump()
    press(page, traffic, world, "beta", "Archive", yes=False)
    assert len(traffic.held) == 1, traffic.held
    traffic.release(traffic.held[0])
    settle(page, world, traffic)
    expect(row(page, world, "beta").get_by_role("button", name="Archive", exact=True)).to_be_visible()


def test_S4_a_tab_clicked_while_archive_answer_is_held(logged_in_page, base_url, world, traffic):
    """Review of ea526e1, finding 1: on Ready, confirm Archive for Alpha and
    hold its answer; click Archived and hold that too; let Archive's answer
    go first. The refresh sent the tab last drawn (Ready) and called off the
    Archived request, so the view went back to Ready."""
    page = logged_in_page
    traffic.mode = "answer"
    _start_on_ready_tab(page, base_url, traffic, world)

    traffic.hold("read", "change")
    assert press(page, traffic, world, "alpha", "Archive", yes=True) is not None, "Archive was not sent"
    assert click_tab(page, traffic, world, "Archived") is not None, "the Archived tab click was not sent"
    assert [h.kind for h in traffic.held] == ["change", "read"], traffic.dump()
    traffic.release_in([0, 1])
    settle(page, world, traffic)
    expect(row(page, world, "alpha")).to_be_visible()
    expect(row(page, world, "omega")).to_be_visible()


def test_S5_a_delete_refused_after_a_search_removed_its_row(logged_in_page, base_url, world, traffic):
    """A Delete the server refuses after a search has removed its row: the
    refusal must still be shown. The DELETE itself is held (the server has
    not seen it); a search removes the row; a sample is added to the run in
    another tab; then the DELETE reaches the server, which refuses it."""
    page = logged_in_page
    traffic.mode = "request"
    open_dashboard(page, base_url, traffic, world)
    expect(row(page, world, "delta")).to_be_visible()

    traffic.hold("change")
    assert press(page, traffic, world, "delta", "Delete", yes=True) is not None, "Delete was not sent"
    traffic.stop_holding()
    if type_query(page, traffic, world, world.narrow) is None:
        # The premise -- a search removes the row before the server answers
        # the Delete -- cannot be staged on a design that holds the search
        # back while a Delete is on its way (ff4ab48 did); nothing to judge.
        traffic.release_all()
        pytest.skip("not stageable here: the search is held back while the Delete is on its way")
    expect(row(page, world, "delta")).to_have_count(0)
    run = world.stored("delta")
    run.add_sample(Sample(sample_id="ADDED-IN-ANOTHER-TAB", lanes=[1]))
    world.app_ctx.run_repo.save(run)

    assert len(traffic.held) == 1 and traffic.held[0].kind == "change", traffic.held
    traffic.release(traffic.held[0])
    settle(page, world, traffic, refused=("delta",))
    assert world.stored("delta") is not None, "the refused delete deleted the run"
    message = shown_message(page)
    assert "cannot be deleted" in message, f"the refusal was not shown; the page says: {message!r}"


@pytest.fixture
def only_an_unreadable_run(app_ctx):
    """Every other run moved aside for one test: the page must load with no
    readable run, so no search box. Restored whatever happens."""
    coll = app_ctx.run_repo.collection
    snapshot = list(coll.find({}))
    coll.delete_many({})
    bad = SequencingRun(id="ctr-unreadable", run_name="Unreadable",
                        instrument_platform=InstrumentPlatform.NOVASEQ_X, flowcell_type="10B",
                        run_cycles=RunCycles(151, 151, 8, 8), status=RunStatus.DRAFT).to_dict()
    bad["created_at"] = "not-a-date"
    coll.insert_one(bad)
    try:
        yield "ctr-unreadable"
    finally:
        coll.delete_many({})
        if snapshot:
            coll.insert_many(snapshot)


def _no_box_dashboard(page, base_url, traffic, world):
    open_dashboard(page, base_url, traffic, world)
    world.notes.append(f"search box on the page at load: {page.locator('#dashboard-search').count()}")
    expect(page.locator(".warning-message")).to_contain_text("could not be read")


def test_S6a_archive_on_a_page_loaded_with_no_search_box(logged_in_page, base_url, app_ctx, traffic,
                                                          only_an_unreadable_run):
    """Round-3 probe: the dashboard loaded with only an unreadable run (no
    box); two Ready runs appear through the Ready tab; Archive one. The list
    must end truthful: the archived run gone from Ready, the other still
    there, the notice still shown, never "No Runs Yet"."""
    page = logged_in_page
    world = World(app_ctx)
    page.on("dialog", world.on_dialog)
    try:
        _no_box_dashboard(page, base_url, traffic, world)
        world.seed(("alpha", "beta"))
        assert click_tab(page, traffic, world, "Ready") is not None
        traffic.wait_for_rest()
        expect(row(page, world, "alpha")).to_be_visible()
        assert press(page, traffic, world, "alpha", "Archive", yes=True) is not None, "Archive was not sent"
        settle(page, world, traffic)
        expect(page.locator(".warning-message")).to_contain_text("could not be read")
        assert page.get_by_text("No Runs Yet", exact=True).count() == 0
    finally:
        world.clean()


def test_S6b_delete_on_a_page_loaded_with_no_search_box(logged_in_page, base_url, app_ctx, traffic,
                                                         only_an_unreadable_run):
    """As S6a with Delete: two Archived runs appear through the Archived tab;
    the admin deletes one. The other must still be listed on Archived."""
    page = logged_in_page
    world = World(app_ctx)
    world.statuses["alpha"] = RunStatus.ARCHIVED     # two archived runs, one deleted
    page.on("dialog", world.on_dialog)
    try:
        _no_box_dashboard(page, base_url, traffic, world)
        world.seed(("omega", "alpha"))
        assert click_tab(page, traffic, world, "Archived") is not None
        traffic.wait_for_rest()
        expect(row(page, world, "omega")).to_be_visible()
        assert press(page, traffic, world, "omega", "Delete", yes=True) is not None, "Delete was not sent"
        settle(page, world, traffic)
        expect(page.locator(".warning-message")).to_contain_text("could not be read")
        assert page.get_by_text("No Runs Yet", exact=True).count() == 0
    finally:
        world.clean()


# --- Generated orders ---------------------------------------------------------
#
# Steps: T type a query (the token when the box is empty, the narrower query
# that matches the two Ready runs when it holds the token, the token again
# otherwise: every T changes the box), X clear the box, B click a tab (the
# next one round: Ready -> Archived -> Draft -> Ready, so every B asks for
# another view), AY Archive + Yes (Alpha, then Beta), AN Archive + No (Beta,
# or Alpha once Beta was confirmed), DY Delete + Yes (Delta, the empty draft).
#
# Start states, chosen so every step's control is on the page: "ready" (the
# Ready tab, box empty: Alpha and Beta with Archive), "draft" (the Draft tab:
# Delta with Delete), "search" (the box holds the token: all four rows, with
# Archive and Delete, and no tabs). A sequence is possible when one start
# state offers every step: a clear needs a query shown and a tab click needs
# the tabs shown, so B and X never meet; Delete and Archive together need the
# search, so B meets neither pair; at most one Delete, at most two Archive
# questions, and no No once both Ready runs are confirmed.
#
# Every step's answer is held; then holding stops, and the answers are let go
# in the chosen order (the follow-up a design sends when one lands -- a
# refresh, a page load -- goes through at once and races the rest).
#
# Tried: every possible 2-step sequence in every release order; every
# possible 3-step sequence that mixes reads and changes, with exactly one
# change in its two extreme orders (as sent, and reversed) and with two
# changes in the reversed order only. Left out, and why (time: the file must
# stay under about ten minutes): the four middle release orders of each
# 3-step sequence, the 3-step sequences made of reads only or of changes
# only, and every longer sequence. test_how_many_orders prints the count.

_STEPS = ("T", "X", "B", "AY", "AN", "DY")
_HOLDING = {"T", "X", "B", "AY", "DY"}
_READS = {"T", "X", "B"}
_NEXT_TAB = {"ready": "Archived", "archived": "Draft", "draft": "Ready"}


def _start_for(seq):
    archive = any(s in ("AY", "AN") for s in seq)
    delete, tab, clear = "DY" in seq, "B" in seq, "X" in seq
    if clear or (archive and delete):
        return None if tab else "search"
    if tab:
        return "draft" if delete else "ready"
    if archive:
        return "ready"
    return "draft" if delete else "ready"


def _possible(seq):
    """The start state from which every step of ``seq`` has its control on
    the page, or None."""
    start = _start_for(seq)
    if start is None or seq.count("DY") > 1:
        return None
    if seq.count("AY") + seq.count("AN") > 2 or (seq.count("AY") == 2 and "AN" in seq):
        return None
    box = "token" if start == "search" else ""
    for step in seq:
        if step == "T":
            box = "token" if box != "token" else "narrow"
        elif step == "X":
            if box == "":
                return None
            box = ""
    return start


def _orders():
    for n in (2, 3):
        for seq in itertools.product(_STEPS, repeat=n):
            start = _possible(seq)
            if start is None:
                continue
            reads = sum(1 for s in seq if s in _READS)
            changes = n - reads
            holds = sum(1 for s in seq if s in _HOLDING)
            last = math.factorial(holds) - 1
            if n == 2:
                picks = range(last + 1)
            elif reads and changes == 1:
                picks = sorted({0, last})
            elif reads and changes == 2:
                picks = [last]
            else:
                continue
            for k in picks:
                yield pytest.param(start, list(seq), k, id=f"G-{start}-{'.'.join(seq)}-r{k}")


GENERATED = list(_orders())


def test_how_many_orders():
    """Not a cap that hides: the count this file tries, printed."""
    named = 9
    two = sum(1 for p in GENERATED if len(p.values[1]) == 2)
    three = len(GENERATED) - two
    print(f"\n{len(GENERATED)} generated orders ({two} two-step, {three} three-step) "
          f"+ {named} named scenarios")
    assert (two, three) == (53, 168)


def _start(page, base_url, traffic, world, state):
    open_dashboard(page, base_url, traffic, world)
    if state == "ready":
        assert click_tab(page, traffic, world, "Ready") is not None, "the Ready tab click sent nothing"
        traffic.wait_for_rest()
        expect(row(page, world, "alpha")).to_be_visible()
        expect(row(page, world, "beta")).to_be_visible()
    elif state == "draft":
        assert click_tab(page, traffic, world, "Draft") is not None, "the Draft tab click sent nothing"
        traffic.wait_for_rest()
        expect(row(page, world, "delta")).to_be_visible()
    elif state == "search":
        assert type_query(page, traffic, world, world.token) is not None, "the search sent nothing"
        traffic.wait_for_rest()
        for key in world.ids:
            expect(row(page, world, key)).to_be_visible()
    else:
        raise ValueError(state)


def _step(page, traffic, world, step):
    if step == "T":
        skip_if_page_load_pending(traffic)
        text = world.token if box_value(page) != world.token else world.narrow
        return type_query(page, traffic, world, text)
    if step == "X":
        skip_if_page_load_pending(traffic)
        assert box_value(page) != "", "nothing to clear"
        return sent_with(page, traffic, "read", lambda: page.fill("#dashboard-search", ""), world=world,
                         note_if_not=f"clearing the box sent no read within {STEP_SEND_MS} ms")
    if step == "B":
        return click_tab(page, traffic, world, _NEXT_TAB[world.asked_tab])
    if step == "AY":
        done = {k for k, _ in world.confirmed}
        return press(page, traffic, world, "alpha" if "alpha" not in done else "beta", "Archive", yes=True)
    if step == "AN":
        done = {k for k, _ in world.confirmed}
        return press(page, traffic, world, "beta" if "beta" not in done else "alpha", "Archive", yes=False)
    if step == "DY":
        return press(page, traffic, world, "delta", "Delete", yes=True)
    raise ValueError(step)


@pytest.mark.parametrize("start,steps,order", GENERATED)
def test_generated_order(logged_in_page, base_url, world, traffic, start, steps, order):
    page = logged_in_page
    _start(page, base_url, traffic, world, start)

    traffic.hold("read", "change")
    for step in steps:
        _step(page, traffic, world, step)
    expected_holds = sum(1 for s in steps if s in _HOLDING)
    held = len(traffic.held)
    if expected_holds:
        assert held > 0, "nothing was held, so no order was tried: " + traffic.dump()
    if held != expected_holds:
        world.notes.append(f"{held} answers held, {expected_holds} expected")
    perms = list(itertools.permutations(range(held)))
    traffic.release_in(perms[order % len(perms)])
    settle(page, world, traffic)
