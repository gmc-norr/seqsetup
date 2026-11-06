"""Continue / Back to Run leaves the setup page only when the run holds what
the page shows.

Each setup control saves on its own when it is changed, and Continue saved
only the name, the description and the cycles. A control whose own save was
lost, or refused (a reagent kit while an Override Cycles is typed by hand),
still showed the new pick while the run kept the old one, and Continue went
on to the run as if it had been saved: the sheet took the stored instrument,
kit or i5 workflow, which the page no longer showed (outside review
2026-11-06, finding 1). Continue sends what every control shows, and the
server refuses it (409, nothing saved) when one differs from the run, naming
the setting and what the run has.
"""

from html.parser import HTMLParser

import pytest

from seqsetup.models.sample import Sample
from seqsetup.models.sequencing_run import InstrumentPlatform, RunCycles, SequencingRun
from .conftest import hold_edit_lock, run_version

ORIGIN = {"Origin": "http://testserver"}
RUN = "continue-shown-run"
NOVASEQ_6000 = InstrumentPlatform.NOVASEQ_6000


class _SetupFields(HTMLParser):
    """The fields Continue sends (htmx's hx-include of #run-setup-fields):
    every named input, textarea and select, each select with the option it
    shows. Fed only the part of the page between that div and the buttons."""

    def __init__(self):
        super().__init__()
        self.fields = {}
        self._select = None
        self._first = None
        self._textarea = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "input" and a.get("name") and "disabled" not in a:
            self.fields[a["name"]] = a.get("value") or ""
        elif tag == "textarea" and a.get("name"):
            self._textarea = a["name"]
            self.fields[a["name"]] = ""
        elif tag == "select" and a.get("name"):
            self._select, self._first = a["name"], None
        elif tag == "option" and self._select:
            value = a.get("value") or ""
            if self._first is None:
                self._first = value
            if "selected" in a:
                self.fields[self._select] = value

    def handle_data(self, data):
        if self._textarea:
            self.fields[self._textarea] += data

    def handle_endtag(self, tag):
        if tag == "textarea":
            self._textarea = None
        elif tag == "select" and self._select:
            self.fields.setdefault(self._select, self._first or "")
            self._select = None


def _run(ctx, *, platform=NOVASEQ_6000, flowcell="S4", reagent=300, i5="v1.5 reagents",
         samples=()):
    run = SequencingRun(
        id=RUN, run_name="Before", run_description="", instrument_platform=platform,
        flowcell_type=flowcell, reagent_cycles=reagent, i5_workflow=i5,
        run_cycles=RunCycles(151, 151, 8, 8),
    )
    for sample in samples:
        run.add_sample(sample)
    ctx.run_repo.save(run)
    hold_edit_lock(ctx, run.id)
    return run


def _shown(client):
    """What the setup page sends on Continue, as it is rendered now."""
    page = client.get(f"/runs/new/step/1?run_id={RUN}")
    assert page.status_code == 200
    part = page.text.split('id="run-setup-fields"', 1)[1].split('id="wizard-nav-step-1"', 1)[0]
    parser = _SetupFields()
    parser.feed(part)
    assert "run_version" in parser.fields and "instrument_platform" in parser.fields
    return parser.fields


def _continue(client, fields, **over):
    return client.post(f"/runs/{RUN}/setup", data={**fields, "run_name": "After", **over},
                       headers=ORIGIN)


def _unchanged(ctx, before):
    run = ctx.run_repo.get_by_id(RUN)
    return (run.run_name, run.updated_at) == ("Before", before)


class TestThePageAsShownIsSaved:
    """No refusal for a page that shows the run: every control as rendered."""

    @pytest.mark.parametrize("setup", [
        {},
        {"i5": ""},
        {"i5": "v1.0 reagents"},
        {"platform": InstrumentPlatform.NOVASEQ_X, "flowcell": "10B", "i5": "Standard"},
        {"platform": InstrumentPlatform.NOVASEQ_X, "flowcell": "10B", "i5": ""},
        {"flowcell": "NotAFlowcell"},
        {"flowcell": ""},
        {"reagent": 7},
    ], ids=["standard-i5", "no-i5-stored", "other-i5", "one-i5-workflow", "one-i5-none-stored",
            "unlisted-flowcell", "no-flowcell", "unlisted-kit"])
    def test_continue_saves(self, logged_in_client, fresh_app, setup):
        _app, ctx, _db = fresh_app
        _run(ctx, **setup)

        resp = _continue(logged_in_client, _shown(logged_in_client))

        assert resp.status_code == 200, resp.text
        assert ctx.run_repo.get_by_id(RUN).run_name == "After"

    def test_the_six_thousand_shows_two_i5_workflows(self, logged_in_client, fresh_app):
        """The tests below rely on it: the i5 select is on the page."""
        _app, ctx, _db = fresh_app
        _run(ctx)

        assert _shown(logged_in_client)["i5_workflow"] == "v1.5 reagents"


class TestASettingTheRunDoesNotHaveIsRefused:

    @pytest.mark.parametrize("field, value, held", [
        ("instrument_platform", "NovaSeq X Series", "Platform: NovaSeq 6000"),
        ("flowcell_type", "S2", "Flowcell: S4"),
        ("reagent_cycles", "200", "Reagent Kit: 300 cycles"),
        ("i5_workflow", "v1.0 reagents", "i5 workflow: v1.5 reagents"),
    ])
    def test_one_setting(self, logged_in_client, fresh_app, field, value, held):
        _app, ctx, _db = fresh_app
        _run(ctx)
        fields = _shown(logged_in_client)
        before = ctx.run_repo.get_by_id(RUN).updated_at
        assert fields[field] != value

        resp = _continue(logged_in_client, fields, **{field: value})

        assert resp.status_code == 409
        assert resp.text == (
            "The page shows a setting the run does not have, so nothing was saved: its "
            "own save did not go through, or the run's settings changed since the page "
            f"was opened. The run has {held}. Reload the page to see the run as it is, "
            "then make your change again.")
        assert _unchanged(ctx, before)

    def test_every_setting_that_differs_is_named(self, logged_in_client, fresh_app):
        _app, ctx, _db = fresh_app
        _run(ctx)
        fields = _shown(logged_in_client)
        before = ctx.run_repo.get_by_id(RUN).updated_at

        resp = _continue(logged_in_client, fields, flowcell_type="S2", i5_workflow="v1.0 reagents")

        assert resp.status_code == 409
        assert "The run has Flowcell: S4; i5 workflow: v1.5 reagents." in resp.text
        assert _unchanged(ctx, before)

    def test_no_i5_workflow_stored_means_the_standard_one(self, logged_in_client, fresh_app):
        _app, ctx, _db = fresh_app
        _run(ctx, i5="")
        before = ctx.run_repo.get_by_id(RUN).updated_at

        resp = _continue(logged_in_client, _shown(logged_in_client), i5_workflow="v1.0 reagents")

        assert resp.status_code == 409
        assert "The run has i5 workflow: v1.5 reagents." in resp.text
        assert _unchanged(ctx, before)

    def test_no_flowcell_stored_is_named(self, logged_in_client, fresh_app):
        _app, ctx, _db = fresh_app
        _run(ctx, flowcell="")
        before = ctx.run_repo.get_by_id(RUN).updated_at

        resp = _continue(logged_in_client, _shown(logged_in_client), flowcell_type="S4")

        assert resp.status_code == 409
        assert "The run has Flowcell: none set." in resp.text
        assert _unchanged(ctx, before)

    def test_a_reagent_kit_refused_for_a_typed_value(self, logged_in_client, fresh_app):
        """The review's case with no lost request: the kit's own save is
        refused while a sample has an Override Cycles typed by hand, and the
        select still shows the refused kit."""
        _app, ctx, _db = fresh_app
        _run(ctx, samples=[Sample(sample_id="TYPED-1", lanes=[1],
                                  override_cycles="U8Y143;I8;I8;Y151")])
        fields = _shown(logged_in_client)
        refused = logged_in_client.post(
            f"/runs/{RUN}/reagent-kit",
            data={"reagent_cycles": "200", "run_version": run_version(ctx, RUN)}, headers=ORIGIN)
        assert refused.status_code == 400
        before = ctx.run_repo.get_by_id(RUN).updated_at

        resp = _continue(logged_in_client, fields, reagent_cycles="200")

        assert resp.status_code == 409
        assert "The run has Reagent Kit: 300 cycles." in resp.text
        assert _unchanged(ctx, before)
        assert ctx.run_repo.get_by_id(RUN).reagent_cycles == 300


class TestASettingNotSentIsRefused:
    """Continue always sends every control the page shows."""

    @pytest.mark.parametrize("field", [
        "instrument_platform", "flowcell_type", "reagent_cycles", "i5_workflow"])
    def test_missing(self, logged_in_client, fresh_app, field):
        _app, ctx, _db = fresh_app
        _run(ctx)
        fields = _shown(logged_in_client)
        del fields[field]
        before = ctx.run_repo.get_by_id(RUN).updated_at

        resp = _continue(logged_in_client, fields)

        assert resp.status_code == 400
        assert resp.text == f"Missing field(s): {field}"
        assert _unchanged(ctx, before)

    def test_sent_twice(self, logged_in_client, fresh_app):
        _app, ctx, _db = fresh_app
        _run(ctx)
        fields = _shown(logged_in_client)
        before = ctx.run_repo.get_by_id(RUN).updated_at
        data = {**fields, "run_name": "After", "flowcell_type": [fields["flowcell_type"], "S2"]}

        resp = logged_in_client.post(f"/runs/{RUN}/setup", data=data, headers=ORIGIN)

        assert resp.status_code == 400
        assert resp.text == "Sent more than once: flowcell_type"
        assert _unchanged(ctx, before)

    def test_the_i5_workflow_is_needed_with_no_select_too(self, logged_in_client, fresh_app):
        _app, ctx, _db = fresh_app
        _run(ctx, platform=InstrumentPlatform.NOVASEQ_X, flowcell="10B", i5="Standard")
        fields = _shown(logged_in_client)
        del fields["i5_workflow"]

        resp = _continue(logged_in_client, fields)

        assert resp.status_code == 400
        assert resp.text == "Missing field(s): i5_workflow"


class TestWithNoI5Select:
    """An instrument with one i5 workflow shows no select; the page still
    sends the workflow it shows, hidden, so a sync that adds a workflow
    while the page is open does not make Continue ask for a field the page
    never had (outside review of 7c6fa41, finding 2)."""

    def _one_workflow_run(self, ctx, i5="Standard"):
        _run(ctx, platform=InstrumentPlatform.NOVASEQ_X, flowcell="10B", i5=i5)

    def test_the_page_sends_the_workflow_hidden(self, logged_in_client, fresh_app):
        _app, ctx, _db = fresh_app
        self._one_workflow_run(ctx)
        page = logged_in_client.get(f"/runs/new/step/1?run_id={RUN}").text

        assert '<div id="i5-workflow-config" class="form-group hidden">' in page
        assert '<input type="hidden" name="i5_workflow" value="Standard">' in page
        assert 'id="i5_workflow"' not in page

    @pytest.mark.parametrize("stored", ["Standard", ""])
    def test_a_workflow_added_while_the_page_is_open(
            self, logged_in_client, fresh_app, monkeypatch, stored):
        _app, ctx, _db = fresh_app
        self._one_workflow_run(ctx, i5=stored)
        fields = _shown(logged_in_client)
        monkeypatch.setattr("seqsetup.routes.runs.i5_workflow_names",
                            lambda name: ["Standard", "Added"])

        resp = _continue(logged_in_client, fields)

        assert resp.status_code == 200, resp.text
        assert ctx.run_repo.get_by_id(RUN).run_name == "After"

    def test_a_standard_workflow_changed_while_the_page_is_open(
            self, logged_in_client, fresh_app, monkeypatch):
        """The run stores no workflow, so the standard one is the run's: a
        sync that makes another one standard changes it under the page."""
        _app, ctx, _db = fresh_app
        self._one_workflow_run(ctx, i5="")
        fields = _shown(logged_in_client)
        before = ctx.run_repo.get_by_id(RUN).updated_at
        monkeypatch.setattr("seqsetup.routes.runs.i5_workflow_names",
                            lambda name: ["Added", "Standard"])

        resp = _continue(logged_in_client, fields)

        assert resp.status_code == 409
        assert "The run has i5 workflow: Added." in resp.text
        assert _unchanged(ctx, before)

    def test_another_hidden_workflow_is_refused(self, logged_in_client, fresh_app):
        _app, ctx, _db = fresh_app
        self._one_workflow_run(ctx)
        fields = _shown(logged_in_client)
        before = ctx.run_repo.get_by_id(RUN).updated_at

        resp = _continue(logged_in_client, fields, i5_workflow="Other")

        assert resp.status_code == 409
        assert "The run has i5 workflow: Standard." in resp.text
        assert _unchanged(ctx, before)
