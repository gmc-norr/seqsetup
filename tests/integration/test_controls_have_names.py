"""Every box a person fills in has a name a screen reader can read.

The setup page's Flowcell and Reagent Kit labels pointed at ids no box has
(``flowcell_type`` and ``reagent_cycles`` beside ``flowcell-select`` and
``reagent-kit-select``), so neither select had a name and clicking a label
focused nothing; the boxes of a user row opened for editing had none either
(outside review 2026-11-06, finding 3).
"""

import re

import pytest

from seqsetup.models.sequencing_run import SequencingRun
from .conftest import hold_edit_lock

RUN = "named-controls-run"


def _labels_and_ids(html):
    fors = re.findall(r'<label[^>]*\sfor="([^"]+)"', html)
    ids = set(re.findall(r'\sid="([^"]+)"', html))
    return fors, ids


class TestTheSetupPage:

    def test_every_label_names_a_box_on_the_page(self, logged_in_client, fresh_app):
        _app, ctx, _db = fresh_app
        ctx.run_repo.save(SequencingRun(id=RUN, run_name="Named"))
        hold_edit_lock(ctx, RUN)

        html = logged_in_client.get(f"/runs/new/step/1?run_id={RUN}").text
        fors, ids = _labels_and_ids(html)

        assert {"flowcell-select", "reagent-kit-select"} <= set(fors)
        assert [f for f in fors if f not in ids] == []


class TestTheUsersPage:

    @pytest.mark.parametrize("name, label", [
        ("display_name", "Display name"), ("email", "Email"), ("role", "Role"),
        ("password", "New password"),
    ])
    def test_each_edit_box_says_whose_it_is(self, logged_in_client, fresh_app, name, label):
        html = logged_in_client.get("/admin/users").text
        rows = re.findall(r'<tr id="user-row-([^"]+)".*?</tr>', html, re.S)
        assert rows

        for username in rows:
            row = re.search(rf'<tr id="user-row-{re.escape(username)}".*?</tr>', html, re.S).group(0)
            (box,) = re.findall(rf'<(?:input|select)[^>]*\sname="{name}"[^>]*>', row)
            assert f'aria-label="{label} for {username}"' in box, box
