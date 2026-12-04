Deleted Runs
============

**Admin > Deleted runs** lists every run that was deleted after it had been
Ready -- an Archived run, or an empty Draft that was Ready once -- with a
copy of the run and its :doc:`/user-guide/change-history`.

Before such a run is deleted, SeqSetup saves a full copy of it as it is at
that moment: its settings, its samples, and which sample sheet, JSON export
and validation report it points at. An Archived run still points at them,
exactly as they were made, and the files themselves stay in the
``run_exports`` collection -- so a copy keeps naming files that are still
there, and that collection must never be pruned (see
:doc:`/getting-started/deployment`). A Draft that was sent back from Ready
points at none: sending a run back to Draft drops them. If the copy cannot
be saved, the run is not deleted. Change history is never deleted, for any
run.

An empty Draft that was never Ready is deleted without a copy: it never
produced a sample sheet.

The page opens whatever else is stored. Deciding whether a delete finished
needs to know whether a run still exists, and SeqSetup asks only that -- it
does not read the run -- so a run whose record this version cannot read (see
:doc:`/user-guide/dashboard`) does not stop the page that accounts for
deletions. Such a run is listed as any other run that is still there: with
no row, because its delete did not finish.

Opening one row's details does read that row's own copy of the run. A copy
holding something this version cannot read, or cannot show, still opens:
see :ref:`one-deleted-run`.

.. figure:: /_static/screenshots/admin/deleted-runs.png
   :alt: The Deleted runs page: a table with one deleted run, showing its status when deleted, its number of samples, who created and who deleted it, when, and its state, with the table outlined.

   The Deleted runs list.

The list
--------

Newest first. Each row shows the run's name, its status when it was
deleted, how many samples it had, who created it, who deleted it and when,
and its **State**:

- **Deleted** -- the run was deleted and the copy is complete.
- **Deleted — not confirmed** -- the run was deleted, but SeqSetup stopped
  (or could not write to its database) before it marked the copy done. The
  copy is still the run as it was when it was deleted. If two people tried
  to delete it at the same moment and neither try was marked done, both are
  named under **Deleted by** ("anna or bo"): SeqSetup cannot tell which of
  them deleted it.

A delete that did not go through is not listed. If someone changes a run at
the moment it is being deleted, the delete is refused with "Someone else
changed or deleted this run at the same moment…", and the run stays as it
is. The :doc:`audit-trail` records every try as ``run.deleted`` or
``run.delete.failed``.

.. _one-deleted-run:

One deleted run
---------------

Select a run's name to see the copy: its description, status when deleted,
instrument and flowcell, who created and last changed it, who deleted it
and when, its Sample IDs, and its change history. A copy holding a value
this version of SeqSetup no longer accepts -- an instrument a later release
does not know, say -- or one the page cannot show -- a time stored as a
number -- still opens: the page says so and shows the run's
record exactly as it was kept, with its change history below.

.. figure:: /_static/screenshots/admin/deleted-run.png
   :alt: One deleted run: its details, its list of Sample IDs, and its change history, with the Sample IDs outlined.

   One deleted run, with its Sample IDs and change history.

The page is read only. A deleted run cannot be brought back from here, and
its sample sheet cannot be downloaded from here.

Who can do this
---------------

This page requires the **Admin** role.
