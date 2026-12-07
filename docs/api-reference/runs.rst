Runs
====

The OpenAPI 3.1 schema at ``/api/openapi.json`` is the authoritative
description of the API surface (auto-generated from the route signatures in
``seqsetup.api.app``, and declaring the Bearer scheme every endpoint needs).
This document is a complementary reference.

.. important::
   Neither ``/api/openapi.json`` nor the Swagger UI page at ``/api/docs``
   can be opened in a browser. Both need an ``Authorization: Bearer
   <token>`` header, which a browser navigation does not send, so a
   signed-in user gets **401** -- and so do the page's own
   ``/api/docs/init.js`` and its fetch of the schema. On top of that the
   page loads Swagger UI itself from a public CDN
   (``cdn.jsdelivr.net``), so it needs internet access from the machine
   showing it; a lab with no outside network gets a blank page.

   To read the schema, fetch it with a token and point your own tool at it:

   .. code-block:: bash

      curl -H "Authorization: Bearer $SEQSETUP_TOKEN" \
        https://your-host/api/openapi.json > seqsetup-openapi.json

   Everything the API offers is written out in this reference, so you do
   not need either of those pages.

Access Restrictions
-------------------

The API only provides access to runs that have been finalized. Draft runs are
not accessible via the API to prevent exposure of incomplete or unapproved
configurations.

**Allowed statuses:** ``ready``, ``archived``

Attempting to access a draft run directly returns HTTP 403 Forbidden.
Specifying ``draft`` as the ``status`` filter on the list endpoint returns
HTTP 400 Bad Request.

Authentication
--------------

Every endpoint requires Bearer-token authentication::

    Authorization: Bearer <token>

Tokens are created by an admin via the SeqSetup UI under
**Admin → API Tokens**. Tokens expire by default (90 days, configurable on
creation up to 730 days). An expired or invalid token returns HTTP 401.

Per-IP rate limit is enforced before the bcrypt verification of the token,
so a credential-stuffing probe with rotating tokens does not load the CPU.
Exceeding the limit returns HTTP 429 with a ``Retry-After`` header.

List Runs
---------

``GET /api/runs``

List finalized sequencing runs as minimal summaries.

:``status``: Query parameter. Filter by run status. One of ``ready`` or
   ``archived``. Defaults to ``ready``.
:``limit``: Query parameter. Page size, 1–200. Defaults to 50.
   Out-of-range values return HTTP 422.
:``offset``: Query parameter. Zero-based offset into the result set.
   Defaults to 0; at most 2\ :sup:`63` - 1, the largest number MongoDB
   stores, else HTTP 422. The list is newest change first, and a run that
   changes status between two requests leaves the list or moves in it, so
   the pages after it shift: a client paging through should read the list
   again from offset 0 when ``total`` changes.

====== ============================================================
Status Meaning
====== ============================================================
200    Returns a paginated envelope (see below).
400    Invalid status (e.g., ``draft`` requested).
401    Missing or invalid Bearer token.
422    Invalid query parameter (out-of-range ``limit``, etc.).
429    Rate limit exceeded; see ``Retry-After``.
====== ============================================================

**Example request**::

   GET /api/runs?status=ready&limit=50 HTTP/1.1
   Authorization: Bearer <token>

**Example response**:

.. code-block:: json

   {
     "items": [
       {
         "id": "a1b2c3d4-...",
         "run_name": "Run_2025_001",
         "status": "ready",
         "instrument_platform": "NovaSeq X Series",
         "flowcell_type": "10B",
         "created_at": "2025-06-15T10:30:00Z",
         "updated_at": "2025-06-15T14:22:00Z",
         "created_by": "jdoe",
         "sample_count": 96,
         "target": {
           "samplesheet_v2": {
             "instrument": "NovaSeq X Series",
             "software": "BCL Convert",
             "software_version": "4.3.6",
             "i5_workflow": "Standard",
             "index2_column": "forward",
             "needs_runinfo_reverse_mark": true
           },
           "samplesheet_v1": null
         }
       }
     ],
     "total": 137,
     "limit": 50,
     "offset": 0
   }

.. note::

   **Breaking change (API v2.0):** Earlier versions of SeqSetup returned a
   bare JSON array of full run documents (samples, generated Sample
   Sheets, validation PDF base64, etc.) from this endpoint. That was a
   privacy/data-exposure concern (audit finding C1) — a token-holder
   enumerating runs could bulk-dump every finalized run's content. The
   endpoint now returns a paginated envelope of minimal summaries.
   The bulky payloads (samples, exports, PDF) are served only by the
   per-run endpoints documented below.

   If you depended on the old shape, you'll need to:

   1. Iterate the list with ``limit``/``offset`` (or fetch a single page
      with ``limit=200``).
   2. For each ``items[i].id`` you want full data for, call the
      appropriate per-run endpoint:
      ``GET /api/runs/{run_id}/json`` for the structured JSON metadata,
      ``GET /api/runs/{run_id}/samplesheet-v2`` for the Sample Sheet,
      etc.

List Response Envelope
----------------------

.. list-table::
   :header-rows: 1
   :widths: 25 15 60

   * - Field
     - Type
     - Description
   * - ``items``
     - array
     - Array of run-summary objects (see below).
   * - ``total``
     - integer
     - Total number of runs matching the status filter across all pages.
   * - ``limit``
     - integer
     - Page size used for this response (must be in [1, 200]; out-of-range values return HTTP 422).
   * - ``offset``
     - integer
     - Offset used for this response.

Run Summary Fields
------------------

Each entry in ``items`` is a minimal summary:

.. list-table::
   :header-rows: 1
   :widths: 25 15 60

   * - Field
     - Type
     - Description
   * - ``id``
     - string
     - Run identifier (UUID).
   * - ``run_name``
     - string
     - Operator-supplied run name.
   * - ``status``
     - string
     - ``ready`` or ``archived``.
   * - ``instrument_platform``
     - string
     - Display name (e.g., ``NovaSeq X Series``, ``MiSeq i100 Series``).
   * - ``flowcell_type``
     - string
     - Flowcell identifier (e.g., ``10B``).
   * - ``created_at``
     - string
     - ISO 8601 timestamp in UTC, ending in ``Z``.
   * - ``updated_at``
     - string
     - ISO 8601 timestamp in UTC, ending in ``Z``.
   * - ``created_by``
     - string
     - Username of the run creator.
   * - ``sample_count``
     - integer
     - Number of samples in the run.
   * - ``target``
     - object or null
     - Each stored Sample Sheet's target instrument and software, saved by
       Mark Ready with the sheets and never worked out again: a
       ``samplesheet_v2`` object, and a ``samplesheet_v1`` object or
       ``null`` when the run has no v1 sheet. ``null`` for a run marked
       Ready before SeqSetup saved targets.

Each ``target`` object:

.. list-table::
   :header-rows: 1
   :widths: 30 15 55

   * - Field
     - Type
     - Description
   * - ``instrument``
     - string
     - The run's instrument.
   * - ``software``
     - string
     - ``BCL Convert`` (v2 sheet) or ``bcl2fastq`` (v1 sheet).
   * - ``software_version``
     - string or null
     - The BCL Convert version the v2 sheet states in its
       ``[BCLConvert_Settings]``; ``null`` when it states none, and for a
       v1 sheet.
   * - ``i5_workflow``
     - string
     - The run's i5 workflow.
   * - ``index2_column``
     - string
     - ``forward`` (each sample's i5 as stored), ``reverse-complement``,
       or ``none`` (no sample has an i5).
   * - ``needs_runinfo_reverse_mark``
     - boolean
     - ``true`` when the sheet relies on BCL Convert acting on the
       ``IsReverseComplement="Y"`` mark that ``RunInfo.xml`` puts on the i5
       read (see :doc:`/admin-guide/instruments`).

For full sample / analysis / cycle-configuration data, use ``GET
/api/runs/{run_id}/json``.

Get SampleSheet v2
------------------

``GET /api/runs/{run_id}/samplesheet-v2``

Get the pre-generated SampleSheet v2 CSV (instrument-ready).

:``run_id``: Run UUID.

====== ============================================================
Status Meaning
====== ============================================================
200    Returns the SampleSheet v2 CSV (``Content-Type: text/csv``).
401    Missing or invalid Bearer token.
403    Run is a draft (not accessible via API).
404    Run not found.
429    Rate limit exceeded.
500    The stored file cannot be served as stored (see below).
====== ============================================================

**Example request**::

   GET /api/runs/a1b2c3d4-.../samplesheet-v2 HTTP/1.1
   Authorization: Bearer <token>

Get SampleSheet v1
------------------

``GET /api/runs/{run_id}/samplesheet-v1``

Get the pre-generated SampleSheet v1 CSV for instruments that support it
(e.g., MiSeq, NovaSeq 6000).

:``run_id``: Run UUID.

====== ============================================================
Status Meaning
====== ============================================================
200    Returns the SampleSheet v1 CSV.
401    Missing or invalid Bearer token.
403    Run is a draft.
404    Run not found or SampleSheet v1 not available for this run.
429    Rate limit exceeded.
500    The stored file cannot be served as stored (see below).
====== ============================================================

Get JSON Metadata
-----------------

``GET /api/runs/{run_id}/json``

Get the full pre-generated JSON metadata for a ready or archived run.
Contains the per-sample data (sample_id, indexes, lanes, override_cycles,
analyses, etc.) and full cycle configuration.

:``run_id``: Run UUID.

====== ============================================================
Status Meaning
====== ============================================================
200    Returns the JSON metadata.
401    Missing or invalid Bearer token.
403    Run is a draft.
404    Run not found.
429    Rate limit exceeded.
500    The stored file cannot be served as stored (see below).
====== ============================================================

Get Validation Report (JSON)
----------------------------

``GET /api/runs/{run_id}/validation-report``

Get the pre-generated validation report in JSON format. Its ``timestamp``
is when the report was made, in the server's time zone with its offset
from UTC (for example ``2026-03-10T10:17:04.512345+01:00``).

:``run_id``: Run UUID.

====== ============================================================
Status Meaning
====== ============================================================
200    Returns the validation report JSON.
401    Missing or invalid Bearer token.
403    Run is a draft.
404    Run not found.
429    Rate limit exceeded.
500    The stored file cannot be served as stored (see below).
====== ============================================================

Get Validation Report (PDF)
---------------------------

``GET /api/runs/{run_id}/validation-pdf``

Get the pre-generated validation report as a PDF document.

:``run_id``: Run UUID.

====== ============================================================
Status Meaning
====== ============================================================
200    Returns the validation report PDF.
401    Missing or invalid Bearer token.
403    Run is a draft.
404    Run not found.
429    Rate limit exceeded.
500    The stored file cannot be served as stored (see below).
====== ============================================================

.. _export-file-damaged:

When a stored file cannot be served
-----------------------------------

Each of the five files is stored as a record of its own, and the run names
it with its length and a SHA-256 of its bytes. Every reader -- these
endpoints, the web app's downloads, the API Exports pages -- hashes the
bytes it is about to hand out and compares them with what the run names.

If they do not match, or the record is missing, the answer is ``500`` with
a message naming the file. SeqSetup never falls back to another copy and
never writes the file afresh: a Ready run serves exactly the bytes its
checks passed, or nothing. Retrying does not help. The cause is a change
to the database outside SeqSetup -- a record removed or edited by hand, or
a partial restore from a backup that left the ``run_exports`` collection
behind. Tell your SeqSetup administrator; the event is in the audit trail
as ``run.export.damaged``.
