LIMS Integration
=================

SeqSetup can pull a worklist of samples from an external system -- typically a
LIMS -- over a REST API, instead of pasting them by hand. The integration is
**disabled by default** and must be configured by an administrator from
**Admin > LIMS Integration**.

Configuring the connection
---------------------------

.. figure:: /_static/screenshots/admin/lims-settings.png
   :alt: The LIMS Integration settings form, with Base URL filled in, Enable LIMS Integration checked, and the Save Configuration button outlined.

   The **LIMS Integration** settings form, with **Save Configuration** outlined.

**Base URL**
   The root URL of the external API, e.g. ``https://lims.example.com/api``.
   SeqSetup derives two endpoints from it (see below).

**API Key**
   Not a field on this page. The key comes only from the
   ``SEQSETUP_LIMS_API_KEY`` environment variable, which the *operator* sets
   on the server, so the secret never reaches the database or a database
   backup. When it is set, SeqSetup sends it as an ``api-key`` header on
   every request::

      api-key: <the value of SEQSETUP_LIMS_API_KEY>

   When it is unset, requests carry no ``api-key`` header at all.

   The key goes to **one server only**: the one the operator names in
   ``SEQSETUP_LIMS_HOST``, written as **Base URL** writes it, with no
   ``https://``, port or path (for example ``lims.example.com``). A request
   to any other host is refused before its name is looked up, and the page
   says which host the server's settings name. Without this, anyone who
   could change **Base URL** could point it at a server of their own and
   read the key off the next request. SeqSetup refuses to start while
   ``SEQSETUP_LIMS_API_KEY`` is set and ``SEQSETUP_LIMS_HOST`` is not, or
   while ``SEQSETUP_LIMS_HOST`` is anything but a plain server name.

   The key must be **the key alone**: a line break or any other control
   character in it cannot go in a request header. SeqSetup refuses to start
   while ``SEQSETUP_LIMS_API_KEY`` holds one, and says so naming the variable
   and never its value; if one is set after the start, nothing is asked of
   the LIMS and the page says *"The LIMS API key holds a line break or
   another control character, so nothing was asked of the LIMS. An
   administrator must set SEQSETUP_LIMS_API_KEY again, to the key alone (see
   Admin > Sample API). The key itself is not shown anywhere."* The usual
   cause is a key file's own newline -- ``export
   SEQSETUP_LIMS_API_KEY=$(tr -d '\r\n' < keyfile)`` strips it. Before this
   check, such a key was quoted in full in the message every user saw on the
   run page.

   An older version of SeqSetup had a key box here and stored what was typed
   into it. A key left behind by one of those versions is **never used**. The
   page says it is there, and the next save of this page removes it. Before
   deploying this version, an operator can check whether a key is still
   stored (see :ref:`lims-stored-key-check`).

**Enabled**
   Turns the integration on or off. While disabled -- or while **Base URL**
   is empty -- the **From LIMS** tab on the sample-entry screen, and its
   **Load Worklists** button, do not appear at all; there is no way to reach
   them and no in-between "visible but refused" state.

**Field Mappings**
   Optional, and narrower than it looks: four of these fields (**Worksheet
   ID field**, **Investigator field**, **Updated timestamp field**,
   **Samples field**) rename the fields SeqSetup reads from the *worklist
   listing and worklist-detail* response envelope -- for example, if your
   API calls the worklist ID ``AL`` instead of ``id``. The *sample-level*
   field names in the **Field Mapping** table further below (``sample_id``,
   ``index_i7``, etc.) are recognized from a fixed set of aliases and are
   not admin-configurable, with two exceptions: **Worksheet ID field**
   doubles as a sample-level alias too, since a sample row may carry its own
   ``worksheet_id``; and **Test version field** names the sample-level field
   that holds each sample's test version, when your LIMS does not call it
   ``test_version``.

.. warning::
   If you enable the integration with an unreachable **Base URL**, SeqSetup
   tests the connection immediately on save. On failure, it force-disables
   the integration, saves it disabled, and shows the connection error --
   rather than saving an integration that looks enabled but cannot be
   reached. On success it shows how many worksheets a run would list, and
   how many other entries of the reply are not listed (see List Worklists).

Network safety (SSRF protection)
------------------------------------

Because the LIMS URL and API key are attacker-reachable if a browser or a
compromised dependency can ever influence them, every LIMS request is
validated before it is sent, regardless of who is logged in:

- When ``SEQSETUP_LIMS_HOST`` is set, a request to any other host is
  refused before its name is looked up (see **API Key** above). It must be
  set while ``SEQSETUP_LIMS_API_KEY`` is.
- The hostname is DNS-resolved, and the connection is pinned to the resolved
  IP -- the same address that was validated, not whatever a second DNS
  lookup might return a moment later (closes a DNS-rebinding window).
- Any resolved address that is loopback, link-local, RFC1918 private,
  multicast, reserved, unspecified, CGNAT (100.64.0.0/10), or IETF
  protocol-assignment space (192.0.0.0/24) is **refused**, unless the
  operator listed the network it is on (see below). This is what stops a
  LIMS configuration from being used to reach services on SeqSetup's own
  host or internal network (SSRF).
- Plain **HTTP is refused** -- only HTTPS is allowed -- because the api-key
  would otherwise travel in clear text.
- The HTTPS connection verifies the server's TLS certificate (via Python's
  default SSL context), so a network position that cannot present a
  certificate the client trusts cannot intercept the request.
- The response body is capped at 10 MB.

Both restrictions can be lifted, but only via environment variables the
*operator* sets on the server, never from the admin UI:

- ``SEQSETUP_LIMS_ALLOWED_NETS`` -- a comma-separated list of networks in
  CIDR form (``10.0.0.0/8, 192.168.10.0/24``) that a LIMS may be on, for a
  LIMS on a private corporate network. Only the listed networks are opened.
  Link-local (where cloud instance metadata lives), multicast, unspecified
  and reserved addresses stay refused however they are listed, and a list
  that names a network reaching into one of those ranges stops SeqSetup at
  start. Loopback is the exception: ``127.0.0.0/8`` and ``::1/128`` may be
  listed, and loopback is refused whenever they are not.
- ``SEQSETUP_LIMS_ALLOW_HTTP=1`` -- allow plain HTTP.

Treat each as a deliberate, audited decision for that one deployment --
production should set neither, and should reach its LIMS over HTTPS on a
public or explicitly allow-listed address. See
:doc:`/getting-started/deployment` for the full rule, including the removed
``SEQSETUP_LIMS_ALLOW_PRIVATE_NETS``, which now stops the start.

Expected API Contract
---------------------

The external API must implement two endpoints.

List Worklists
^^^^^^^^^^^^^^

``GET {base_url}/worksheets?detail=true&page_size=200``

Returns a JSON array of worklist objects (or a two-element
``[worklists, pagination]`` array -- the first element is used). Each object
must include at least an ``id`` field. A ``name`` field is recommended for
display purposes.

SeqSetup asks for one page of **200** worksheets. A LIMS that pages this
endpoint and has more than that answers the first 200, and when its
``pagination`` element names a larger ``total`` the worksheet list says so,
as its first warning: *"The LIMS has 254 worksheets and sent 200 of them: the
rest are not in this list. Ask the laboratory system to close or archive the
worksheets this run does not need."* (A LIMS that sends an empty page while
reporting a total says that too.) SeqSetup never asks for a second page: a list that changes between two
requests could send one worksheet twice, and the duplicate-ID rule below would
then drop it without a word. A LIMS that answers a plain array, with no
pagination element, is listed whole as before.

**Example response:**

.. code-block:: json

   [
     {"id": "WL-2025-001", "name": "Exome batch 12"},
     {"id": "WL-2025-002", "name": "RNA panel 7"}
   ]

Field names are matched case-insensitively.

The worksheet ID is the **Worksheet ID field** if you mapped one, else
``worksheet_id``; when that is absent, ``null`` or blank, it is ``id``. It
must be text or a whole number, under one name, and SeqSetup asks for the
worksheet by that ID exactly as sent, so it must also be at most 128
letters, digits, ``.``, ``_``, ``-`` or ``~``, with no spaces, and not made
only of dots. A worksheet is left out of the list when:

- its ID is a number with a decimal point (JSON reads ``25.10`` as
  ``25.1``, which would fetch another worksheet), ``true``, ``false``, a
  list or an object;
- its ID has spaces or line breaks around or in it (``"W2 "`` was shown
  as ``W2`` and fetched worksheet ``W2``), another sign, or more than 128
  characters;
- its ID is made only of dots (``.``, ``..``): SeqSetup would ask for
  ``{base_url}/worksheets/..``, which any server or proxy that tidies dot
  segments answers for ``{base_url}/`` instead;
- its entry has two spellings of one of those names (``Worksheet_ID`` and
  ``WORKSHEET_ID``);
- another worksheet in the list has the same ID (``"7"`` and ``7`` count as
  the same): all of them are left out;
- the entry is not a JSON object.

A warning on the run page quotes each one -- the ID SeqSetup read, the two
spellings, or the entry -- at most ten, then how many more. The warning
does not name the worksheet, so match it against the IDs in the reply. An
entry with no ID at all (absent, ``null`` or blank) is not listed, and gets
no warning. Send each worksheet's ID once, as text (``"25.10"``).

Get Worklist Samples
^^^^^^^^^^^^^^^^^^^^^

``GET {base_url}/worksheets/{worklist_id}``

Returns a JSON array of sample objects for the specified worklist. The
worklist ID is restricted to letters, digits, ``.``, ``_``, ``-`` and ``~``
before it is placed in the URL, so it cannot add a query string or a
separator of its own, and it must not be made only of dots -- ``.`` and
``..`` are path segments, so ``/worksheets/..`` would be a request for the
path above the worksheets, sent with the api-key.

**Example response:**

.. code-block:: json

   [
     {
       "sample_id": "S001",
       "test_id": "WES",
       "index_i7": "AACGTTCC",
       "index_i5": "GGAACTTG",
       "index_pair_name": "UDP0001"
     },
     {
       "sample_id": "S002",
       "test_id": "WGS"
     }
   ]

Each sample must include at least a ``sample_id``. All other fields are
optional.

A response that is a single JSON *object* rather than an array is also
accepted, for a worklist system that embeds its samples inside the
worksheet record (for example ``{"AL": "...", "samples": {"S001": "WES"}}``);
SeqSetup looks for the samples under the **Samples field** mapping above, or
under a plain ``samples`` key.

Field Mapping
^^^^^^^^^^^^^

SeqSetup uses flexible, case-insensitive field matching. The following table
shows recognized field names for each attribute:

.. list-table::
   :header-rows: 1
   :widths: 25 40 35

   * - Attribute
     - Recognized Field Names
     - Description
   * - Sample ID (required)
     - ``sample_id``, ``sampleid``, ``sample``, ``id``, ``name``, ``sample_name``
     - Unique sample identifier
   * - Test ID
     - ``test_id``, ``testid``, ``test``, ``test_type``, ``assay``, ``application``
     - The test's ``TestName`` (see :doc:`profiles`)
   * - Test version
     - ``test_version``, ``testversion`` (or the **Test version field**); not
       ``version`` alone
     - Which version of the test: ``1``, ``1.2`` or ``1.2.3`` (see
       :doc:`profiles`)
   * - Index 1 (i7) sequence
     - ``index_i7``, ``index1``, ``i7``, ``index_i7_sequence``, ``i7_sequence``
     - i7 index DNA sequence
   * - Index 2 (i5) sequence
     - ``index_i5``, ``index2``, ``i5``, ``index_i5_sequence``, ``i5_sequence``
     - i5 index DNA sequence
   * - Index pair name
     - ``index_pair_name``, ``pair_name``, ``index_pair``, ``index_kit``, ``kit_name``
     - Name of the index pair
   * - Index 1 (i7) name
     - ``i7_name``, ``index_i7_name``, ``index1_name``, ``index_name``
     - i7 index identifier name
   * - Index 2 (i5) name
     - ``i5_name``, ``index_i5_name``, ``index2_name``
     - i5 index identifier name

A sample row's field whose name looks like an index or a lane -- it has
*index* or *barcode* anywhere in it, or a word starting with *i7*, *i5* or
*lane* -- must be one of the names above. Any other such field, for
example ``index`` (Illumina's own name for the i7), ``Index 2`` or
``lane``, refuses the **entire import**, naming the field and its rows:
SeqSetup would otherwise drop it, and the sample would come in without
that index. **Field Mappings** has no box for a sample's indexes, so have
the LIMS send the field under one of the names above, or not at all. A row
with two names for one index, such as ``index1`` and ``i7``, refuses the
import too: SeqSetup would read only one of them. Lanes are never read
from the LIMS: the user picks them on the import, as for a paste (see
:doc:`/user-guide/samples`). The iGene API sends no such field.

Every value pulled from a sample row is trimmed. A sample ID, test,
worksheet ID or index sequence longer than 256 characters refuses the whole
worklist, naming its rows -- it is never cut, as a cut ID would be another
ID and a cut index another index; any other value is capped at 256
characters. An index sequence is uppercased and checked against
``[ACGTN]`` before it is accepted -- naming the offending sample instead of
failing with an unrelated server error later. An i7 or i5 name without the
sequence for it, or an index pair name with no sequence at all, rejects the
**entire import**, naming the sample: SeqSetup
does not look an index up by its name, and the sample would come in
without that index. A sample row keeps its own worksheet ID, read from the
**Worksheet ID field** if you mapped one, else ``worksheet_id``,
``worksheetid``, ``worksheet``, ``worklist_id`` or ``AL``; a row with none
(absent, ``null`` or blank) gets the worksheet that was picked.

A test version is checked by its JSON type, before anything turns it into
text, and is never cut: text is checked as it is, a whole number keeps its
digits (``2`` is ``2``, ``0`` is ``0``), and anything else is refused,
naming the sample. A number with a decimal point is refused because JSON has
already read ``1.10`` as ``1.1`` -- send it as text (``"1.10"``). A version
needs a test: a sample with a version and no test is refused. A field that is
``null`` gives way to the next name, as for every field. A worklist
in the ``{"S001": "WES"}`` form carries no versions; set them on the run
page after the import.

Every other sample field SeqSetup reads -- the sample ID, the test, the
worksheet ID, the index sequences and names -- is checked by its JSON type
too: text and whole numbers are read as before (a whole number keeps its
digits, ``0`` too), but a number with a decimal point, ``true``, ``false``, a
list or an object rejects the **entire import**, naming the row (the sample,
for a test). JSON reads ``23.10`` as ``23.1``, which would quietly turn sample
23.10 into another sample -- send IDs as text (``"23.10"``). The worksheet
fields you can map (Investigator, Updated timestamp, Samples) are not
checked on a sample row.

A reply with one name twice in one object -- ``"S001"`` twice in the
``{"S001": "WES"}`` form, or ``SampleID`` twice in one sample -- is refused
whole, because JSON keeps only the last of a repeated name and a sample
could be lost. So is a sample with two spellings of a name SeqSetup reads
(``SampleID`` and ``sampleid``), since SeqSetup reads names without their
capitals.

.. warning::
   A worklist row with content but no recognizable ``sample_id`` is never
   silently dropped: the **entire import is rejected**, naming the offending
   row number(s), so the missing identifier can be fixed upstream before
   retrying. An invalid index sequence rejects the **entire import** the
   same way, naming the sample and the bad sequence, and so does a
   ``sample_id`` that appears in more than one row (after surrounding
   spaces are removed), naming the repeated IDs (the first ten, then how
   many more). A row whose
   ``sample_id`` already exists in the run is skipped instead, and SeqSetup
   says so in a banner ("Skipped N duplicate(s) already in run.") -- never
   silently.

Using it from a run
--------------------

On a **Draft** run's sample-entry screen, **Load Worklists** on the **From
LIMS** tab (shown only when the integration is enabled and configured, as
above) fetches the
worklist list, lets you preview one, and imports its samples from the
preview; all three answer only for a Draft run. The preview shows what the
import would do: the samples it would add, the ones already in the run, or
the refusal it would give. The import fetches the worksheet again, with
every check, and adds the samples only if what it would add and skip is
exactly what the preview worked out; if that changed in between, in the
LIMS or through a change to the run, nothing is added and the user is
asked to preview again. The order of the rows is part of what is compared,
as it is the order the samples are added in, so the LIMS must send a
worksheet's rows in the same order each time. If importing the
worklist would push the run over the per-run sample maximum, the whole
import is refused rather than adding a partial worklist. A refused import
shows its message in the page's error banner and changes nothing.

Error Handling
--------------

SeqSetup surfaces every failure to the user rather than failing silently:

- **Network errors** -- connection failures or timeouts (30-second limit).
- **URL policy refusals** -- an SSRF- or HTTP-policy refusal (see above).
- **HTTP errors** -- non-2xx responses, with the status code and reason.
- **Invalid JSON** -- a response that isn't a valid JSON array.
- **Empty responses** -- no worklists, or no valid samples, in the response.
- **Worksheets left out** -- a worksheet SeqSetup cannot fetch for sure is
  left out of the list, with a warning that quotes the ID SeqSetup read, the
  two spellings, or the entry (see List Worklists).

Who can do this
-------------------

Configuring the integration, from **Admin > LIMS Integration**, requires the
**Admin** role. Using an already-configured integration to fetch a worklist
into a run is available to any user who can edit that run.
