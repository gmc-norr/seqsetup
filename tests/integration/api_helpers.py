"""Helpers shared by the API tests: a token, a Ready run with stored files, a client."""
from datetime import datetime

from starlette.testclient import TestClient

from seqsetup.models.api_token import ApiToken
from seqsetup.models.sample import Sample
from seqsetup.models.sequencing_run import InstrumentPlatform, RunCycles, RunStatus, SequencingRun

from .conftest import seed_stored_exports

SHEET = "[Header]\nFileFormatVersion,2\n\n[Reads]\nRead1Cycles,151\n"


def _token(ctx):
    plaintext = ApiToken.generate_token()
    h, p = ApiToken.hash_token(plaintext)
    ctx.api_token_repo.save(ApiToken(name="probe", token_hash=h, token_prefix=p, created_by="a"))
    return plaintext


def _run(ctx, run_id, status=RunStatus.READY, when=datetime(2026, 1, 10, 9, 0)):
    run = SequencingRun(
        id=run_id, run_name=f"Probe {run_id}",
        instrument_platform=InstrumentPlatform.NOVASEQ_6000, flowcell_type="S4",
        run_cycles=RunCycles(151, 151, 8, 8), status=status,
        created_at=when, updated_at=when,
        exports=seed_stored_exports(
            ctx, run_id, samplesheet_v2=SHEET, samplesheet_v1=SHEET.replace("2", "1"),
            json='{"run_name": "x"}', validation_json='{"errors": []}',
            validation_pdf=b"%PDF-1.4\n%probe\n"),
    )
    run.add_sample(Sample(id=f"{run_id}-s1", sample_id="S1", lanes=[1]))
    ctx.run_repo.save(run)
    return run


def _client(app):
    return TestClient(app, base_url="http://testserver", raise_server_exceptions=False)
