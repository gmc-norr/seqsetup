"""FastAPI sub-application for the /api/* surface.

Mounted at ``/api`` by ``seqsetup.app``. Owns its own Bearer-token auth
dependency and rate-limit dependency; the page app's session middleware
does not apply to API paths.
"""
