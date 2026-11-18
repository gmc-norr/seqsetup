"""The directory's certificate is always checked (review 2026-10-28,
security; the user's choice of 2026-11-18).

Unticking "Verify SSL certificate" on Admin > Authentication saved it as
ticked, so the certificate was always checked anyway. The box is gone: a TLS
connection always requires the certificate, a setting stored off before is
ignored, and a form that still sends the field changes nothing.
"""

import ssl

from seqsetup.models.auth_config import LDAPConfig
from seqsetup.services.ldap import LDAPService

H = {"Origin": "http://testserver", "HX-Request": "true"}


class TestTheConnection:
    def test_tls_requires_the_certificate(self):
        server = LDAPService(LDAPConfig(server_url="ldaps://dc.example.com"), active_directory=True)._get_server()
        assert server.tls.validate == ssl.CERT_REQUIRED

    def test_a_setting_stored_off_before_is_ignored(self):
        config = LDAPConfig.from_dict({"server_url": "ldaps://dc.example.com",
                                       "verify_ssl_cert": False})
        assert not hasattr(config, "verify_ssl_cert")
        assert LDAPService(config, active_directory=True)._get_server().tls.validate == ssl.CERT_REQUIRED
        assert "verify_ssl_cert" not in config.to_dict()


class TestThePage:
    def test_the_box_is_gone(self, logged_in_client):
        logged_in_client.post("/admin/settings/auth-method", data={"auth_method": "ldap"}, headers=H)
        page = logged_in_client.get("/admin/authentication").text
        assert 'name="verify_ssl_cert"' not in page
        assert "Verify SSL certificate" not in page
