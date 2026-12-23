import hashlib
import os
import ssl
import unittest

import certifi

# CVE-2023-37920: e-Tugra's root certificates were distrusted after security
# issues were found in e-Tugra's systems, so they must not be in the bundle.
# See https://github.com/certifi/python-certifi/security/advisories/GHSA-xqr8-7jwr-rhp7
# SHA256 fingerprints of the DER-encoded e-Tugra roots.
E_TUGRA_ROOT_FINGERPRINTS = {
    # E-Tugra Certification Authority
    "b0bfd52bb0d7d9bd92bf5d4dc13da255c02c542f378365ea893911f55e55f23c",
    # E-Tugra Global Root CA RSA v3
    "ef66b0b10a3cdb9f2e3648c76bd2af18ead2bfe6f117655e28c4060da1a3f4c2",
    # E-Tugra Global Root CA ECC v3
    "873f4685fa7f563625252e6d36bcd7f16fc24951f264e47e1b954f4908cdca13",
}

# CVE-2024-39689: GLOBALTRUST's root certificates are being removed from
# Mozilla's trust store after long-running and unresolved compliance issues
# were identified, so they must not be in the bundle.
# See https://github.com/certifi/python-certifi/security/advisories/GHSA-248v-346w-9cwc
# SHA256 fingerprints of the DER-encoded GLOBALTRUST roots.
GLOBALTRUST_ROOT_FINGERPRINTS = {
    # GLOBALTRUST 2020
    "9a296a5182d1d451a2e37f439b74daafa267523329f90f9a0d2007c334e23c9a",
}

# CVE-2026-144304: the "emSign ECC Root CA - G3" root certificate was removed
# from Mozilla's trust store, so it must not be in the bundle. The other
# emSign roots (G1, C1 and ECC C3) remain trusted.
# SHA256 fingerprints of the DER-encoded emSign ECC Root CA - G3 root.
EMSIGN_ECC_G3_ROOT_FINGERPRINTS = {
    # emSign ECC Root CA - G3
    "86a1ecba089c4a8d3bbe2734c612ba341d813e043cf9e8a862cd5c57a36bbe6b",
}


def _load_bundle() -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cafile=certifi.where())
    return context


class TestCertifi(unittest.TestCase):
    def test_cabundle_exists(self) -> None:
        assert os.path.exists(certifi.where())

    def test_read_contents(self) -> None:
        content = certifi.contents()
        assert "-----BEGIN CERTIFICATE-----" in content

    def test_py_typed_exists(self) -> None:
        assert os.path.exists(
            os.path.join(os.path.dirname(certifi.__file__), 'py.typed')
        )

    def test_e_tugra_roots_not_in_contents(self) -> None:
        content = certifi.contents()
        assert "E-Tugra" not in content
        assert "E-Tu\\u011fra" not in content

    def test_e_tugra_roots_not_trusted(self) -> None:
        ca_certs = _load_bundle().get_ca_certs(binary_form=True)
        assert len(ca_certs) > 100
        fingerprints = {hashlib.sha256(der).hexdigest() for der in ca_certs}
        assert not fingerprints & E_TUGRA_ROOT_FINGERPRINTS

    def test_no_e_tugra_issued_roots_trusted(self) -> None:
        for cert in _load_bundle().get_ca_certs():
            for field in cert["subject"] + cert["issuer"]:
                for _, value in field:
                    assert "E-Tugra" not in value
                    assert "E-Tuğra" not in value

    def test_globaltrust_roots_not_in_contents(self) -> None:
        content = certifi.contents()
        assert "GLOBALTRUST" not in content
        assert "e-commerce monitoring GmbH" not in content

    def test_globaltrust_roots_not_trusted(self) -> None:
        ca_certs = _load_bundle().get_ca_certs(binary_form=True)
        assert len(ca_certs) > 100
        fingerprints = {hashlib.sha256(der).hexdigest() for der in ca_certs}
        assert not fingerprints & GLOBALTRUST_ROOT_FINGERPRINTS

    def test_no_globaltrust_issued_roots_trusted(self) -> None:
        for cert in _load_bundle().get_ca_certs():
            for field in cert["subject"] + cert["issuer"]:
                for _, value in field:
                    assert "GLOBALTRUST" not in value
                    assert "e-commerce monitoring GmbH" not in value

    def test_emsign_ecc_g3_root_not_in_contents(self) -> None:
        content = certifi.contents()
        assert "emSign ECC Root CA - G3" not in content

    def test_emsign_ecc_g3_root_not_trusted(self) -> None:
        ca_certs = _load_bundle().get_ca_certs(binary_form=True)
        assert len(ca_certs) > 100
        fingerprints = {hashlib.sha256(der).hexdigest() for der in ca_certs}
        assert not fingerprints & EMSIGN_ECC_G3_ROOT_FINGERPRINTS

    def test_no_emsign_ecc_g3_root_trusted(self) -> None:
        for cert in _load_bundle().get_ca_certs():
            for field in cert["subject"]:
                for _, value in field:
                    assert value != "emSign ECC Root CA - G3"

    def test_other_emsign_roots_still_in_contents(self) -> None:
        content = certifi.contents()
        assert '# Label: "emSign Root CA - G1"' in content
        assert '# Label: "emSign Root CA - C1"' in content
        assert '# Label: "emSign ECC Root CA - C3"' in content
