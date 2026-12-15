import datetime as dt

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

import renew


def test_get_cert_data_reads_real_cert(tmp_path, monkeypatch):
    expiry = dt.datetime(2030, 1, 2, 3, 4, 5)
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example.org")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(dt.datetime(2029, 1, 1, tzinfo=dt.timezone.utc))
        .not_valid_after(expiry.replace(tzinfo=dt.timezone.utc))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName("example.org"), x509.DNSName("www.example.org")]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    crt = tmp_path / "example.org.crt"
    crt.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    monkeypatch.setattr(renew.glob, "glob", lambda pattern: [str(crt)])

    assert list(renew.CertRenewerCallable.get_cert_data()) == [
        {
            "filename": "example.org.crt",
            "domains": ["example.org", "www.example.org"],
            "cn": "example.org",
            "expiry": expiry,
        }
    ]
