"""link_key and the self-signed LAN certificate."""

from __future__ import annotations

import datetime as dt
import hashlib
import os
import secrets
import ssl
import tempfile
from dataclasses import dataclass
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import NameOID

from .signing import DOMAIN_LINK_PROOF, b64u, tlv, unb64u

CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def new_pairing_code() -> str:
    """16 Crockford base32 characters = 80 random bits."""
    return "".join(secrets.choice(CROCKFORD) for _ in range(16))


@dataclass(frozen=True, slots=True)
class LinkIdentity:
    """Secret material of this plugin installation. Never log it."""

    link_id: str
    link_key: ed25519.Ed25519PrivateKey
    tls_key_pem: bytes
    tls_cert_pem: bytes
    spki_sha256: str

    def __repr__(self) -> str:
        return f"LinkIdentity(link_id={self.link_id!r})"

    @classmethod
    def generate(cls) -> LinkIdentity:
        """Blocking (key generation): run in an executor."""
        tls_key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Home3D plugin")])
        now = dt.datetime.now(dt.UTC)
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(tls_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .sign(tls_key, hashes.SHA256())
        )
        return cls._build(
            "link_" + secrets.token_hex(12),
            ed25519.Ed25519PrivateKey.generate(),
            tls_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ),
            cert.public_bytes(serialization.Encoding.PEM),
        )

    @classmethod
    def _build(
        cls, link_id: str, key: ed25519.Ed25519PrivateKey, key_pem: bytes, cert_pem: bytes
    ) -> LinkIdentity:
        spki = x509.load_pem_x509_certificate(cert_pem).public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return cls(link_id, key, key_pem, cert_pem, b64u(hashlib.sha256(spki).digest()))

    def as_dict(self) -> dict[str, Any]:
        """Serialise for HA's .storage."""
        return {
            "link_id": self.link_id,
            "link_key": b64u(self.link_key.private_bytes_raw()),
            "tls_key": self.tls_key_pem.decode("ascii"),
            "tls_cert": self.tls_cert_pem.decode("ascii"),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> LinkIdentity:
        return cls._build(
            data["link_id"],
            ed25519.Ed25519PrivateKey.from_private_bytes(unb64u(data["link_key"])),
            data["tls_key"].encode("ascii"),
            data["tls_cert"].encode("ascii"),
        )

    @property
    def link_pubkey(self) -> str:
        return b64u(self.link_key.public_key().public_bytes_raw())

    def sign_link_proof(self, nonce: str) -> str:
        return b64u(
            self.link_key.sign(tlv(DOMAIN_LINK_PROOF, {"link_id": self.link_id, "nonce": nonce}))
        )

    def server_ssl_context(self) -> ssl.SSLContext:
        """TLS 1.3 only. Blocking (touches disk): call from the LAN thread, never from HA's loop."""
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.maximum_version = ssl.TLSVersion.TLSv1_3
        # The ssl module can only load keys from files; mkstemp creates them 0600.
        fd, path = tempfile.mkstemp(prefix="home3d-", suffix=".pem")
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(self.tls_key_pem + self.tls_cert_pem)
            context.load_cert_chain(path)
        finally:
            os.unlink(path)
        return context
