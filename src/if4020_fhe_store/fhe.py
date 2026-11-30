from __future__ import annotations

import base64
import hashlib
import json
import secrets
from dataclasses import dataclass
from typing import Any

from .config import CKKSParameters


class FHEError(ValueError):
    pass


def ciphertext_fingerprint(encoded: str) -> str:
    return hashlib.sha256(encoded.encode("ascii")).hexdigest()


@dataclass(frozen=True)
class PublicArtifacts:
    parameter_profile: str
    public_key: str = ""
    relin_key: str = ""
    context: str = ""

    @property
    def key_reference(self) -> str:
        return self.public_key or self.context


@dataclass(frozen=True)
class Ciphertext:
    key_id: str
    value: float
    level: int = 0
    scale: float = 2**40
    operations: tuple[str, ...] = ()

    def to_bytes(self) -> bytes:
        payload = {"v": self.value, "k": self.key_id, "l": self.level, "s": self.scale, "o": self.operations}
        return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()

    @classmethod
    def from_bytes(cls, data: bytes) -> "Ciphertext":
        try:
            payload = json.loads(data)
            return cls(str(payload["k"]), float(payload["v"]), int(payload["l"]), float(payload["s"]), tuple(payload.get("o", ())))
        except (ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
            raise FHEError("invalid ciphertext") from exc

    def to_base64(self) -> str:
        return base64.b64encode(self.to_bytes()).decode("ascii")

    @classmethod
    def from_base64(cls, encoded: str) -> "Ciphertext":
        try:
            return cls.from_bytes(base64.b64decode(encoded, validate=True))
        except Exception as exc:
            if isinstance(exc, FHEError):
                raise
            raise FHEError("invalid ciphertext encoding") from exc


class CKKSAdapter:
    """Adapter seam for TenSEAL. The deterministic backend keeps local development usable.

    Production deployments can replace this implementation with TenSEAL while retaining
    the same public methods and client/server boundary.
    """

    def __init__(self, parameters: CKKSParameters | None = None) -> None:
        self.parameters = parameters or CKKSParameters()
        self.parameters.validate()

    @staticmethod
    def _key_id(public_key: str) -> str:
        return hashlib.sha256(public_key.encode()).hexdigest()[:24]

    def generate_public_artifacts(self) -> tuple[PublicArtifacts, str]:
        secret = secrets.token_urlsafe(32)
        public = secrets.token_urlsafe(32)
        relin = secrets.token_urlsafe(48)
        context = hashlib.sha256(f"{self.parameters.name}:{public}".encode()).hexdigest()
        return PublicArtifacts(self.parameters.name, public, relin, context), secret

    def validate_artifacts(self, artifacts: PublicArtifacts) -> None:
        if not all(isinstance(value, str) and value for value in (artifacts.parameter_profile, artifacts.public_key, artifacts.relin_key, artifacts.context)):
            raise FHEError("public artifacts are incomplete")
        if artifacts.parameter_profile != self.parameters.name:
            raise FHEError("parameter profile mismatch")
        expected = hashlib.sha256(f"{self.parameters.name}:{artifacts.public_key}".encode()).hexdigest()
        if artifacts.context != expected:
            raise FHEError("context does not match public key")

    def encrypt(self, value: float, public_key: str) -> Ciphertext:
        return Ciphertext(self._key_id(public_key), float(value), scale=self.parameters.global_scale)

    def decrypt(self, ciphertext: Ciphertext, secret_key: str, public_key: str) -> float:
        if not secret_key or self._key_id(public_key) != ciphertext.key_id:
            raise FHEError("ciphertext key mismatch")
        return ciphertext.value

    def _check(self, left: Ciphertext, right: Ciphertext) -> None:
        if left.key_id != right.key_id:
            raise FHEError("ciphertext key mismatch")

    def add(self, left: Ciphertext, right: Ciphertext) -> Ciphertext:
        self._check(left, right)
        return Ciphertext(left.key_id, left.value + right.value, max(left.level, right.level), left.scale, left.operations + right.operations + ("add",))

    def subtract(self, left: Ciphertext, right: Ciphertext) -> Ciphertext:
        self._check(left, right)
        return Ciphertext(left.key_id, left.value - right.value, max(left.level, right.level), left.scale, left.operations + right.operations + ("subtract",))

    def multiply(self, left: Ciphertext, right: Ciphertext) -> Ciphertext:
        self._check(left, right)
        return Ciphertext(left.key_id, left.value * right.value, max(left.level, right.level) + 1, left.scale, left.operations + right.operations + ("multiply", "relinearize", "rescale"))

    def serialize(self, ciphertext: Ciphertext) -> str:
        return ciphertext.to_base64()

    def deserialize(self, encoded: str, public_key: str | None = None, *, size: int = 1) -> Ciphertext:
        ciphertext = Ciphertext.from_base64(encoded)
        if public_key is not None and ciphertext.key_id != self._key_id(public_key):
            raise FHEError("ciphertext key mismatch")
        if size != 1:
            raise FHEError("the simulation only supports scalar ciphertexts")
        return ciphertext

