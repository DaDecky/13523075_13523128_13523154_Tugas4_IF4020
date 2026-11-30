from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass
from functools import lru_cache
from math import prod

import tenseal as ts
import tenseal.sealapi  # Registers the types returned by SEALContext.

from .config import LEGACY_COEFF_MOD_BIT_SIZES, PROFILES, CKKSParameters
from .fhe import FHEError, PublicArtifacts


def _to_base64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _read_context(encoded: str) -> ts.Context:
    try:
        return ts.context_from(base64.b64decode(encoded, validate=True), n_threads=1)
    except (TypeError, ValueError, RuntimeError) as exc:
        raise FHEError("invalid TenSEAL context") from exc


@lru_cache(maxsize=16)
def _public_context(encoded: str) -> ts.Context:
    context = _read_context(encoded)
    if context.has_secret_key() or not context.has_public_key() or not context.has_relin_keys():
        raise FHEError("expected a context containing only public and evaluation keys")
    return context


@dataclass(frozen=True)
class TenSEALCiphertext:
    context_id: bytes
    vector: ts.CKKSVector


class TenSEALAdapter:
    def generate_public_artifacts(self, parameters: CKKSParameters) -> tuple[PublicArtifacts, str]:
        parameters.validate()
        context = ts.context(
            ts.SCHEME_TYPE.CKKS,
            parameters.poly_modulus_degree,
            coeff_mod_bit_sizes=list(parameters.coeff_mod_bit_sizes),
            n_threads=1,
        )
        context.global_scale = parameters.global_scale
        context.generate_relin_keys()
        public = context.serialize(save_secret_key=False, save_galois_keys=False)
        secret = context.serialize(save_secret_key=True, save_galois_keys=False, save_relin_keys=False)
        return PublicArtifacts(parameters.name, context=_to_base64(public)), _to_base64(secret)

    def validate_artifacts(self, artifacts: PublicArtifacts) -> None:
        if (
            not isinstance(artifacts.parameter_profile, str)
            or not isinstance(artifacts.context, str)
            or artifacts.public_key != ""
            or artifacts.relin_key != ""
        ):
            raise FHEError("expected a combined public TenSEAL context")
        parameters = PROFILES.get(artifacts.parameter_profile)
        if parameters is None:
            raise FHEError("unknown CKKS profile")
        context = _public_context(artifacts.context)
        actual = context.seal_context().data.key_context_data().parms()
        allowed_bit_sizes = {
            parameters.coeff_mod_bit_sizes,
            LEGACY_COEFF_MOD_BIT_SIZES.get(parameters.name),
        }
        if (
            actual.scheme() != ts.SCHEME_TYPE.CKKS.value
            or actual.poly_modulus_degree() != parameters.poly_modulus_degree
            or tuple(modulus.bit_count() for modulus in actual.coeff_modulus()) not in allowed_bit_sizes
            or context.global_scale != parameters.global_scale
            or not (context.auto_relin and context.auto_rescale and context.auto_mod_switch)
        ):
            raise FHEError("context parameters or evaluation flags do not match the CKKS profile")

    def load_local_context(self, artifacts: PublicArtifacts, secret: str) -> ts.Context:
        self.validate_artifacts(artifacts)
        public = _public_context(artifacts.context)
        private = _read_context(secret)
        options = dict(save_secret_key=False, save_galois_keys=False, save_relin_keys=False)
        if (
            not private.has_secret_key()
            or not private.has_public_key()
            or public.serialize(**options) != private.serialize(**options)
        ):
            raise FHEError("local key file does not match the public context")
        return private

    @staticmethod
    def money_limit(context: ts.Context) -> int:
        first_level = context.seal_context().data.first_context_data()
        checkout_level = first_level.next_context_data().next_context_data()
        modulus = prod(prime.value() for prime in checkout_level.parms().coeff_modulus())
        # Use half the centered range at checkout to leave room for approximation error.
        return int(modulus / (4 * context.global_scale))

    @staticmethod
    def _context_id(public_key: str) -> bytes:
        return hashlib.sha256(public_key.encode("ascii")).digest()

    def encrypt(self, value: float, public_key: str) -> TenSEALCiphertext:
        return self.encrypt_vector([value], public_key)

    def encrypt_vector(self, values: list[float], public_key: str) -> TenSEALCiphertext:
        try:
            vector = ts.ckks_vector(_public_context(public_key), values)
        except (ValueError, RuntimeError) as exc:
            raise FHEError("value cannot be encoded with this CKKS profile") from exc
        return TenSEALCiphertext(self._context_id(public_key), vector)

    @staticmethod
    def decrypt(ciphertext: TenSEALCiphertext, local_context: ts.Context) -> list[float]:
        try:
            return ciphertext.vector.decrypt(local_context.secret_key())
        except (ValueError, RuntimeError) as exc:
            raise FHEError("ciphertext could not be decrypted with the local key") from exc

    def serialize(self, ciphertext: TenSEALCiphertext) -> str:
        return _to_base64(ciphertext.context_id + ciphertext.vector.serialize())

    def deserialize(self, encoded: str, public_key: str, *, size: int = 1) -> TenSEALCiphertext:
        try:
            raw = base64.b64decode(encoded, validate=True)
        except (TypeError, ValueError) as exc:
            raise FHEError("invalid ciphertext encoding") from exc
        context_id = self._context_id(public_key)
        if raw[:len(context_id)] != context_id:
            raise FHEError("ciphertext key mismatch")
        try:
            vector = ts.ckks_vector_from(_public_context(public_key), raw[len(context_id):])
        except (ValueError, RuntimeError) as exc:
            raise FHEError("invalid TenSEAL ciphertext") from exc
        if vector.size() != size:
            raise FHEError(f"expected a ciphertext with {size} slot(s)")
        return TenSEALCiphertext(context_id, vector)

    @staticmethod
    def add(left: TenSEALCiphertext, right: TenSEALCiphertext) -> TenSEALCiphertext:
        try:
            return TenSEALCiphertext(left.context_id, left.vector + right.vector)
        except (ValueError, RuntimeError) as exc:
            raise FHEError("cannot add ciphertexts") from exc

    @staticmethod
    def subtract(left: TenSEALCiphertext, right: TenSEALCiphertext) -> TenSEALCiphertext:
        try:
            return TenSEALCiphertext(left.context_id, left.vector - right.vector)
        except (ValueError, RuntimeError) as exc:
            raise FHEError("cannot subtract ciphertexts") from exc

    @staticmethod
    def multiply(left: TenSEALCiphertext, right: TenSEALCiphertext) -> TenSEALCiphertext:
        try:
            return TenSEALCiphertext(left.context_id, left.vector * right.vector)
        except (ValueError, RuntimeError) as exc:
            raise FHEError("cannot multiply ciphertexts at this CKKS level") from exc
