from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class CKKSParameters:
    """Public CKKS profile. Values are kept separate from application logic."""

    name: str = "balanced"
    poly_modulus_degree: int = 8192
    coeff_mod_bit_sizes: tuple[int, ...] = (60, 18, 40, 40, 60)
    global_scale: float = 2**40

    def validate(self) -> None:
        if self.poly_modulus_degree < 4096 or self.poly_modulus_degree & (self.poly_modulus_degree - 1):
            raise ValueError("poly_modulus_degree must be a power of two >= 4096")
        if len(self.coeff_mod_bit_sizes) < 3 or any(bit <= 0 for bit in self.coeff_mod_bit_sizes):
            raise ValueError("coeff_mod_bit_sizes must contain at least three positive values")
        if self.global_scale <= 0:
            raise ValueError("global_scale must be positive")


PROFILES = {
    "balanced": CKKSParameters(),
    "compact": CKKSParameters("compact", 8192, (60, 18, 38, 38, 60), 2**38),
}

# Keep older key bundles and stored balances readable with their original parameters.
LEGACY_COEFF_MOD_BIT_SIZES = {
    "balanced": (60, 40, 40, 60),
    "compact": (60, 38, 38, 60),
}
