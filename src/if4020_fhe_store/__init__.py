from .config import CKKSParameters, PROFILES
from .fhe import CKKSAdapter, Ciphertext, FHEError, PublicArtifacts
from .service import StoreService

__all__ = ["CKKSAdapter", "CKKSParameters", "Ciphertext", "FHEError", "PROFILES", "PublicArtifacts", "StoreService"]


def main() -> None:
    from .api import serve
    serve(StoreService())
