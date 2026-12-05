from .config import CKKSParameters, PROFILES
from .fhe import CKKSAdapter, Ciphertext, FHEError, PublicArtifacts
from .service import StoreService

__all__ = ["CKKSAdapter", "CKKSParameters", "Ciphertext", "FHEError", "PROFILES", "PublicArtifacts", "StoreService"]


def main() -> None:
    import argparse

    from .api import serve
    from .tenseal_backend import TenSEALAdapter

    parser = argparse.ArgumentParser(description="IF4020 store API")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--database")
    args = parser.parse_args()
    database = args.database or "store-ckks.sqlite3"
    serve(StoreService(database, TenSEALAdapter()), args.host, args.port)
