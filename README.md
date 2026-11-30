# IF4020 FHE Store

The implementation exposes a client/server seam for the five required operations.

- StoreService.activate validates public artifacts and stores an encrypted zero balance.
- StoreService.check_balance returns ciphertext for client-side decryption.
- StoreService.topup adds an encrypted amount without receiving plaintext.
- StoreService.transact computes price times quantity through two ciphertext multiplications, records relinearization and rescaling, then updates balance and history in one SQLite transaction.
- StoreService.get_transactions returns ciphertext-only history.

The HTTP adapter in if4020_fhe_store.api serves POST /activate, POST /topup, POST /transact, GET /balance?user_id=..., and GET /transactions?user_id=....

CKKSAdapter is the backend seam. The repository currently uses a deterministic local adapter so the project remains runnable on Python 3.13 without native FHE wheels. It preserves the public API, ciphertext serialization, key identifiers, level, scale, and operation markers. A TenSEAL backend can implement the same adapter methods once the target deployment pins a compatible wheel. Secret keys are never accepted by service or HTTP methods and are absent from SQLite.

The deterministic adapter is a development seam, not a confidentiality boundary. Its Base64 payload contains the simulated numeric value so unit tests can run without a native CKKS wheel. Before submission or production use, replace it with a real CKKS backend such as TenSEAL and keep this fallback limited to local verification.

## Repository layout

- `src/if4020_fhe_store/` contains the installable package. The HTTP handler and store operations live in `api.py` and `service.py`. The SQLite schema and initialization live in `storage.py`. Parameter profiles and the simulated arithmetic live in `config.py` and `fhe.py`.
- `tests/` contains the store and HTTP tests. [Recorded simulation results](tests/results/simulation.txt) accompany the tests.
- `pyproject.toml`, `uv.lock` and `.python-version` configure the build, dependencies and interpreter.

From the repository root, run the checks with Python 3.13 and uv:

```shell
uv run --locked python -m unittest discover -s tests -v
uv run --locked python -m compileall -q src tests
```

Start the simulation with `uv run --locked if4020-fhe-store`. The server listens on `127.0.0.1:8000` and creates `store.sqlite3` in the working directory.

