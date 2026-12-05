# ledger-witnesses

Witnesses 1 and 2 of the prediction ledger, run every hour by GitHub Actions
(`.github/workflows/witness.yml`). Each has one ML-KEM-768 key, stored as a repository
secret; the public keys are in `github-witnesses.json`.

Each run, a witness re-verifies the ledger's whole public chain, then releases its
share of a prediction when that prediction's date has come by the runner's clock, or
when a valid receipt code has been used to open it. `witness.py` is the whole program.

What each witness last saw is on its branch, `state-1` and `state-2`.

Until the Coucal clocks are installed, the server and both witnesses are run by one
person.
