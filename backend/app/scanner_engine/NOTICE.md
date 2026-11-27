# Vendored code notice

`scanner.py` and `vuln_analyzer.py` in this directory are copied **unmodified**
from:

> Network Port Scanner — https://github.com/Jhatchi/Network-Port-Scanner-BC-2026
> © 2026 Johan-Emmanuel Hatchi and contributors
> Licensed under the MIT License (per that project's `README.md`)

**I (the assistant) was given these files directly by the user and have not
independently fetched or verified the upstream repository's actual `LICENSE`
file text** — the MIT license claim above is taken from the README the user
supplied. Before distributing this project, copy the real `LICENSE` file
from the upstream repo into this directory (or the project root) to satisfy
MIT's attribution requirement properly; a notice referencing the license is
not a substitute for the license text itself.

Not vendored / not used by the Phase 2 integration:
- `cli.py`, `main.py` — these are standalone CLI entry points for running the
  scanner from a terminal. The web backend calls `scanner.py`'s functions
  directly (`scan_port_connect`, `scan_range_threaded`, `get_service_name`,
  `grab_banner`, `detect_service_version`) rather than shelling out to the
  CLI, so these two files were not needed here and were left out to avoid
  dead code. They still work standalone if you want the CLI separately.
- `discovery.py`, `output.py` — not currently wired in (see
  IMPLEMENTATION_NOTES.md "Known limitations" for what this means);
  straightforward to add if host discovery or file-export is wanted later.

Everything in `scanner.py`/`vuln_analyzer.py` — comments, docstrings,
behavior — is exactly as uploaded. The web integration lives entirely in
`app/phase2/` and `app/routers/phase2.py`, which call into these functions
without modifying them.
