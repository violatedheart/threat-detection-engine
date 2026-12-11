# Samples

`auth.log` contains two fictional Linux authentication entries and one malformed entry.

Run `python -m tde generate-data --seed 42` to write `data/samples/demo.ndjson`. The seeded fixture uses a fixed UTC anchor so you can regenerate it byte for byte. To see it in a live 24-hour dashboard, run `python -m tde run --demo`.
