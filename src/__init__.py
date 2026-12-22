"""agent-hunt: detect AI agents attacking a machine, from local logs.

The CLI lives here. Subcommands are added as milestones land; the first is
``convert``, which normalises upstream Sigma rules into agent-hunt's own
rule format so the scanner never has to understand Sigma's syntax quirks.

Run ``python -m src.cli --help``.
"""
