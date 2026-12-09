# CLAUDE.md

Claude Code reads `CLAUDE.md`; this repository keeps one contract for every
agent, so the file is imported rather than duplicated.

@AGENTS.md

The short version, in case the import is not picked up: the vault and its
passphrase, `dictionary.tsv`, and the real data behind any `mask RAW/ WORK/`
export or `mask restore` belong to the human at the terminal. Do not create,
unlock, write, export from or restore into any of them; edit the code, run
`cargo test`, and ask before anything that touches the operator's side.
