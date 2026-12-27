# secretscan

A small Python CLI that looks for possible credentials in local source and config files before you push. It prints the file, line and rule, without including the match or the source line from the file. It does not need a network connection, credentials or third-party packages.

## Run it

Requires Python 3.9 or later. From this directory:

> **Windows:** type `python` where these examples say `python3`. The Python
> installer puts `python` and `py` on PATH, not `python3`.

```sh
python3 secretscan.py /path/to/your/project
python3 secretscan.py /path/to/your/project/.env --json
```

Example (synthetic fixture):

```text
".env":2: credential-assignment
1 possible findings in 1 file(s) scanned.
```

The rules look for private key headers, GitHub token shapes, AWS access key IDs, and literal assignments to names like `API_KEY`, `CLIENT_SECRET` and `PASSWORD`. An AWS access key ID alone is not a secret key. A hit marks something to review locally; it does not prove that a credential is real, active, or was ever pushed.

Exit status: `0` no findings in scanned files, `1` possible findings, `2` a read error or an oversized file made the scan incomplete. Incomplete scans still report any findings. `--json` prints the same locations and summary for local scripts. Reports can contain sensitive filenames (including relative paths), so review them before sharing.

## Scope and limits

- Scan only your own files or files you have permission to review. The CLI does not look for credentials on remote services or test whether any credential works.
- It scans the current files on disk, including `.env` and files ignored by Git. It does not inspect staged contents separately, Git history, or archives. If the staged copy is different from disk, this report is not a check of what Git will commit.
- It skips common dependency and repository metadata directories, symlink entries, special files, non-UTF-8 or NUL-containing files, and files over 1 MiB. Use it on a stable local checkout, not a directory that an untrusted process can change while it runs.
- Pattern matching can miss secrets or flag examples. A clean scan is not proof that a project has no secrets. If a real credential may have been exposed, revoke or rotate it with the provider. Deleting it from a file does not make it safe to reuse.

## Tests

```sh
python3 -m unittest discover -s tests -v
```

The fixtures are synthetic. See [LICENSE](LICENSE) for the MIT terms.
