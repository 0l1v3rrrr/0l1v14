# Contributing

Thanks for considering a contribution.

## Scope

SQLMap CTF Runner is a **local, single-user** workbench for authorized CTF and lab targets. Contributions should keep it aligned with that scope:

- No public multi-tenant deployment features without authentication and isolation work.
- No automatic submission of credentials, flags, or data to third-party services.
- Do not add arbitrary sqlmap execution options such as `--os-shell`, `--file-read`, `--sql-shell`, or raw shell invocation. Keep arguments as an allowlisted list passed directly to `subprocess`.
- Keep the zero-third-party-Python-dependency property unless there is a strong reason and the change is discussed first.

## Development setup

Requirements:

- Python 3.10+
- A local `sqlmap` checkout for manual testing
- Optional: Node.js + Edge/Chrome with CDP for `tests/ui_smoke_test.js`

Run the application:

```powershell
python app.py
```

Run the tests:

```powershell
python -m unittest discover -s tests -v
```

The Python tests use fake sqlmap scripts and do not require network access. If you change security checks, add tests for both the allowed and rejected cases.

## Pull requests

- Keep changes focused and explain the user-visible behavior.
- Update `README.md` and `USER_GUIDE.md` when you add or change an option.
- Add a test for bug fixes and new validation behavior.
- Run `python -m unittest discover -s tests -v` before submitting.
- Do not commit logs, real target responses, cookies, flags, or files from `runs/`.
- Changes under `windows/` should be tested on Windows 11 + Windows PowerShell 5.1; CI also parses those scripts on the Windows runner.

## Security-sensitive changes

Target validation, Host checks, HTML escaping, file handling, and subprocess arguments are security-sensitive. Please describe the threat model and the exact behavior you are changing in the pull request. If the issue itself should not be public, follow [SECURITY.md](SECURITY.md).
