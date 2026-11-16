"""Sapper's side of Hack The Box's official MCP server (Plan 008).

``client.py`` is the interface the controller uses (real adapter, ``none``), ``mapping.toml`` the only place HTB tool,
argument and result names live, ``mapping.py`` its loader and check, ``fake.py`` a test double, ``token.py`` the token
file checks and ``redact.py`` the one redaction function every output passes through. Only the controller (and the
``sapper htb`` commands) use this package; workers never reach HTB.
"""
