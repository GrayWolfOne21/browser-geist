# BrowserGeist

Stops browser hijackers on Chrome and repairs the damage without
resetting your browser. Two halves in one package:

- **The Guard** (`browser_geist.py`) scans and repairs on demand. It
  catches a fake search engine wearing a real brand's name, ghost
  extension registrations whose folders are gone, leftover native
  messaging host keys, and hijacked startup pages, and it verifies
  every preference integrity code Chrome stamps on its protected
  settings. Repairs keep those codes valid, so Chrome accepts the
  repair instead of wiping the protected section.
- **The Watch** (`watch/`) is a resident tripwire for Windows
  (PowerShell) and Linux (Python). Every 2 seconds it checks Chrome's
  sync store for hijack markers coming back; every 30 seconds it
  sweeps the search database, extension folders, native messaging
  hosts, and startup persistence, and logs an alert. It edits nothing.

Born from a real case on 2026-11-30: a fake "Google" engine routing
searches through search-boss.com to Yahoo, re-applied from the account
sync store after every local fix, with ghost registrations and
leftover McAfee keys as side paths.

Full instructions, install steps, and the verification record are in
SKILL.md. The name: "Browser Guard" belongs to Malwarebytes and
"SearchLock" to BeeStripe; BrowserGeist was clear in search and fits
the family. A web search is not a trademark clearance.

Platforms: Windows and Linux. Python 3.12 or newer (pywin32 on
Windows). State lives in %USERPROFILE%\BrowserGeist on Windows and
~/.browsergeist on Linux; BG_USER_DATA / BG_PROFILE / BG_STATE
overrides cover non-default profiles.

Copyright (c) 2026 Andrew Stevens. All Rights Reserved. See
LICENSE.txt.
