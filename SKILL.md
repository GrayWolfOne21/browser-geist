---
name: browser-geist
version: 1.0.0
license: All Rights Reserved
author: Andrew Stevens
description: "Stops browser hijackers on Chrome and repairs the damage without resetting your browser. Two halves. The Guard scans and repairs on demand: it catches a fake search engine wearing a real brand's name (an engine calling itself Google whose address is not Google), ghost extension registrations whose folders are already gone, leftover native messaging host keys, and hijacked startup pages, and it verifies every preference integrity code Chrome stamps on its protected settings. Repairs remove the bad entries together with their integrity codes and re-stamp the file, so Chrome accepts the repair instead of wiping the whole protected section the way a blunt edit triggers. The Watch is a small resident tripwire for Windows and Linux: every 2 seconds it checks Chrome's sync store for hijack markers coming back, and every 30 seconds it sweeps the search database, extension folders, native messaging hosts, and startup persistence, logging an alert the moment something reappears. Born from a real case where a fake Google engine routed searches through an unknown site to Yahoo and kept returning from the account sync store after every local fix. Windows and Linux. Needs Python 3.12 or newer (pywin32 on Windows). The Watch never edits anything. Repair is a dry run until you say apply."
---

# BrowserGeist

A browser hijacker does not just change your search engine once. It plants the change in several places at once, including your account's sync data, so the change walks back in after you fix it by hand. BrowserGeist was built from taking one of those apart piece by piece. It watches the paths a hijacker has to use, and it repairs the damage surgically instead of resetting the whole browser and taking your settings with it.

## The two halves

**The Guard** (`browser_geist.py`) runs when you call it:

1. `snapshot` records the known-good state: default search engine, engine list, native messaging host keys, sync store baseline, startup pages.
2. `scan` is read-only. It checks the search engine table, including the brand versus address test (an engine calling itself "Google" whose URL is not Google is a fake, whatever its icon says), ghost extension registrations (registered, but the folder is gone), native messaging host keys, startup pages, the sync store, and every preference integrity code in Chrome's protected preference files.
3. `repair` shows what it would do and stops. With `--yes` it applies: bad engine rows deleted, the genuine Google default restored, ghost registrations removed together with their integrity codes and the file re-stamped, bad host keys deleted. Chrome must be closed. Before any integrity edit, the Guard checks its own constants against your profile's existing codes and refuses the edit if they do not reproduce.
4. `lock` and `unlock` optionally pin Chrome's default search provider to Google by machine policy. Off by default.

**The Watch** is the tripwire. The Windows version (`watch/browser_geist_watch.ps1.txt`, saved as a `.ps1`) and the Linux version (`watch/browser_geist_watch.py`) do the same job on each system: a fast check every 2 seconds counts hijack marker strings in Chrome's sync store, and a rise triggers a full sweep on the spot. The full sweep also runs every 30 seconds and whenever a key profile file changes. It covers the search database, new extension folders, new native messaging hosts, processes running from user-writable paths, and startup persistence (scheduled tasks and Run keys on Windows; autostart entries, user systemd units, and crontab on Linux). The Watch only watches and logs. It never edits anything.

## The integrity codes

Chrome protects its important settings with integrity codes: an HMAC-SHA256 stamp on each protected value, keyed by a seed built into the Chrome binary and the machine's SID. This is why editing Chrome's preference files by hand so often fails or gets the whole protected section wiped: the codes no longer match. The Guard reproduces those codes, so a repair can remove a ghost registration and leave every surviving code valid, with the file's super stamp recomputed. On current Windows Chrome the encrypted companion hashes are app-bound, meaning only Chrome can mint them, so a repair removes the super encrypted hash rather than forging one; Chrome treats the missing entry as a state to re-stamp, and does. Verified end to end on Chrome 154 (Windows) and Chrome 158 (Linux): plant a ghost, repair, relaunch, and the ghost stays gone, the real extensions stay registered, and every code verifies.

One known quirk: extensions installed machine-wide by an outside installer (the proven case is Malwarebytes Browser Guard) can carry stamps that do not reproduce under the standard construction, on fresh profiles too. Scan reports those as notes, not violations, when the extension's folder is present. A missing folder is the ghost case and stays a violation.

## Install

1. Python 3.12 or newer. On Windows, also install pywin32: `pip install -r requirements.txt`.
2. The Guard needs no install. Run it where it sits: `python browser_geist.py snapshot`, then `python browser_geist.py scan`.
3. The Windows Watch: the file in `watch/` ends in `.ps1.txt` because the marketplace ships text files only. Save it under the same name without the `.txt`, put it and `check_webdata.py` in one folder, and register the logon task:
   `schtasks /create /tn "BrowserGeistWatch" /tr "powershell -NoProfile -ExecutionPolicy Bypass -File \"<folder>\browser_geist_watch.ps1\"" /sc onlogon /f`
   Its log is `watch.log` in the same folder. To stop it, end the task and delete it: `schtasks /delete /tn "BrowserGeistWatch" /f`.
4. The Linux Watch: run `python3 watch/browser_geist_watch.py` at login (a systemd user service or your desktop's autostart both work). Its baseline and log live in `~/.browsergeist`. A one-shot comparison against the saved baseline is `python3 watch/browser_geist_watch.py --once`.
5. Non-default Chrome locations (other profiles, Chromium, Chrome for Testing) are covered by three environment variables the Guard and the Linux Watch both read: `BG_USER_DATA`, `BG_PROFILE`, `BG_STATE`.

## What was verified

- Windows, Chrome 154, the machine the original hijack hit: the Guard reproduced 72 of 74 integrity codes on the real profile exactly (the two exceptions are the live-install quirk above, reported as notes), and a throwaway profile written by Chrome itself verified 32 of 32.
- The plant-and-repair proof on both platforms: a ghost registration stamped with valid codes, its folder deleted, the Guard's repair applied, Chrome relaunched. Ghost gone, survivors intact, all codes valid, Chrome re-stamped its own super hash.
- The Linux Watch in a live sandbox: baseline taken clean, then an inert marker file planted in the sync store and a fake native messaging manifest planted in the hosts folder. Both fired alerts on the next pass, and the genuine Google engine row produced no false alert.
- The Windows Watch ran live on the reference machine through the original cleanup, on a 2-second fast tier, with zero false reload alerts.
