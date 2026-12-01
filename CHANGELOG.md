# Changelog

## 1.0.0, 2026-11-30, First release: the Guard and the Watch together

- The Guard: snapshot, scan, repair, lock and unlock for Chrome on
  Windows and Linux. Brand versus address detection for fake search
  engines, ghost extension registration removal, native messaging host
  cleanup, startup page checks, sync store baseline.
- Preference integrity codes reproduced on both platforms: a repair
  removes a ghost's codes with its registration and re-stamps the file,
  so Chrome accepts the repair instead of wiping the protected section.
  A self-check refuses any integrity edit the build's constants cannot
  reproduce on that profile first.
- The Watch, both platforms: a 2-second fast tier on the sync store
  plus a 30-second full sweep (search database, extension folders,
  native messaging hosts, processes from user-writable paths, startup
  persistence). Logs alerts, edits nothing.
- Built and proven on the machine the original search-boss hijack hit,
  and in a Linux sandbox running Chrome for Testing 158.
