# Security policy

## Reporting a problem

Please use GitHub's private vulnerability reporting ("Security" tab → "Report a vulnerability").
If you do not see that button, open an issue titled "Security contact please" with no details,
and you will be given a private way to send them.
Do not post details, real keys, screenshots of your results or your home-folder paths in a public issue.

Include the AEGIS version (`./aegis.sh --version`), your operating system, a minimal way to
reproduce the problem, and what you expected.

## In scope

- AEGIS changing anything on a system, or writing anywhere except its results folder (`~/.aegis` or
  `AEGIS_HOME`) and a file named with `plan --out` or `hacked --out`. `aegis schedule` only prints.
  The one exception: `aegis apply` / `aegis undo`, after the person picks items and types yes, may change the
  permissions of files they own in their home folder. In scope: it changing anything else, changing anything
  without that typed yes, adding access, changing the owner's own access, reading file contents to make a
  change, following a link or acting on a file swapped since the preview, changing without saving the backup
  record first, or undo not putting back exactly what it changed.
- AEGIS using a proxy or contacting any host other than the one named in `check web` / `watch web` (plus the
  normal DNS server). The only known exception is outside AEGIS's own code: the SSH check runs your SSH server
  program to read its settings, and that program may look up machine names written in those settings.
- AEGIS sending data anywhere other than the one website named in `check web` / `watch web` and the normal DNS server.
- A key value appearing in AEGIS output, results files or logs (only the location and kind may appear).
- A check that reports OK when it did not actually check (it must report "could not check").
- `aegis gate` allowing a destructive, sending or secret-reading action, or the hook ever returning "allow".
- `aegis guard` printing a key value.
- The website check contacting anything other than the named site, or doing anything beyond passive requests.

## Trust boundary

Everything AEGIS reads is data: file contents, website pages, DNS records and command output.
It never runs it as code or follows instructions found in it.
