# cleanfeed-ng 2026.12.3-gw release notes

`2026.12.3-gw` is a release of the go-while/cleanfeed-ng fork:
`2026.12.2-gw` plus the fixes and removals below, on the fork's branch
`integration/2026-12`. The `-gw` suffix marks the fork. See
`RELEASE-NOTES-2026.12.2-gw.md` for the changes up to `2026.12.2-gw`.

## Fixes

- The HTML report and the statfile (by default both under `/var/www`)
  listed the posting hosts and IP addresses of Supersedes senders. Both
  now give only the number of entries.
- The MIME HTML attachment check (`block_mime_html`) could stall innd on
  one long crafted body line (17 s for a 480 KB line on Perl 5.40). It is
  linear now.
- A decoy `x-boundary=` or a `boundary=` inside another quoted parameter of
  a `multipart/signed` article could hide a binary attachment. MIME
  parameters are now read as parameters, and one that does not parse no
  longer hides the ones after it.
- A small single-part attachment declared only by its top-level
  `Content-Disposition: attachment` and a Base64 or binary encoding was not
  detected as a binary.
- Regex list files were cut at the first `#` and split on whitespace, so a
  multi-word rule became several broad alternatives (the `trusted_from`
  sample trusted every From containing "FAQ").
- `anomaly_window => 0` passed validation and made `filter_art` die, which
  turns Perl filtering off in innd.
- The injecting host was not read from `Injection-Info` or `X-Trace` for
  hosts with a two-letter label (`.de`, `.fr`, `.uk`, ...).
- The Base64 body preview decoded the whole body, and missed
  `Content-Transfer-Encoding` values with surrounding whitespace.
- Short valid Base64 bodies were logged as `mime.base64.payload_missing`.
- `cleanfeed-admin.pl --test-article` printed reason codes cleanfeed does
  not use.
- Docs and samples: `bad_paths`, `bad_cancel_paths`, `bad_adult_paths`,
  `bad_hosts` and `bad_hosts_central` hold exact tokens, not regexes (the
  code has always matched them exactly; `--check-config` now warns about
  regex syntax in them); `%config_append` belongs inside `local_config`;
  the local hook example uses `$state{localfeed}`.

## Removed

Signature checks for bots and spam tools of the late 1990s and early 2000s
that no longer match current traffic: NewsAgent (Message-ID and Path),
the resurrector REPOST check, MID-Bot, Message-ID/X-Mailer bot, Smart Post
Pro, PN bot, PFM bot, the X-Bot software list, Email Platinum, the
newsgroup autoposter and Angle-bracket bot body patterns, the fake
multipart bot, Netscape Collabra newgroups and newgroups forged as tale.
The Big 8 newgroup sender check stays.

## Behaviour changes to check before upgrading

- Regex list files (`bad_from`, `bad_subject`, `bad_body`, `bad_url*`,
  `trusted_*`) are read one whole expression per line. Only lines that
  start with `#` are comments. Split lines that hold several
  space-separated expressions, and move `# comments` to lines of their own;
  `cleanfeed-admin.pl --check-config` warns about ` #` in a rule.
- Peers whose injecting host has a two-letter label are now attributed to
  that host instead of the first Path host. Check `%Peer_Policies`,
  `trusted_hosts` and `bad_nph_hosts` entries for such peers.
- `block_extra_reposts` is still accepted in `cleanfeed.local` but has no
  effect. Non-Big-8 newgroups claiming `group-admin@isc.org` or `tale@` are
  no longer rejected by cleanfeed; INN's `control.ctl` decides.
- The statfile and the HTML report no longer list Supersedes keys.

## Tests

- Unit tests for every fix; each changed test file fails on
  `2026.12.2-gw` plus the removal, and passes at this release.
- Full suite on Perl 5.26.1 (openSUSE Leap 15.6), 5.40.1 (Debian 13) and
  5.44.0 (Arch).
- Go end-to-end tests (`tests/e2e`) inside a real innd 2.7.3 (Debian 13,
  Perl 5.40.1).

## Upgrading

Replace `cleanfeed` and reload the Perl filter (`ctlinnd reload filter.perl
'cleanfeed-ng 2026.12.3-gw'`), or restart INN when changing the embedded
Perl. On the first article processed after the reload, confirm the runtime
banner shows `version=2026.12.3-gw`. Run `cleanfeed-admin.pl --check-config`
and read its warnings.
