# cleanfeed-ng 2026.12.4-gw release notes

`2026.12.4-gw` is a release of the go-while/cleanfeed-ng fork:
`2026.12.3-gw` plus the fix below, on the fork's branch
`integration/2026-12`. The `-gw` suffix marks the fork. See
`RELEASE-NOTES-2026.12.3-gw.md` and `RELEASE-NOTES-2026.12.2-gw.md` for
the earlier changes.

## Fixes

- A `multipart/signed` article could still hide a binary attachment in
  text-only groups behind a decoy boundary, with the `boundary=` parameter
  given twice (`boundary="decoy"; boundary="real"`), once more in RFC 2231
  form (`boundary*=us-ascii''real`, `boundary*0="real"`), or once more in
  a segment that does not parse (`boundary="real" extra`). cleanfeed used
  the decoy, while mail and news clients use the other value. A
  `boundary=` or `protocol=` parameter given in any of these ways is no
  longer trusted, and the article is scanned as a whole.
- Docs: `bad_cancel_paths` also applies to articles with a Supersedes
  header; the `bot.signature` reason code is no longer emitted by the
  stock filter and stays for local hooks.

## Behaviour changes to check before upgrading

- A `multipart/signed` article with such a duplicated or RFC 2231
  `boundary` parameter is now scanned without stripping the detached
  signature part, so a malformed signed article that carries a
  binary-looking part may be rejected as a binary.

## Tests

- Unit tests for each case in `tests/binary_detection.t`; they fail on
  `2026.12.3-gw` and pass at this release.
- Full suite on Perl 5.26.1 (openSUSE Leap 15.6), 5.40.1 (Debian 13) and
  5.44.0 (Arch).
- Go end-to-end tests (`tests/e2e`) inside a real innd 2.7.3 (Debian 13,
  Perl 5.40.1).

## Upgrading

Replace `cleanfeed` and reload the Perl filter (`ctlinnd reload filter.perl
'cleanfeed-ng 2026.12.4-gw'`), or restart INN when changing the embedded
Perl. On the first article processed after the reload, confirm the runtime
banner shows `version=2026.12.4-gw`.
