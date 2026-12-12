# cleanfeed-ng 2026.12.5-gw release notes

`2026.12.5-gw` is a release of the go-while/cleanfeed-ng fork:
`2026.12.4-gw` plus the fixes below, on the fork's branch
`integration/2026-12`. The `-gw` suffix marks the fork. Read
`UPGRADING.md` before upgrading: it lists the behaviour changes of every
2026.12.x-gw release in one place.

## Fixes

- A `multipart/signed` article could still hide a binary attachment in
  text-only groups behind a decoy boundary, with the real `boundary=`
  after or next to a comment (`(c) boundary=`, `(c)boundary=`,
  `boundary(c)=`) or after a stray quote. Every parameter name in a part
  of the Content-Type that does not parse is no longer trusted.
- The malformed-encoding audit read the multipart boundary with a simple
  regex (an `x-boundary=` counted as a boundary, quoted boundaries were not
  unquoted) and skipped Content-Types with extra spaces after the colon.
- Control messages with a capitalised verb (`Control: Cancel <id>`,
  `Newgroup`, `Sendsys`, `IHave`) skipped every cancel and control check,
  while innd acts on them in any case.
- HTML, test-group crosspost, Big 8 source, unapproved, poison-group and
  obsolete control rejects now carry the specific reason codes
  `docs/REASON-CODES.md` lists for them; unwanted ihave/sendme controls
  stay `CF-CONTROL-INVALID`.
- `image_extensions` matched any extension containing an image extension
  (`x.jpgexe`, `archive.pngzip` passed in `*.pictures` groups), and
  uppercase entries never matched.
- A regex option set to `''` matched every group or host, or reused an
  unrelated earlier pattern (`phl_exempt`, `phr_exempt`, `bad_nph_hosts`,
  `test_groups`, `adult_groups`, `poison_groups` and others).
- `badurls_tool/badurl.py` wrote `# count` notes on the rule line; since
  2026.12.3-gw such rules matched nothing.
- The local hook example called `reject()` itself, so each match was
  counted and logged twice.
- Docs: `UPGRADING.md` added; the 2026.12.4-gw notes now say that the
  detached signature part (not the signed part) is no longer stripped.

## Behaviour changes to check before upgrading

See `UPGRADING.md`, section 2026.12.5-gw: new reason codes in logs and
metrics, capitalised control verbs, whole-extension `image_extensions`,
empty regex options, regenerated `badurl.py` lists, and copies of the
local hook example.

## Not in this release

- `%Hierarchy_Policies` with crossposts to several hierarchies: every
  matching group's policy is merged in sorted group order, so a later
  permissive hierarchy can override a stricter one. This needs a redesign
  and stays open.

## Tests

- Unit tests for every fix; each changed test file fails on
  `2026.12.4-gw` and passes at this release.
- Full suite on Perl 5.26.1 (openSUSE Leap 15.6), 5.40.1 (Debian 13) and
  5.44.0 (Arch).
- Go end-to-end tests (`tests/e2e`) inside a real innd 2.7.3 (Debian 13,
  Perl 5.40.1).

## Upgrading

Replace `cleanfeed` and reload the Perl filter (`ctlinnd reload filter.perl
'cleanfeed-ng 2026.12.5-gw'`), or restart INN when changing the embedded
Perl. On the first article processed after the reload, confirm the runtime
banner shows `version=2026.12.5-gw`, and run
`cleanfeed-admin.pl --check-config`.
