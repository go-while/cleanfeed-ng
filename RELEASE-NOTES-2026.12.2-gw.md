# cleanfeed-ng 2026.12.2-gw release notes

`2026.12.2-gw` is a release of the go-while/cleanfeed-ng fork: upstream
`2026.10.1` plus the fixes below, on the fork's branch
`integration/2026-12`. The `-gw` suffix marks the fork. It replaces
`2026.12.1-gw`, which was tagged on 2026-12-12 and withdrawn.

Most fixes are also separate branches with their own tests, so single fixes
can be picked: `fix/cf-perl-526` is based on upstream `2026.10.1`, all other
`fix/cf-*` branches on `fix/pgp-smime-signature-not-binary`. The trusted
bypass count and the benchmark Perl version are only on
`integration/2026-12`.

## Fixes

- PGP/MIME and S/MIME signatures were rejected as misplaced binaries.
- The angle-bracket bot regex could stall innd for seconds on a crafted
  article (16.7 s with 40,000 CRs on innd 2.7.3). It is linear now.
- MIME attachments without a Content-Type are checked part by part.
- CRLF line ends are handled in the raw Base64, uuencode, OnlyURL and
  REPOST checks.
- A trusted-list match skipped the remaining checks; they now run.
- Supersedes rate limiting keeps IP-literal posting hosts intact.
- Peer and hierarchy counters keep counting existing keys at the key cap.
- A From or Subject of "0" is no longer rejected as malformed.
- Missing `|` separators in the scoring wordlists are added.
- `bad_url` checks use the same body window as the other body regexes.
- Reject reasons name the rule for Bad_Hosts and binary rejects.
- The text-only byte profile uses the article's current groups.
- The header line length check skips innd's internal `__*__` fields.
- Minimum Perl lowered from 5.38 to 5.26 (also in
  `tools/cleanfeed-benchmark.pl`).
- A trusted bypass is counted and logged once per rule and article.

`SECURITY.md` now describes how to report vulnerabilities privately to this
fork, and what counts as one.

## Behaviour changes to check before upgrading

innd passes article bodies with CRLF line ends. Four body checks never
matched those lines before this release; they do now, as they did (or were
meant to) for LF bodies:

- Raw Base64 line count (`max_base64_lines`, default 150): misplaced raw
  Base64 is now rejected as a binary in groups that do not allow binaries.
  The count includes base64 lines inside MIME parts, so a multipart
  article with a base64-encoded text part longer than `max_base64_lines`
  lines (about 11 KB) is rejected too. Raise `max_base64_lines` in
  `cleanfeed.local` if your text groups carry such articles.
- Short uuencoded html/htm/exe/text/txt/url check: it never matched before
  (on LF bodies either) and now applies in every group, binary groups
  included, as in the original Cleanfeed. "UUencoded html" is rejected as
  `html.article` / `CF-HTML-ARTICLE`, the other forms as `binary.uuencode` /
  `CF-BINARY-UUENCODE`.
- OnlyURL: with the scoring filter on, a body of under 3 lines that is a
  single URL now gets the OnlyURL score.
- `block_extra_reposts` (on by default), for `REPOST:` articles from a
  `!resurrector!` Path: the Redundant REPOST (cache) check and the
  `cancel.<hex>.<word>@<word>.<tld>` form of the (ID) check now hit.

Two more changes that operators see:

- Trusted lists: a match on `Trusted_From`, `Trusted_Hosts`,
  `Trusted_Paths` or `Trusted_Message_IDs` used to accept the article as
  soon as one rule was bypassed. Now only the bypassed rule is skipped, and
  the other checks (Bad_Body, Bad_URL, scoring, `local_filter_last` and so
  on) still run. Trusted senders that relied on being exempt from
  everything can see new rejects.
- Reason codes: Bad_Hosts rejects are logged as `site.host` /
  `CF-BAD-HOST` (was `site.path` / `CF-BAD-PATH`), and yEnc, uuencode and
  raw Base64 rejects as `binary.yenc` / `CF-BINARY-YENC`,
  `binary.uuencode` / `CF-BINARY-UUENCODE` and `binary.base64` /
  `CF-BINARY-BASE64` (all were `binary.mime` / `CF-BINARY-MIME`). Update
  log parsers and reports that match these names.

## Tests

- Unit tests for every fix; each fix's test file fails on the code
  without that fix.
- Full suite at this release on Perl 5.26.1 (openSUSE Leap 15.6), 5.40.1
  (Debian 13) and 5.44.0 (Arch).
- Go end-to-end tests (`tests/e2e`) inside a real innd 2.7.3 (Debian 13,
  Perl 5.40.1).

## Upgrading

Replace `cleanfeed` and reload the Perl filter (`ctlinnd reload filter.perl
'cleanfeed-ng 2026.12.2-gw'`), or restart INN when changing the embedded
Perl. On the first article processed after the reload, confirm the runtime
banner shows `version=2026.12.2-gw`. `cleanfeed.local` needs no change
unless one of the behaviour changes above affects you.
