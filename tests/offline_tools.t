#!/usr/bin/perl
use strict;
use warnings;
use Test::More;
use FindBin;
use File::Temp qw(tempdir);

my ($python) = grep { -x } map { "$_/python3" } split /:/, $ENV{PATH};
plan skip_all => 'python3 unavailable' unless $python;
my $dir = tempdir(CLEANUP => 1);
my $root = "$FindBin::Bin/..";

open my $log, '>', "$dir/events" or die $!;
print {$log} <<'LOG';
cleanfeed_event action=accept rule=accepted peer=one groups=comp.misc
cleanfeed_event action=audit rule=emp.phn identity_source=shared_injector reason="first \"quote\" and \\path"
cleanfeed_event action=reject rule=body.pattern groups=comp.misc reason="second"
LOG
close $log or die $!;
open my $pipe, '-|', $python, "$root/tools/cleanfeed-audit-analyzer.py", "$dir/events" or die $!;
my $summary = do { local $/; <$pipe> };
close $pipe or die 'analyzer failed';
like($summary, qr/^structured_events=3$/m, 'count events without reasons');
like($summary, qr/^ +1  accept$/m, 'accept action');
like($summary, qr/^ +1  audit$/m, 'audit action');
like($summary, qr/^ +1  reject$/m, 'reject action');
like($summary, qr/^ +1  one$/m, 'peer includes accepts');
like($summary, qr/^ +2  comp\.misc$/m, 'groups include accepts');
like($summary, qr/^ +1  first "quote" and \\path$/m, 'unescape quoted reason');
unlike($summary, qr/^ +1  $/m, 'no invented empty reason');

# Keep both the database and the generated list isolated. Advance the clock
# past expiry, repeat the scan, then append and rotate the same log.
my $check = <<'PY';
import os, sys, sqlite3
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import badurl as b
os.chdir(sys.argv[2])
b.con = sqlite3.connect(':memory:')
b.cursor = b.con.cursor()
b.CheckTables()
c = b.config
c.filelist, c.include, c.exclude, c.textfile = 'files', 'empty', 'empty', 'output'
c.minimum_hits, c.threshold, c.hashlength = 1, 1, 8
Path('files').write_text('news.log\n')
Path('empty').touch()
log = Path('news.log')
log.write_text('Subject: old\n\n' + 'http://old.example\n' * 2)
b.utcnow = lambda: '2026-01-01 00:00:00'
b.hours_ago = lambda hours: '2025-12-01 00:00:00'
def scan(expected):
    b.ProcessLogfiles()
    assert dict(b.DB_Read()) == expected, b.DB_Read()
    rules = [s for s in Path('output').read_text().splitlines() if s and not s.startswith('#')]
    assert sorted(rules) == sorted(b.RegexSafe(key) for key in expected), rules
scan({'old.example': 2})
b.utcnow = lambda: '2026-03-01 00:00:00'
b.hours_ago = lambda hours: '2026-02-01 00:00:00'
scan({})
scan({})
with log.open('a') as f:
    f.write('http://new.example\n' * 2)
scan({'new.example': 2})
scan({'new.example': 2})
b.utcnow = lambda: '2026-03-02 00:00:00'
log.write_text('Rotated: yes\n\n' + 'http://next.example\n' * 2)
scan({'new.example': 2, 'next.example': 2})
# An append already present at the first scan past expiry starts a new count.
b.hours_ago = lambda hours: '2026-04-01 00:00:00'
b.utcnow = lambda: '2026-05-01 00:00:00'
with log.open('a') as f:
    f.write('http://next.example\n' * 2)
scan({'next.example': 2})
scan({'next.example': 2})
# An older database knows the rotation date but lacks a saved position.
b.cursor.execute('DROP TABLE IF EXISTS scan_position')
b.CheckTables()
b.hours_ago = lambda hours: '2026-06-01 00:00:00'
b.utcnow = lambda: '2026-07-01 00:00:00'
scan({})
scan({})
with log.open('a') as f:
    f.write('http://fresh.example\n' * 2)
scan({'fresh.example': 2})
PY
local $ENV{PYTHONOPTIMIZE} = '';
open my $run, '-|', $python, '-B', '-c', $check, "$root/badurls_tool", $dir or die $!;
my $output = do { local $/; <$run> };
ok(close($run), 'expiry survives rescan and preserves new hits') or diag $output;
done_testing();
