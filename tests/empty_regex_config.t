#!/usr/bin/perl
# A regex list set to '' means "no entries".  An empty interpolated pattern
# would otherwise reuse the last successful match (bare /$re/) or match
# everything (/(?:$re)/).  Many of these matches carry /o and compile once
# per interpreter, so this file sets the empty values before the first
# classification or filter_art() call.
use strict; use warnings; use Test::More; use FindBin;
BEGIN { $ENV{CLEANFEED_CONFIG_DIR}=''; package INN; sub syslog{1} sub newsgroup{''} sub addhist{1} sub cancel{1} sub filesfor{''} sub head{''} }
package main;
our (%hdr, %state, %config, $PHLhistory, $Runtime_Banner_Logged, $Last_Trim,
     $Last_Stats, $Last_Bad_Mtime_Check);
do "$FindBin::Bin/../cleanfeed" or die "$@ $!";

get_config();
$config{statfile} = '';
$config{html_statfile} = '';
$config{metrics_status_file} = '';
$config{metrics_csv_file} = '';
$config{debug_batch_directory} = '';
$config{policy_enabled} = 0;
$config{long_line_mode} = 'off';
$config{malformed_encoding_check} = 0;
$config{binary_byte_profile_enabled} = 0;
$config{path_sanity_enabled} = 0;
$config{anomaly_rate_enabled} = 0;
$config{block_late_cancels} = 0;
$config{do_md5} = 0;
$config{do_phn} = 0;
$config{do_phr} = 0;
$config{do_fsl} = 0;
$config{do_scoring_filter} = 0;
$config{timer_info} = 0;
$config{group_class_cache_enabled} = 0;
$Runtime_Banner_Logged = 1;
$Last_Trim = $Last_Stats = $Last_Bad_Mtime_Check = time;

$config{test_groups} = '';
$config{not_adult_groups} = '';
$config{phl_exempt} = '';
$config{bad_nph_hosts} = '';

# Bare /$config{...}/o form.
ok(!(classify_group_primary_uncached('comp.misc') & GC_TEST()),
    "test_groups '' makes no group a test group");
ok(classify_group_primary_uncached('rec.arts.sex') & GC_ADULT(),
    "not_adult_groups '' exempts no adult group");

# /(?:$config{...})/o form: an empty exempt list must not exempt every
# posting host from the posting-host/lines (PHL) filter.
$config{do_phl} = 1;
$PHLhistory = Cleanfeed::RateLimit->new();
$PHLhistory->init(1, 20, 3600);
my $n = 0;
my $art = sub {
    $n++;
    my $body = "Same length body.\n";
    %hdr = (
        From => 'poster@example.invalid',
        Subject => "PHL check $n",
        Newsgroups => 'comp.misc',
        'Message-ID' => "<phl-$n\@example.invalid>",
        Path => 'peer.example!not-for-mail',
        'NNTP-Posting-Host' => '192.0.2.77',
        'Content-Type' => 'text/plain; charset=UTF-8',
        'Content-Transfer-Encoding' => '8bit',
        __BODY__ => $body,
        __LINES__ => ($body =~ tr/\n//),
    );
    return filter_art();
};
is($art->(), '', 'first article from a posting host passes PHL');
like($art->(), qr/^\[CF-EMP-PHL\]/,
    "phl_exempt '' and bad_nph_hosts '' exempt no posting host from PHL");

done_testing();
