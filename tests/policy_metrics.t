#!/usr/bin/perl
use strict;
use warnings;
use Test::More;
use FindBin;
use File::Temp qw(tempdir);

BEGIN {
    $ENV{CLEANFEED_CONFIG_DIR} = '';
    package INN;
    sub syslog { return 1 }
    sub newsgroup { return '' }
    sub addhist { return 1 }
    sub cancel { return 1 }
    sub filesfor { return '' }
    sub head { return '' }
}

package main;
our (%hdr, %state, %config, %Peer_Policies, %Hierarchy_Policies,
     %policy_rule_count, %policy_peer_count, %policy_hierarchy_count,
     @groups, %status, $now, $Start_Time, %timer, $config_dir);

do "$FindBin::Bin/../cleanfeed" or die "Cannot load cleanfeed: $@ $!";

$config{policy_enabled} = 1;
$config{policy_mode} = 'audit';
$config{policy_default_max_bytes} = 0;
$config{policy_default_allow_binary} = 1;
$config{policy_log_matches} = 0;
$config{metrics_enabled} = 1;
$config{metrics_by_rule} = 1;
$config{metrics_by_peer} = 1;
$config{metrics_by_hierarchy} = 1;
$config{policy_max_peer_counters} = 10;
$config{policy_max_hierarchy_counters} = 10;

%Peer_Policies = (
    '^text-peer\\.example$' => { mode => 'reject', max_bytes => 100, allow_binary => 0 },
);
%Hierarchy_Policies = (
    '^it\\.' => { mode => 'audit', max_bytes => 50, allow_binary => 0 },
    '^it\\.binaries\\.' => { mode => 'off', max_bytes => 0, allow_binary => 1 },
);

$state{peer} = 'text-peer.example';
$state{article_bytes} = 200;
@groups = ('it.test');
%hdr = (Newsgroups => 'it.test', 'Message-ID' => '<x@example>', __BODY__ => 'x' x 200);
my $p = policy_for_article();
is($p->{mode}, 'audit', 'hierarchy policy overrides peer mode');
is($p->{max_bytes}, 50, 'hierarchy max size selected');
is($p->{allow_binary}, 0, 'text hierarchy disallows binary');

@groups = ('it.binaries.test');
$p = policy_for_article();
is($p->{mode}, 'off', 'more specific hierarchy policy applied last');
is($p->{allow_binary}, 1, 'binary hierarchy override allows binary');

is(policy_reason_key('EMP (md5)'), 'emp.md5', 'MD5 rejection categorized');
is(policy_reason_key('UUencoded payload'), 'binary.uuencode', 'uuencode categorized');
is(policy_reason_key('Excessive Supersedes'), 'supersedes', 'Supersedes categorized');

my $dir = tempdir(CLEANUP => 1);
my $status_file = "$dir/status";
$config{metrics_status_file} = $status_file;
$config{metrics_csv_file} = '';
$config{metrics_syslog} = 0;
$status{articles}=10; $status{accepted}=8; $status{rejected}=2;
$now=time; $Start_Time=$now-60;
write_metrics();
ok(-s $status_file, 'atomic key=value status file written');
open my $fh, '<', $status_file or die $!;
my $text = do { local $/; <$fh> };
like($text, qr/^articles=10$/m, 'status contains article count');
like($text, qr/^accepted=8$/m, 'status contains accepted count');

# Reaching policy_max_peer_counters or policy_max_hierarchy_counters must only
# stop new keys from being added; existing keys must keep incrementing.
{
    %policy_peer_count = ();
    %policy_hierarchy_count = ();
    $config{metrics_by_peer} = 1;
    $config{metrics_by_hierarchy} = 1;
    $config{policy_max_peer_counters} = 2;
    $config{policy_max_hierarchy_counters} = 2;

    policy_count('accepted', 'peer1.example', 'comp.misc');
    policy_count('accepted', 'peer2.example', 'alt.misc');
    policy_count('accepted', 'peer1.example', 'comp.lang.perl');
    policy_count('accepted', 'peer3.example', 'misc.test');

    is($policy_peer_count{'peer1.example'}, 2,
        'existing peer counter still increments at policy_max_peer_counters cap');
    ok(!exists $policy_peer_count{'peer3.example'},
        'new peer is not added once policy_max_peer_counters cap is reached');
    is(scalar(keys %policy_peer_count), 2,
        'peer counter table stays bounded at policy_max_peer_counters');

    is($policy_hierarchy_count{'comp'}, 2,
        'existing hierarchy counter still increments at policy_max_hierarchy_counters cap');
    ok(!exists $policy_hierarchy_count{'misc'},
        'new hierarchy is not added once policy_max_hierarchy_counters cap is reached');
    is(scalar(keys %policy_hierarchy_count), 2,
        'hierarchy counter table stays bounded at policy_max_hierarchy_counters');
}

{
    local $config_dir = $dir;
    my $write = sub {
        my ($name, $value) = @_;
        open my $out, '>', "$dir/$name" or die $!;
        print {$out} "$value\n";
        close $out or die $!;
    };
    $write->('cleanfeed.local', '$config_local{maxgroups} = 7;');
    $write->('bad_subject', 'example');
    get_config();
    read_hashes();
    my $first = $main::Config_Fingerprint;
    like($first, qr/^sha256:[0-9a-f]{64}$/, 'fingerprint is available');
    rename "$dir/bad_subject", "$dir/bad_body" or die $!;
    read_hashes();
    my $second = $main::Config_Fingerprint;
    isnt($second, $first, 'identical bytes in a different list change the fingerprint');
    $write->('cleanfeed.local', '$config_local{maxgroups} = 8;');
    read_hashes();
    is($config{maxgroups}, 7, 'list refresh leaves local settings alone');
    is($main::Config_Fingerprint, $second, 'list refresh ignores pending local edit');
    get_config();
    read_hashes();
    my $third = $main::Config_Fingerprint;
    is($config{maxgroups}, 8, 'local setting changes on configuration load');
    isnt($third, $second, 'local edit appears on configuration load');
    $write->('bad_body', '[');
    read_hashes();
    is($main::Config_Fingerprint, $third, 'invalid replacement keeps previous digest');
    unlink "$dir/bad_body" or die $!;
    read_hashes();
    isnt($main::Config_Fingerprint, $third, 'removing the list clears its digest');
    my $without_hosts = $main::Config_Fingerprint;
    $write->('bad_hosts', 'news.example.invalid');
    read_hashes();
    isnt($main::Config_Fingerprint, $without_hosts, 'token lists contribute to fingerprint');
    $write->('cleanfeed.local', '$config_local{config_fingerprint_enabled} = 0;');
    get_config();
    read_hashes();
    is($main::Config_Fingerprint, '', 'disabling fingerprint clears the old value');
}

done_testing();
