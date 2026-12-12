#!/usr/bin/perl
# cleanfeed-admin.pl --check-config must check each list the way cleanfeed
# reads it.
use strict;
use warnings;
use Test::More;
use FindBin;
use File::Temp qw(tempdir);

my $admin = "$FindBin::Bin/../cleanfeed-admin.pl";

sub write_file {
    my ($path, $text) = @_;
    open my $fh, '>', $path or die "$path: $!";
    print $fh $text;
    close $fh;
}

sub check_config {
    my ($dir) = @_;
    open my $fh, '-|', $^X, $admin, '--config-dir', $dir, '--check-config'
        or die "cannot run $admin: $!";
    my $out = do { local $/; <$fh> };
    close $fh;
    return $out;
}

{
    my $dir = tempdir(CLEANUP => 1);
    write_file("$dir/bad_hosts", "reader1.example.net\n^reader[0-9]+\\.example\\.net\$\n");
    my $out = check_config($dir);
    like($out, qr/bad_hosts entry '\^reader\[0-9\]\+\\\.example\\\.net\$' looks like a regex/,
        'regex syntax in an exact-token list is reported');
    unlike($out, qr/reader1\.example\.net' looks like a regex/,
        'a plain host name is not reported');
}

done_testing();
