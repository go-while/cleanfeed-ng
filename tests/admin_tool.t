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

# A " #" in a regex list line is part of the regex now: warn about it.
{
    my $dir = tempdir(CLEANUP => 1);
    write_file("$dir/bad_subject", "^Offer [0-9]+\$  # old trailing comment\n^Plain\$\n");
    my $out = check_config($dir);
    like($out, qr/bad_subject rule '\^Offer \[0-9\]\+\$  # old trailing comment' contains ' #'/,
        'a trailing comment in a regex file is reported');
    unlike($out, qr/'\^Plain\$' contains/, 'a rule without " #" is not reported');
}

# --test-article reports the reason codes cleanfeed itself uses.
{
    my $dir = tempdir(CLEANUP => 1);
    my $path = join('!', map { "h$_.example" } 1 .. 101) . '!x!';
    write_file("$dir/art", "Path: $path\nContent-Type: multipart/mixed\n\n"
        . "  begin 0644 a.bin\nM\nend\n");
    open my $fh, '-|', $^X, $admin, '--config-dir', $dir, '--test-article', "$dir/art"
        or die "cannot run $admin: $!";
    my $out = do { local $/; <$fh> };
    close $fh;
    like($out, qr/^  CF-BINARY-UUENCODE$/m, 'indented uuencode with a 4-digit mode');
    like($out, qr/^  CF-MIME-BOUNDARY-MISSING$/m, 'multipart without boundary');
    like($out, qr/^  CF-PATH-HOP-COUNT$/m, 'too many Path hops');
    like($out, qr/^  CF-PATH-EMPTY-TOKEN$/m, 'empty Path token');
    unlike($out, qr/CF-(?:MALFORMED-ENCODING|LONG-LINE|PATH-SANITY)\b/, 'no codes cleanfeed does not use');
}

done_testing();
