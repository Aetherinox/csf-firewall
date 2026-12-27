#!/usr/bin/perl
# #
#   @app                ConfigServer Security & Firewall (CSF)
#                       Login Failure Daemon (LFD)
#   @website            https://configserver.dev
#   @docs               https://docs.configserver.dev
#   @download           https://download.configserver.dev
#   @repo               https://github.com/Aetherinox/csf-firewall
#   @copyright          Copyright (C) 2025-2026 Aetherinox
#                       Copyright (C) 2006-2025 Jonathan Michaelson
#                       Copyright (C) 2006-2025 Way to the Web Ltd.
#   @license            GPLv3
#   @updated            25.12.2026
#   
#   This program is free software; you can redistribute it and/or modify
#   it under the terms of the GNU General Public License as published by
#   the Free Software Foundation; either version 3 of the License, or (at
#   your option) any later version.
#   
#   This program is distributed in the hope that it will be useful, but
#   WITHOUT ANY WARRANTY; without even the implied warranty of
#   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
#   General Public License for more details.
#   
#   You should have received a copy of the GNU General Public License
#   along with this program; if not, see <https://www.gnu.org/licenses>.
# #

# #
#   Module › Usage & Notes
#   
#   Unit tests for ConfigServer::AbuseIPDB. No network access is required:
#   the HTTP client is mocked and the config is stubbed, so the category map,
#   comment scrubbing, rate limiter and report orchestration are all covered
#   offline.
#   
#   INSTALL:
#       Save this file in the git repo:
#           ./tests/AbuseIPDB.t
#   
#       Run the USAGE commands below from the root of the git repo.
#   
#   
#   USAGE:
#       -   Load module directly:
#           sudo perl -I. ConfigServer/AbuseIPDB.pm
#   
#       -   Check module for syntax errors:
#           sudo perl -I. -c ConfigServer/AbuseIPDB.pm
#   
#       -   Run test suite:
#           Linux       sudo env CSF_SOURCE=source prove --color -v tests/AbuseIPDB.t
#                       sudo env CSF_SOURCE=installed prove --color -v tests/AbuseIPDB.t
# #

package main;

use strict;
use warnings;
use utf8;

use constant
{
    TESTS_DEBUG_LEVEL   => 0,
    RUNTIME_ENV         => "CSF_SOURCE",
    RUNTIME_MODULE      => "ConfigServer/AbuseIPDB.pm",
    RUNTIME_PACKAGE     => "ConfigServer::AbuseIPDB",
    RUNTIME_TEST        => "AbuseIPDB.t"
};

BEGIN
{
    $ENV{DEBUG} = TESTS_DEBUG_LEVEL
        if !$ENV{CSF_TEST_CHILD};
}

# #
#   AbuseIPDB.t › Modules › List
#   
#   Add project root to the front of Perl's module search path before
#   loading the CSF module.
#   
#   This makes sure tests use local copies of the modules instead of
#   matching the modules installed in /usr/local/csf/lib
# #

use FindBin ( );
use lib "$FindBin::Bin/..";

BEGIN
{
    my $runtime = $ENV{ +RUNTIME_ENV() } // "source";
    if ( $runtime =~ /\A(?:source|src|local)\z/ )
    {
        $runtime = "source";
    }
    elsif ( $runtime =~ /\A(?:installed|install)\z/ )
    {
        $runtime = "installed";
    }
    else
    {
        die "Invalid " . RUNTIME_MODULE() . " runtime [ $runtime ]\n";
    }

    $ENV{ +RUNTIME_ENV() } = $runtime;

    my $module_dir = $runtime eq "installed"
        ? "/usr/local/csf/lib"
        : "$FindBin::Bin/../src";

    die "ConfigServer module directory does not exist [ $module_dir ]\n"
        if !-d "$module_dir/ConfigServer";

    unshift @INC, $module_dir;
}

BEGIN
{
    return
        if $ENV{CSF_TEST_CHILD};

    my $test_more_avail = eval
    {
        require Test::More;
        Test::More->import( );
        1;
    };

    my $test_more_err = $@;
    die "Test::More module is required: $test_more_err"
        if !$test_more_avail;

    ok( 1, 'Test::More module is available' );
}

use ConfigServer::AbuseIPDB qw(
    abuseipdb_categories
    abuseipdb_comment
    abuseipdb_rate_ok
    abuseipdb_rate_increment
    abuseipdb_report
);

# #
#   AbuseIPDB.t › Stubs
#   
#   Stub the config loader and the logger so the tests never touch
#   /etc/csf/csf.conf or /var/log/csf. The stub is installed after the
#   module is required, so it replaces the real subroutines.
# #

BEGIN
{
    no strict 'refs';
    no warnings 'redefine';
    *ConfigServer::Config::loadconfig = sub { bless {}, 'Local::FakeConfig' };
    *ConfigServer::Logger::logfile    = sub { return; };
    *ConfigServer::AbuseIPDB::logfile = sub { return; };
}

# Fake configuration used by the stubbed ConfigServer::Config::loadconfig.
my $CONFIG = {
    ABUSEIPDB_REPORT           => 1,
    ABUSEIPDB_APIKEY           => 'secret-token',
    ABUSEIPDB_CONFIDENCE_LIMIT => 25,
    ABUSEIPDB_SERVER_IP        => '',
    ABUSEIPDB_SERVER_DOMAIN    => '',
    ABUSEIPDB_RATE_LIMIT       => 1000,
};

package Local::FakeConfig;

sub config { return %$CONFIG; }

package main;

# #
#   AbuseIPDB.t › Fake HTTP client
#   
#   Replaces ConfigServer::AbuseIPDB::$HTTP so no network calls are made.
# #

my ($GET, $POST);

package Local::FakeHTTP;

sub new { my ($class) = @_; return bless {}, $class; }
sub get  { my ($self,$url)     = @_; return $GET->($url); }
sub post { my ($self,$url,$args) = @_; return $POST->($url, $args->{content}); }
# The module reports via post_form(); mirror it so the test sees the form data.
sub post_form { my ($self,$url,$data,$args) = @_; return $POST->($url, $data); }

package main;

# Package variables are set by name below, so relax strict refs for them.
no strict 'refs';

# #
#   AbuseIPDB.t › Categories
#   
#   The trigger/message to category mapping mirrors csf_report.sh.
# #

my @category_cases = (
    [ 'LF_SSHD',               '',                          ['22','18'] ],
    [ 'LF_DISTATTACK',         '',                          ['4'] ],
    [ 'LF_DISTFTP',            '',                          ['4','5'] ],
    [ 'LF_WEBMIN_EMAIL_ALERT', '',                          ['18','21'] ],
    [ 'LF_DISTSMTP',           '',                          ['4'] ],
    [ 'LF_DISTMYSQL',          '',                          ['4'] ],
    [ 'LF_EXIMSYNTAX',         '',                          ['18'] ],
    [ 'PS_LIMIT',              '',                          ['14'] ],
    [ 'SOMETHING_ELSE',        '',                          ['18'] ],
    [ 'LF_TRIGGER',            'sshd: failed login',        ['22','18'] ],
    [ 'LF_CUSTOMTRIGGER',      'nginx_404 found',           ['21'] ],
    [ 'LF_CUSTOMTRIGGER',      'nginx_conn_limit exceeded', ['19'] ],
    [ 'LF_TRIGGER',            'ftpd: login failure',       ['5'] ],
    [ 'LF_TRIGGER',            'mod_security attack',       ['4','21'] ],
    [ 'LF_TRIGGER',            'bind: query refused',       ['18'] ],
    [ 'LF_TRIGGER',            'cpanel login failed',       ['21','5'] ],
    [ 'LF_TRIGGER',            'mod_qos limit',             ['4'] ],
    [ 'LF_TRIGGER',            'symlink traversal',         ['21'] ],
    [ 'LF_TRIGGER',            'something else',            ['18'] ],
    [ 'LF_NETBLOCK_COUNT',     '',                          undef ],
    [ 'CT_SUBNET_LIMIT',       '',                          undef ],
);

for my $case (@category_cases) {
    my ($trigger, $message, $expected) = @$case;
    my $got = abuseipdb_categories($trigger, $message);
    is_deeply( $got, $expected, "categories for $trigger / '$message'" );
}

# #
#   AbuseIPDB.t › Comment
#   
#   Scrubs the server IP/domain and truncates to AbuseIPDB's 1024 limit.
# #

{
    my $comment = abuseipdb_comment(
        message       => 'test message',
        ip            => '203.0.113.4',
        ports         => '22',
        direction     => 'inout',
        trigger       => 'LF_SSHD',
        logs          => "line one 203.0.113.4\nline two 198.51.100.5\nserver 192.168.1.9 here",
        server_ip     => '192.168.1.9',
        server_domain => 'example.com',
    );

    like( $comment, qr/IP: 203\.0\.113\.4/, 'comment includes the reported IP' );
    unlike( $comment, qr/192\.168\.1\.9/,   'server IP is scrubbed' );
    unlike( $comment, qr/198\.51\.100\.5/,  'unrelated log line is dropped' );
    like( $comment, qr/line one 203\.0\.113\.4/, 'matching log line is kept' );

    my $long = abuseipdb_comment(
        message   => 'x' x 2000,
        ip        => '203.0.113.4',
        ports     => '22',
        direction => 'inout',
        trigger   => 'LF_SSHD',
        logs      => '',
    );
    is( length($long), 1024, 'comment is truncated to 1024 characters' );
}

# #
#   AbuseIPDB.t › Comment scrubbing (hostname / parent domain / home paths)
#   
#   The auto-detected identity is injected via the package variables; the
#   scrubbing itself is what is under test here. Fixtures use generic
#   placeholders (example.com / host1 / testuser), never a real identity.
# #

{
    no strict 'refs';
    $ConfigServer::AbuseIPDB::SCRUB_HOSTNAME = 'host1.example.com';
    $ConfigServer::AbuseIPDB::SCRUB_DOMAIN   = 'example.com';

    my $comment = abuseipdb_comment(
        message       => 'test',
        ip            => '203.0.113.4',
        ports         => '22',
        direction     => 'inout',
        trigger       => 'LF_SSHD',
        logs          => "host1 sshd[123]: failed login from 203.0.113.4\n"
                        . "open() \"/home/testuser/domains/sub1.example.com/public_html/.git/config\" failed for 203.0.113.4\n"
                        . "server: sub2.example.com from 203.0.113.4\n"
                        . "sub3.home.example.com from 203.0.113.4\n"
                        . "otherbox postfix[123]: connection from 203.0.113.4\n",
        server_ip     => '',
        server_domain => '',
    );

    unlike( $comment, qr/\bhost1\b/,         'bare hostname is scrubbed' );
    unlike( $comment, qr/example\.com/,      'parent domain (and vhosts) are scrubbed' );
    unlike( $comment, qr{/home/testuser},    'home path is scrubbed' );
    like(   $comment, qr{/home/\*/},         'home path becomes /home/*' );
    like(   $comment, qr/otherbox postfix/,  'unrelated hostname is left alone' );
    like(   $comment, qr/IP: 203\.0\.113\.4/, 'reported IP is kept' );

    # Reset so later tests derive the identity from the host as in production.
    $ConfigServer::AbuseIPDB::SCRUB_HOSTNAME = '';
    $ConfigServer::AbuseIPDB::SCRUB_DOMAIN   = '';
}

# #
#   AbuseIPDB.t › Rate limiter
#   
#   The daily counter resets at UTC midnight and caps at ABUSEIPDB_RATE_LIMIT.
# #

{
    my $counter = "/tmp/abuseipdb-test.count.$$";
    unlink($counter);

    $CONFIG->{ABUSEIPDB_RATE_LIMIT} = 5;
    $ConfigServer::AbuseIPDB::COUNTER_FILE = $counter;

    ok( abuseipdb_rate_ok(), 'rate limit allows the first report' );

    for my $i (0 .. 4) { abuseipdb_rate_increment(); }

    ok( !abuseipdb_rate_ok(), 'rate limit blocks after the cap is reached' );

    # A counter from a previous day must be ignored.
    open(my $fh, '>', $counter) or die "cannot write $counter: $!";
    print $fh "1999-01-01 5\n";
    close($fh);
    ok( abuseipdb_rate_ok(), 'stale counter is ignored' );

    unlink($counter);
}

# #
#   AbuseIPDB.t › Report orchestration
#   
#   Enabled + confidence above the limit reports; below the limit or disabled
#   does not. The HTTP client is mocked, so no network access occurs.
# #

$CONFIG->{ABUSEIPDB_REPORT}           = 1;
$CONFIG->{ABUSEIPDB_CONFIDENCE_LIMIT} = 25;
$CONFIG->{ABUSEIPDB_RATE_LIMIT}       = 1000;
$CONFIG->{ABUSEIPDB_APIKEY}           = 'secret-token';

my $counter = "/tmp/abuseipdb-test-orch.count.$$";
unlink($counter);
$ConfigServer::AbuseIPDB::COUNTER_FILE = $counter;

my ($got_url, $got_form);

# Confidence above the limit: report is sent.
{
    $GET  = sub { my ($url) = @_; $got_url = $url; return { success => 1, status => 200, content => '{"data":{"abuseConfidenceScore":80}}' }; };
    $POST = sub { my ($url,$content) = @_; $got_form = $content; return { success => 1, status => 200, content => '{"data":{"abuseConfidenceScore":95}}' }; };
    $ConfigServer::AbuseIPDB::HTTP = Local::FakeHTTP->new();

    my $ok = abuseipdb_report(
        ip        => '203.0.113.4',
        ports     => '22',
        direction => 'inout',
        message   => 'sshd: failed login',
        logs      => "line one 203.0.113.4\n",
        trigger   => 'LF_SSHD',
    );

    ok( defined($ok) && $ok == 1, 'report is sent when confidence is above the limit' );
    like( $got_url, qr/ipAddress=203\.0\.113\.4/, 'confidence check URL carries the IP' );
    is( $got_form->{categories}, '22,18', 'report sends the mapped categories' );
    like( $got_form->{comment}, qr/IP: 203\.0\.113\.4/, 'report comment includes the IP' );
}

# Confidence at or below the limit: no report.
{
    $GET  = sub { return { success => 1, status => 200, content => '{"data":{"abuseConfidenceScore":10}}' }; };
    $POST = sub { die "should not POST when confidence is at or below the limit" };
    $ConfigServer::AbuseIPDB::HTTP = Local::FakeHTTP->new();

    my $ok = abuseipdb_report(
        ip        => '8.8.8.8',
        ports     => '22',
        direction => 'inout',
        message   => 'sshd: failed login',
        logs      => '',
        trigger   => 'LF_SSHD',
    );

    ok( !defined($ok), 'no report when confidence is at or below the limit' );
}

# Disabled feature: no report.
{
    $CONFIG->{ABUSEIPDB_REPORT} = 0;
    $GET  = sub { die "should not check when disabled" };
    $POST = sub { die "should not POST when disabled" };
    $ConfigServer::AbuseIPDB::HTTP = Local::FakeHTTP->new();

    my $ok = abuseipdb_report(
        ip        => '8.8.8.8',
        ports     => '22',
        direction => 'inout',
        message   => 'sshd: failed login',
        logs      => '',
        trigger   => 'LF_SSHD',
    );

    ok( !defined($ok), 'no report when the feature is disabled' );
}

# Confidence check failure: no report, no crash.
{
    $CONFIG->{ABUSEIPDB_REPORT} = 1;
    $GET  = sub { return { success => 0, status => 503, reason => 'Service Unavailable' }; };
    $POST = sub { die "should not POST when the check fails" };
    $ConfigServer::AbuseIPDB::HTTP = Local::FakeHTTP->new();

    my $ok = abuseipdb_report(
        ip        => '8.8.8.8',
        ports     => '22',
        direction => 'inout',
        message   => 'sshd: failed login',
        logs      => '',
        trigger   => 'LF_SSHD',
    );

    ok( !defined($ok), 'no report when the confidence check fails' );
}

unlink($counter);

# #
#   AbuseIPDB.t › Inline API key
#   
#   The key is read from ABUSEIPDB_APIKEY in csf.conf; an empty value skips
#   reporting without a crash.
# #

{
    $CONFIG->{ABUSEIPDB_REPORT}           = 1;
    $CONFIG->{ABUSEIPDB_CONFIDENCE_LIMIT} = 25;
    $CONFIG->{ABUSEIPDB_RATE_LIMIT}       = 1000;
    $ConfigServer::AbuseIPDB::COUNTER_FILE = "/tmp/abuseipdb-test-inline.count.$$";

    my ($got_url);
    $GET  = sub { my ($url) = @_; $got_url = $url; return { success => 1, status => 200, content => '{"data":{"abuseConfidenceScore":80}}' }; };
    $POST = sub { return { success => 1, status => 200, content => '{"data":{"abuseConfidenceScore":95}}' }; };
    $ConfigServer::AbuseIPDB::HTTP = Local::FakeHTTP->new();

    $CONFIG->{ABUSEIPDB_APIKEY} = 'inline-secret';
    my $ok = abuseipdb_report(
        ip        => '203.0.113.4',
        ports     => '22',
        direction => 'inout',
        message   => 'sshd: failed login',
        logs      => '',
        trigger   => 'LF_SSHD',
    );
    ok( defined($ok) && $ok == 1, 'report is sent with the inline API key' );
    like( $got_url, qr/ipAddress=203\.0\.113\.4/, 'confidence check URL carries the IP' );

    $CONFIG->{ABUSEIPDB_APIKEY} = '';
    $GET  = sub { die "should not check when the API key is empty" };
    $POST = sub { die "should not POST when the API key is empty" };
    my $skip = abuseipdb_report(
        ip        => '8.8.8.8',
        ports     => '22',
        direction => 'inout',
        message   => 'sshd: failed login',
        logs      => '',
        trigger   => 'LF_SSHD',
    );
    ok( !defined($skip), 'no report when the API key is empty' );

    unlink($ConfigServer::AbuseIPDB::COUNTER_FILE);
}

done_testing();
