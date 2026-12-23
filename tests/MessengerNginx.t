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
#   @updated            12.23.2026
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
#   MessengerNginx.t › Usage & Notes
#   
#   Tests for the nginx support added to CSF Messenger:
#       - nginx_ssl_domains() SNI discovery helper (fixture configs)
#       - nginx template structure (src/nginx.{main,http,https}.txt)
#       - installer template lists (all seven install*.sh scripts)
#       - source-level regression guards for the nginx code paths
#   
#   INSTALL:
#       Save this file in the git repo:
#           ./tests/MessengerNginx.t
#   
#   USAGE:
#       Linux       sudo env CSF_SOURCE=source prove --color -v tests/MessengerNginx.t
#                   sudo env CSF_SOURCE=installed prove --color -v tests/MessengerNginx.t
#   
#       Windows     CMD: set "CSF_SOURCE=source" && prove --color -v tests/MessengerNginx.t
#                   PS: $env:CSF_SOURCE = "source"; prove --color -v tests/MessengerNginx.t
#   
#   NOTES:
#       The nginx_ssl_domains() sub is extracted from Messenger.pm and eval'd
#       here so it can be tested without loading the full module (which would
#       pull in ConfigServer::Config and require /etc/csf/csf.conf).
# #

# #
#   Declare › Package
# #

package main;

# #
#   Declare › Use
# #

use strict;
use warnings;
use utf8;

use FindBin ( );
use lib "$FindBin::Bin/..";

use Test::More;
use Cwd;
use File::Temp;
use File::Path;
use File::Copy;

# The extracted helper calls bare copy(); make it resolvable in this package.
*main::copy = \&File::Copy::copy;

# #
#   Declare › Constants
#   
#   TESTS_DEBUG_LEVEL
#       Enables detailed STDERR outputs for tests.
#   
#   RUNTIME_ENV
#       Env var used to select which CSF files are tested:
#           source, src, local      Test files from the repo ./src dir
#           installed, install      Test files from /usr/local/csf/lib
#   
#   RUNTIME_MODULE
#       Module path used for file Perl loaded from %INC.
#   
#   RUNTIME_PACKAGE
#       Perl package name used for fully qualified subroutine name.
#   
#   RUNTIME_TEST
#       Perl file to run tests.
# #

use constant
{
    TESTS_DEBUG_LEVEL   => 0,
    RUNTIME_ENV         => "CSF_SOURCE",
    RUNTIME_MODULE      => "ConfigServer/Messenger.pm",
    RUNTIME_PACKAGE     => "ConfigServer::Messenger",
    RUNTIME_TEST        => "MessengerNginx.t"
};

BEGIN
{
    $ENV{DEBUG} = TESTS_DEBUG_LEVEL
        if !$ENV{CSF_TEST_CHILD};
}

# #
#   MessengerNginx.t › Modules › Resolve Runtime
#   
#   Select the source tree to test against (repo ./src or installed
#   /usr/local/csf/lib).
# #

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
    die "Invalid " . RUNTIME_ENV() . " runtime [ $runtime ]\n";
}

$ENV{ +RUNTIME_ENV() } = $runtime;

my $module_dir = $runtime eq "installed"
    ? "/usr/local/csf/lib"
    : "$FindBin::Bin/../src";

die "ConfigServer module directory does not exist [ $module_dir ]\n"
    if !-d "$module_dir/ConfigServer";

unshift @INC, $module_dir;

# #
#   MessengerNginx.t › Core › Load Messenger Source
#   
#   Read the Messenger.pm source and extract the nginx_ssl_domains() sub so
#   it can be tested without loading the full module.
# #

my $messenger_src = do
{
    open( my $fh, '<', "$module_dir/ConfigServer/Messenger.pm" )
        or BAIL_OUT( "Cannot open $module_dir/ConfigServer/Messenger.pm: $!" );
    local $/;
    <$fh>;
};

$messenger_src =~ s/\r\n?/\n/g;

my ( $sub_src ) = $messenger_src =~ /^(sub nginx_ssl_domains\b.*?^\})/ms;

ok( defined( $sub_src ), RUNTIME_MODULE() . " contains sub nginx_ssl_domains()" )
    or BAIL_OUT( "sub nginx_ssl_domains( ) not found in $module_dir/ConfigServer/Messenger.pm" );

# #
#   MessengerNginx.t › Core › Stub ConfigServer::Slurp
#   
#   The helper reads config files through ConfigServer::Slurp::slurp(), which
#   returns a list of lines. Stub it so the extracted sub can run standalone.
# #

{
    no warnings "redefine";

    sub ConfigServer::Slurp::slurp
    {
        my ( $file ) = @_;

        open( my $fh, '<', $file ) or return ();
        local $/;
        my $text = <$fh>;
        close( $fh );

        return split( /\n/, $text );
    }
}

eval $sub_src;

# #
#   MessengerNginx.t › Fixtures
#   
#   Build a temporary nginx configuration tree plus certificate/key/ca files
#   covering the cases the SNI discovery helper must handle.
# #

my $tmpdir = File::Temp::tempdir( CLEANUP => 1 );
my $sites  = "$tmpdir/sites-enabled";
my $certs  = "$tmpdir/certs";
my $keys   = "$tmpdir/keys";
my $cas    = "$tmpdir/ca";
my $ssldir = "$tmpdir/ssl";

File::Path::make_path( $sites, $certs, $keys, $cas );

sub _write_file
{
    my ( $path, $content ) = @_;

    open( my $fh, '>', $path ) or die "Cannot write $path: $!";
    print $fh $content;
    close( $fh );

    return;
}

_write_file( "$certs/example.com.crt",          "CERT-EXAMPLE-COM\n" );
_write_file( "$keys/example.com.key",           "KEY-EXAMPLE-COM\n" );
_write_file( "$cas/example.com.ca",             "CA-EXAMPLE-COM\n" );

_write_file( "$certs/dup.example.com.first.crt","DUP-FIRST\n" );
_write_file( "$keys/dup.example.com.first.key", "DUP-FIRST-KEY\n" );
_write_file( "$certs/dup.example.com.second.crt","DUP-SECOND\n" );
_write_file( "$keys/dup.example.com.second.key","DUP-SECOND-KEY\n" );

_write_file( "$certs/nocert.example.net.crt",   "NOCERT\n" );
_write_file( "$certs/certonly.example.org.crt", "CERTONLY\n" );
_write_file( "$certs/wildcard.example.org.crt", "WILDCARD\n" );
_write_file( "$keys/wildcard.example.org.key",  "WILDCARD-KEY\n" );
_write_file( "$certs/underscore.example.com.crt","UNDERSCORE\n" );
_write_file( "$keys/underscore.example.com.key","UNDERSCORE-KEY\n" );

_write_file(
    "$sites/example.com.conf",
    <<"CONF"
server {
    listen 443 ssl;
    server_name example.com www.example.com;

    ssl_certificate $certs/example.com.crt;
    ssl_certificate_key $keys/example.com.key;
    ssl_certificate_ca $cas/example.com.ca;

    location / {
        try_files \$uri \$uri/ =404;
    }
}
CONF
);

_write_file(
    "$sites/dup.example.com.conf",
    <<"CONF"
server {
    listen 443 ssl;
    server_name dup.example.com;

    ssl_certificate $certs/dup.example.com.first.crt;
    ssl_certificate_key $keys/dup.example.com.first.key;
}

server {
    listen 443 ssl;
    server_name dup.example.com;

    ssl_certificate $certs/dup.example.com.second.crt;
    ssl_certificate_key $keys/dup.example.com.second.key;
}
CONF
);

_write_file(
    "$sites/nocert.example.net.conf",
    <<"CONF"
server {
    listen 443 ssl;
    server_name nocert.example.net;
}
CONF
);

_write_file(
    "$sites/certonly.example.org.conf",
    <<"CONF"
server {
    listen 443 ssl;
    server_name certonly.example.org;

    ssl_certificate $certs/certonly.example.org.crt;
}
CONF
);

_write_file(
    "$sites/wildcard.example.org.conf",
    <<"CONF"
server {
    listen 443 ssl;
    server_name *.example.org;

    ssl_certificate $certs/wildcard.example.org.crt;
    ssl_certificate_key $keys/wildcard.example.org.key;
}
CONF
);

_write_file(
    "$sites/underscore.example.com.conf",
    <<"CONF"
server {
    listen 443 ssl;
    server_name _;

    ssl_certificate $certs/underscore.example.com.crt;
    ssl_certificate_key $keys/underscore.example.com.key;
}
CONF
);

_write_file(
    "$sites/commented.conf",
    <<"CONF"
# server {
#     listen 443 ssl;
#     server_name commented.example.com;
#
#     ssl_certificate $certs/example.com.crt;
#     ssl_certificate_key $keys/example.com.key;
# }
CONF
);

# #
#   MessengerNginx.t › Tests › nginx_ssl_domains() Discovery
#   
#   The helper must discover every usable server block, copy its certificate,
#   key and CA bundle into the ssldir, skip wildcard/underscore/nameless
#   blocks and de-duplicate repeated hosts.
# #

my ( $domains, $domain_keys ) = &nginx_ssl_domains( "$sites/*.conf", $ssldir );

ok( ref( $domains ) eq 'HASH',       "nginx_ssl_domains() returns a hashref in list context" );
ok( ref( $domain_keys ) eq 'ARRAY',  "nginx_ssl_domains() returns an arrayref of keys in list context" );

is_deeply(
    [ sort keys %$domains ],
    [ sort qw( example.com dup.example.com ) ],
    "discovered exactly the usable server blocks"
);

is( $domains->{'example.com'}{cert},    "$ssldir/certs/example.com.crt",    "example.com certificate path" );
is( $domains->{'example.com'}{key},     "$ssldir/keys/example.com.key",     "example.com key path" );
is( $domains->{'example.com'}{ca},      "$ssldir/ca/example.com.ca",        "example.com CA bundle path" );
is( $domains->{'example.com'}{aliases}, "www.example.com",                  "example.com aliases" );

is( $domains->{'dup.example.com'}{cert}, "$ssldir/certs/dup.example.com.crt", "duplicate host keeps first-seen certificate (renamed to <host>)" );
is( $domains->{'dup.example.com'}{key},  "$ssldir/keys/dup.example.com.key",  "duplicate host keeps first-seen key (renamed to <host>)" );

my @skipped = grep { !defined( $domains->{$_} ) } qw( wildcard.example.org underscore.example.com nocert.example.net certonly.example.org commented.example.com );
is_deeply( [ sort @skipped ], [ sort qw( wildcard.example.org underscore.example.com nocert.example.net certonly.example.org commented.example.com ) ],
    "wildcard, underscore, nameless, cert-only and commented-out blocks are skipped" );

ok( -f "$ssldir/certs/example.com.crt", "certificate copied into ssldir/certs" );
ok( -f "$ssldir/keys/example.com.key",  "key copied into ssldir/keys" );
ok( -f "$ssldir/ca/example.com.ca",     "CA bundle copied into ssldir/ca" );

{
    local $/;
    open( my $fh, '<', "$ssldir/certs/example.com.crt" ) or die "Cannot read copied cert: $!";
    my $content = <$fh>;
    close( $fh );

    is( $content, "CERT-EXAMPLE-COM\n", "copied certificate content matches source" );
}

ok( !-e "$ssldir/certs/wildcard.example.org.crt", "skipped wildcard block was not copied" );
ok( !-e "$ssldir/certs/nocert.example.net.crt",   "nameless block without key was not copied" );

# #
#   MessengerNginx.t › Tests › nginx_ssl_domains() Scalar Context
#   
#   Scalar context returns the hashref itself (not a list).
# #

my $scalar = &nginx_ssl_domains( "$sites/*.conf", "$tmpdir/ssl2" );

ok( ref( $scalar ) eq 'HASH', "nginx_ssl_domains() returns a hashref in scalar context" );
is_deeply( [ sort keys %$scalar ], [ sort qw( example.com dup.example.com ) ], "scalar context discovers the same domains" );

# #
#   MessengerNginx.t › Tests › nginx_ssl_domains() Empty Glob
#   
#   An empty glob yields an empty result instead of dying.
# #

my ( $empty_domains, $empty_keys ) = &nginx_ssl_domains( "$tmpdir/nonexistent/*.conf", "$tmpdir/ssl3" );

ok( ref( $empty_domains ) eq 'HASH', "empty glob returns a hashref" );
is( scalar( keys %$empty_domains ), 0, "empty glob yields no domains" );
is( scalar( @$empty_keys ),          0, "empty glob yields no keys" );

# #
#   MessengerNginx.t › Source › nginx Code Paths
#   
#   Regression guards so the nginx support cannot be silently removed from
#   Messenger.pm.
# #

like( $messenger_src, qr{sub nginx_ssl_domains\b}, "Messenger.pm defines nginx_ssl_domains()" );
like( $messenger_src, qr{\$webserver eq "nginx"}, "messengerv3() dispatches on MESSENGERV3WEBSERVER=nginx" );
ok( index( $messenger_src, 'listen\s+\[\:\]/i and !$config{IPV6}' ) >= 0, "IPv6 listen lines are skipped when IPV6 is disabled" );
like( $messenger_src, qr{/run/php-fpm/csf-messenger\.sock}, "dedicated php-fpm socket path is present" );
like( $messenger_src, qr{include /var/lib/csf/csf\.conf;}, "nginx include append uses lowercase include" );
like( $messenger_src, qr{\^Syntax OK/i}, "nginx -t check accepts Syntax OK" );
like( $messenger_src, qr{test is successful/i}, "nginx -t check accepts test is successful" );
like( $messenger_src, qr{MESSENGERV1WEBSERVER}, "V1 web server option is referenced" );

# #
#   MessengerNginx.t › Templates › Structure
#   
#   The shipped nginx templates must keep their placeholders and markers.
# #

my $tpl_dir = "$module_dir";

ok( -f "$tpl_dir/nginx.main.txt",  "src/nginx.main.txt exists" );
ok( -f "$tpl_dir/nginx.http.txt",  "src/nginx.http.txt exists" );
ok( -f "$tpl_dir/nginx.https.txt", "src/nginx.https.txt exists" );

{
    open( my $fh, '<', "$tpl_dir/nginx.main.txt" ) or BAIL_OUT( "Cannot read nginx.main.txt: $!" );
    my @lines = <$fh>;
    close( $fh );

    my @code = grep { $_ !~ /^\s*(?:#|$)/ } @lines;
    ok( !@code, "nginx.main.txt contains only comments (no listen/server directives)" );
}

{
    open( my $fh, '<', "$tpl_dir/nginx.http.txt" ) or BAIL_OUT( "Cannot read nginx.http.txt: $!" );
    local $/;
    my $text = <$fh>;
    close( $fh );

    like( $text, qr/listen \[PORT\];/,            "http template listens on [PORT]" );
    like( $text, qr/listen \[::\]:\[PORT\];/,     "http template listens on IPv6 [::]:[PORT]" );
    like( $text, qr/server_name \[SERVERNAME\];/, "http template sets server_name" );
    like( $text, qr/root \[DOCUMENTROOT\];/,      "http template sets root" );
    like( $text, qr/\[PHPHANDLER\]/,              "http template has PHP handler placeholder" );
    like( $text, qr/try_files \$uri \$uri\/ \/index\.php\?\$query_string;/, "http template falls back to index.php for unknown paths" );
    unlike( $text, qr/CSF Messenger/,             "http template carries no marker block" );
}

{
    open( my $fh, '<', "$tpl_dir/nginx.https.txt" ) or BAIL_OUT( "Cannot read nginx.https.txt: $!" );
    local $/;
    my $text = <$fh>;
    close( $fh );

    like( $text, qr/# >>> CSF Messenger >>>/,     "https template opens with marker" );
    like( $text, qr/# <<< CSF Messenger <<</,     "https template closes with marker" );
    like( $text, qr/listen \[SSLPORT\] ssl;/,    "https template listens on [SSLPORT] ssl" );
    like( $text, qr/listen \[::\]:\[SSLPORT\] ssl;/, "https template listens on IPv6" );
    like( $text, qr/server_name \[SERVERNAME\] \[SERVERALIAS\];/, "https template sets server_name + alias" );
    like( $text, qr/\[SSLCERTIFICATEFILE\]/,     "https template has certificate placeholder" );
    like( $text, qr/\[SSLCERTIFICATEKEYFILE\]/,  "https template has key placeholder" );
    unlike( $text, qr/ssl_certificate_ca/,      "nginx has no ssl_certificate_ca directive (chain must live in the cert)" );
    like( $text, qr/\[PHPHANDLER\]/,             "https template has PHP handler placeholder" );
    like( $text, qr/fastcgi_param SCRIPT_FILENAME \$document_root\$fastcgi_script_name;/, "https template sets SCRIPT_FILENAME" );
    like( $text, qr/try_files \$uri \$uri\/ \/index\.php\?\$query_string;/, "https template falls back to index.php for unknown paths" );
}

# #
#   MessengerNginx.t › Installers › Template Lists
#   
#   Every installer script must copy the three nginx templates into
#   /usr/local/csf/tpl/.
# #

for my $script ( qw( cpanel cwp cyberpanel directadmin generic interworx vesta ) )
{
    my $path = "$FindBin::Bin/../src/install.$script.sh";

    ok( -f $path, "install.$script.sh exists" );

    next unless -f $path;

    open( my $fh, '<', $path ) or next;
    local $/;
    my $text = <$fh>;
    close( $fh );

    like( $text, qr/nginx\.main\.txt/,   "install.$script.sh copies nginx.main.txt" );
    like( $text, qr/nginx\.http\.txt/,   "install.$script.sh copies nginx.http.txt" );
    like( $text, qr/nginx\.https\.txt/,  "install.$script.sh copies nginx.https.txt" );
}

# #
#   MessengerNginx.t › Core › Summary (Output)
# #

my $tests_i = Test::More->builder->current_test;

note(
    "Test Summary\n" .
    "   Tests Run:                    $tests_i\n" .
    "   Platform:                     $^O\n" .
    "   Process ID:                   $$\n" .
    "   Instance:                     $runtime\n" .
    "   Module File:                  $module_dir/ConfigServer/Messenger.pm\n" .
    "   Perl Package:                 " . RUNTIME_PACKAGE() . "\n" .
    "   Test Source:                  sudo env CSF_SOURCE=source prove --color -v tests/" . RUNTIME_TEST() . "\n" .
    "   Test Installed:               sudo env CSF_SOURCE=installed prove --color -v tests/" . RUNTIME_TEST() . "\n"
);

Test::More::done_testing();
