#!/usr/bin/env perl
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
#   @file               sub_apache_status.t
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
#   Development notes and usage summary on using this module.
#   
#   INSTALL:
#       Save this file in the git repo:
#           ./tests/sub_apache_status.t
#   
#       Run the USAGE commands below from the root of the git repo.
#   
#   
#   USAGE:
#       -   Load module directly:
#           sudo perl -I. ConfigServer/ApacheStatus.pm
#   
#       -   Check module for syntax errors:
#           sudo perl -I. -c ConfigServer/ApacheStatus.pm
#   
#       -   Run test suite:
#           Linux       sudo env CSF_SOURCE=source prove --color -v tests/sub_apache_status.t
#                       sudo env CSF_SOURCE=installed prove --color -v tests/sub_apache_status.t
#   
#           Windows     CMD: set "CSF_SOURCE=source" && prove --color -v tests/sub_apache_status.t
#                       PS: $env:CSF_SOURCE = "source"; prove --color -v tests/sub_apache_status.t
#   
#   
#   SUBS:
#       _apache_status_whm_getkey( )
#       _apache_status_geturl( )
#   
#   
#   NOTES:
#       Subs needed for these tests are within lfd.pl, which is a script, not a
#       module. This test copies both the required subs and loads them within
#       this file. Key file path inside the copied subs are swapped for 
#       $WHM_KEY_FILE, so that tests can point it at a tmp file.
# #

# #
#   Declare › Package
# #

package main;

# #
#   Declare › Use
# #

# no strict 'vars';
use strict;
use warnings;
use utf8;
use Fcntl qw( :DEFAULT :flock );

# #
#   Declare › Constants
#   
#   TESTS_DEBUG_LEVEL
#       Enables detailed STDERR outputs for tests.
#       DEBUG constant accepts value from 0 to 5:
#           0       Normal logs
#           1       Normal debug logs
#           2       Verbose debug logs
#           3       Trace debug logs
#           4       Prolix debug logs
#           5       Specialized logs
#   
#   RUNTIME_ENV
#       Env var used to select which CSF files are tested:
#           source, src, local      Test files from the repo ./src dir
#           installed, install      Test installed files ( RUNTIME_INSTALLED )
#   
#   RUNTIME_FILE_ENV
#       (Optional) Env var that forces a specific file path to test.
#       Empty str when not used.
#           Eg: sudo env CSF_LFD=/path/to/lfd prove --color -v tests/sub_apache_status.t
#   
#   RUNTIME_MODULE
#       File being tested; path relative to the repo ./src dir.
#           Eg: ConfigServer/Colors.pm
#               lfd.pl
#   
#   RUNTIME_INSTALLED
#       Path of the file being tested on an installed server.
#           Eg: /usr/local/csf/lib/ConfigServer/Colors.pm
#               /usr/sbin/lfd
#   
#   RUNTIME_PACKAGE
#       Perl package name used for fully qualified subroutine name.
#   
#   RUNTIME_TEST
#       Perl file to run tests.
#   
#   RUNTIME_CPANEL_KEY_FILE
#       Real cpanel key file path.
#   
#   PT_APACHESTATUS
#       Default PT_APACHESTATUS value in /etc/csf/csf.conf
# #

use constant
{
    TESTS_DEBUG_LEVEL         => 0,
    RUNTIME_ENV               => "CSF_SOURCE",
    RUNTIME_FILE_ENV          => "CSF_LFD",
    RUNTIME_MODULE            => "lfd.pl",
    RUNTIME_INSTALLED         => "/usr/sbin/lfd",
    RUNTIME_PACKAGE           => "main",
    RUNTIME_TEST              => "sub_apache_status.t",
    RUNTIME_APACHE_HOST       => "http://127.0.0.1",
    RUNTIME_APACHE_PARAM_AUTO => "auto",
    RUNTIME_APACHE_KEY_TEST   => "csftestkeypp93dd83xsk2dy",
    RUNTIME_CPANEL_KEY_FILE   => "/var/cpanel/whm_server_status_key",
    RUNTIME_PANEL_DEFAULT     => "cpanel",
    PT_APACHESTATUS           => "http://127.0.0.1/whm-server-status",
};

BEGIN
{
    $ENV{DEBUG} = TESTS_DEBUG_LEVEL
        if !$ENV{CSF_TEST_CHILD};
}

# #
#   ApacheStatus › Modules › List
#   
#   Add project root to the front of Perl's module search path before
#   loading the CSF module.
#   
#   This makes sure tests use local copies of the modules instead of
#   matching the modules installed in /usr/local/csf/lib
# #

use FindBin ( );
# use lib "$FindBin::Bin/../src";
use lib "$FindBin::Bin/..";

use constant TEST_MODULES => qw(
    Cwd
    File::Temp
    ConfigServer::URLGet
);

BEGIN
{
    my $runtime = defined( $ENV{ +RUNTIME_ENV() } ) ? $ENV{ +RUNTIME_ENV() } : "source";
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

    # #
    #   CSF modules add /usr/local/csf/lib to the front of the search
    #   path. Skip that when testing the repo, or the installed modules
    #   are tested instead.
    # #

    if ( $runtime eq "source" )
    {
        require lib;
        my $lib_import = \&lib::import;

        no warnings 'redefine';
        *lib::import = sub
        {
            my ( $class, @dirs ) = @_;
            $lib_import->( $class, grep { $_ ne '/usr/local/csf/lib' } @dirs );
        };
    }
}

# #
#   ApacheStatus › Modules › Load
#   
#   Load and verify all required Perl modules.
#   Abort testing if any required module cannot be loaded.
# #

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

    my @mod_errs;
    for my $mod ( TEST_MODULES )
    {
        my $mod_file    = $mod;
        $mod_file       =~ s{::}{/}g;
        $mod_file       .= '.pm';

        my $mod_ok = eval
        {
            require $mod_file;
            1;
        };
        my $mod_err = $@;

        if ( $mod_ok )
        {
            pass( "$mod module is available" );
        }
        else
        {
            fail( "$mod module is missing" );
        }

        push @mod_errs, "$mod: $mod_err"
            if !$mod_ok;
    }

    BAIL_OUT( "Required Perl modules for these tests are unavailable:\n" . join( '', @mod_errs ) )
        if @mod_errs;
}

# #
#   ApacheStatus › Core › Manually Load Modules
#   
#   These are commented out because I opted to change the loading
#   order below, and load local copies first.
# #

# use ConfigServer::Logger ( );
# use ConfigServer::Config;

# #
#   ApacheStatus › Core › Colors
#   
#   Colors for the output. Same names / values as the table in
#   ConfigServer::Colors; kept here so that the output does not depend
#   on the file being tested.
#   
#   @ref        https://gist.github.com/fnky/458719343aabd01cfb17a3a4f7296797
# #

my %C =
(
    end             => "\e[0m",
    bold            => "\e[1m",
    dim             => "\e[2m",
    uline           => "\e[4m",
    blink           => "\e[5m",
    white           => "\e[38;5;255m",
    greyl           => "\e[38;5;251m",
    greym           => "\e[38;5;245m",
    greyd           => "\e[38;5;242m",
    redl            => "\e[38;5;210m",
    redm            => "\e[38;5;203m",
    redd            => "\e[38;5;196m",
    purplel         => "\e[38;5;177m",
    purplem         => "\e[38;5;201m",
    purpled         => "\e[38;5;90m",
    bluel           => "\e[38;5;39m",
    bluem           => "\e[38;5;33m",
    blued           => "\e[38;5;25m",
    fuchsial        => "\e[38;5;211m",
    fuchsiam        => "\e[38;5;205m",
    fuchsiad        => "\e[38;5;197m",
    orangel         => "\e[38;5;214m",
    orangem         => "\e[38;5;208m",
    oranged         => "\e[38;5;166m",
    yellowl         => "\e[38;5;226m",
    yellowm         => "\e[38;5;220m",
    yellowd         => "\e[38;5;214m",
    greenl          => "\e[38;5;47m",
    greenm          => "\e[38;5;78m",
    greend          => "\e[38;5;71m",
    navy            => "\e[38;5;62m",
    olive           => "\e[38;5;144m",
    peach           => "\e[38;5;204m",
    cyan            => "\e[38;5;6m",
    bgEnd           => "\e[49m",
    fgEnd           => "\e[39m",
    bgVerbose       => "\e[1;38;5;15;48;5;125m",    # white on purple
    bgDebug         => "\e[1;38;5;15;48;5;237m",    # white on dark grey
    bgInfo          => "\e[1;38;5;15;48;5;27m",     # white on blue
    bgOk            => "\e[1;38;5;15;48;5;64m",     # white on green
    bgWarn          => "\e[1;38;5;16;48;5;214m",    # black on orange/yellow
    bgDanger        => "\e[1;38;5;15;48;5;202m",    # white on orange-red
    bgError         => "\e[1;38;5;15;48;5;160m",    # white on red
    bgBlueDark      => "\e[1;38;5;15;48;5;25m",     # white on dark blue
    bgYellowDark    => "\e[1;38;5;15;48;5;172m",    # white on dark yellow/orange
);

# #
#   ApacheStatus › Core › Colors › On / Off
#   
#   Colored output is turned off when:
#       -   Env var NO_COLOR set
#       -   Output sent to a file or another cmd. No check when ran
#           by 'prove', since prove always captures output.
#       -   Old Windows terminal that can't show any colors
# #

our @WIN_CONSOLE;       # keep; if removed, perl closes the output

# #
#   ApacheStatus › Core › Colors › Windows
#   
#   Older Win terminals (cmd prompt) print color codes as text, until
#   color support is enabled.
#   
#   Also try STDERR, since 'prove' captures STDOUT.
#   
#   @return                     bool        If terminal can show colors
#                                               1               Can show colors
#                                               0               Can not show colors
# #

sub _win_ansi
{
    return 1
        if $ENV{WT_SESSION}
        or $ENV{ANSICON}
        or ( defined( $ENV{ConEmuANSI} ) and $ENV{ConEmuANSI} eq 'ON' )
        or ( defined( $ENV{TERM_PROGRAM} ) and $ENV{TERM_PROGRAM} eq 'vscode' );

    my $enabled = eval
    {
        require Win32::Console;

        for my $id ( Win32::Console::STD_OUTPUT_HANDLE( ), Win32::Console::STD_ERROR_HANDLE( ) )
        {
            my $console = Win32::Console->new( $id );
            next
                if !$console;

            push( @WIN_CONSOLE, $console );

            my $mode    = $console->Mode( );
            next
                if !$mode;

            # #
            #   0x0004 = ENABLE_VIRTUAL_TERMINAL_PROCESSING
            # #

            $console->Mode( $mode | 0x0004 );
            $mode       = $console->Mode( );

            return 1
                if $mode and $mode & 0x0004;
        }

        return 0;
    };

    return $enabled ? 1 : 0;
}

if (
    ( defined( $ENV{NO_COLOR} ) and $ENV{NO_COLOR} ne '' )
    or ( !$ENV{HARNESS_ACTIVE} and !-t STDOUT )
    or ( $^O eq 'MSWin32' and !_win_ansi( ) )
)
{
    $C{$_} = '' for keys( %C );
}

# #
#   ApacheStatus › Core › Stubs
#   
#   Globals and subs that copied lfd subs expect to exist.
#   
#   @vars       $codename           Panel name; lfd sets it at startup
#               $WHM_KEY_FILE       Key file path used by the copied sub
#               @LOGS               Messages to send to logfile( )
# #

my $apache_param_auto   = RUNTIME_APACHE_PARAM_AUTO;
our $WHM_KEY_FILE       = RUNTIME_CPANEL_KEY_FILE;
our $codename           = RUNTIME_PANEL_DEFAULT;
our @LOGS;

{
    no warnings "redefine";

    sub logfile
    {
        push @LOGS, $_[ -1 ];
        return;
    }

    sub ConfigServer::Logger::logfile
    {
        push @LOGS, $_[ -1 ];
        return;
    }
}

# #
#   ApacheStatus › Helpers › Field › Note
#   
#   Formats the text that will show details about each test being ran.
#   Adds indentations relative to main test job.
#   
#   @usage      note( _field_note( 'Input', "$uuid_v4_input" ) );
#               note( _field_note( 'Result', "$uuid_v4_res" ) . " \n\n" );
#   
#   @eg         ok 124 - [Secrets] UUID4 tokens are redacted
#                   Input:    550e8400-e29b-41d4-a716-446655440000
#                   Result:   [REDACTED] 
#   
#   @params     name            scalar      Field name
#               value           scalar      Field value
#   @return                     str         Formatted note field
# #

sub _field_note
{
    my ( $name, $value ) = @_;

    $value      = defined( $value ) ? "$value" : 'undef';
    $value      =~ s/\r\n?/\n/g;
    $value      =~ s/\n\z//;

    my $prefix  = sprintf( '         %-12s', "$name:" );
    my $indent  = ' ' x length( $prefix );

    $value      =~ s/\n/\n$indent/g;

    return $prefix . $value;
}

# #
#   ApacheStatus › Helpers › Field › Parse Value
#   
#   Return parsed field as text for test notes.
#   
#   Return "undef" if result is NOT a hash or the field is undef.
#   
#   Eg:         my $parsed = {
#                   addr_zone_cidr  => '192.0.2.0/24',
#                   family          => 'ipv4',
#               };
#   
#               my $complete = _field_parse( $parsed, 'addr_zone_cidr' );
#               my $family   = _field_parse( $parsed, 'family' );
#   
#               # $complete has "192.0.2.0/24"
#               # $family has "ipv4"
#   
#   @params     parsed          hashref     Parsed result
#               field           str         Field name
#   @return     value           str         Field value or "undef"
# #

sub _field_parse
{
    my ( $parsed, $field ) = @_;

    return 'undef'
        if ref( $parsed ) ne 'HASH' or !defined( $parsed->{$field} );

    return "$parsed->{$field}";
}

# #
#   ApacheStatus › Helpers › Field › Show Value
#   
#   Show value in test notes with quotes, ensures empty strings and
#   whitespace are visible.
#   
#   @usage      _field_show( " 1\r\n" )
#                   >   ' 1\r\n'
#   
#   @params     val             scalar      Value
#   @return                     str         Quoted value, or "undef"
# #

sub _field_show
{
    my ( $val ) = @_;

    return 'undef'
        if !defined( $val );

    ( my $out = $val ) =~ s/\\/\\\\/g;
    $out =~ s/\t/\\t/g;
    $out =~ s/\r/\\r/g;
    $out =~ s/\n/\\n/g;

    return "'$out'";
}

# #
#   ApacheStatus › Helpers › Show Text
#   
#   Show text in test notes with quotes. Chars that can't be printed,
#   and chars outside English, are shown as their code.
#   
#   @usage      _text_show( "a\x{1F600}" )
#                   >   'a\x{1F600}'
#   
#   @params     val             scalar      Text
#   @return                     str         Quoted text, or "undef"
# #

sub _text_show
{
    my ( $val ) = @_;

    return 'undef'
        if !defined( $val );

    $val        = substr( $val, 0, 60 ) . '...'
        if length( $val ) > 60;

    ( my $out = $val ) =~ s/([^\x20-\x7E])/sprintf( '\\x{%02X}', ord( $1 ) )/ge;

    return "'$out'";
}

# #
#   ApacheStatus › Helpers › Show Escapes
#   
#   Make escape codes show up in test notes, so that a note does not
#   change the color of the terminal.
#   
#   @usage      _esc_show( "\e[38;5;39m" )
#                   >   \e[38;5;39m
#   
#   @params     val             scalar      Text with esc codes
#   @return                     str         Text with esc shown as '\e'
# #

sub _esc_show
{
    my ( $val ) = @_;

    return 'undef'
        if !defined( $val );

    return "''"
        if $val eq '';

    ( my $out = $val ) =~ s/\e/\\e/g;

    return $out;
}

# #
#   ApacheStatus › Helpers › Run Sub
#   
#   Run callback; get results, err, and warning.
#   
#   @params     cb              coderef     Test callback
#   @return     res             scalar      Callback result
#               err             str         Exception text
#               warn            str         Warning text
# #

sub _runsub
{
    my ( $cb ) = @_;

    my $res;
    my $err = '';
    my $warn = '';

    {
        local $@;
        local $SIG{__WARN__} = sub
        {
            $warn .= $_[0];
        };

        $res = eval
        {
            $cb->( );
        };

        $err = $@;
    }

    return ( $res, $err, $warn );
}

# #
#   ApacheStatus › Helpers › Write Key
#   
#   Write temp key file, point $WHM_KEY_FILE at it.
#   Pass undef to delete file.
#   
#   @params     content         scalar      File content or undef
# #

my $tmpdir = File::Temp::tempdir( CLEANUP => 1 );

sub _write_key_secret
{
    my ( $content ) = @_;

    $WHM_KEY_FILE = "$tmpdir/whm_server_status_key";
    unlink $WHM_KEY_FILE;

    return
        if !defined( $content );

    open( my $fh, '>', $WHM_KEY_FILE ) or die "Cannot write $WHM_KEY_FILE: $!";
    print $fh $content;
    close( $fh );

    return;
}

# #
#   ApacheStatus › Helpers › Status URL
#   
#   Run _apache_status_geturl(), print notes, check that it didn't
#   die / warn.
#   
#   @params     input           str         URL passed to sub
#   @return     url             str         Real url
#               url_log         str         Log url
# #

sub _status_url
{
    my ( $input ) = @_;

    @LOGS = ( );

    my ( $res, $err, $warn )    = _runsub( sub { [ _apache_status_geturl( $input ) ] } );
    my ( $url, $url_log )       = ref( $res ) eq 'ARRAY' ? @$res : ( );

    note(
        _field_note( 'Codename', $codename ) . "\n" .
        _field_note( 'Input', $input ) . "\n" .
        _field_note( 'URL', $url ) . "\n" .
        _field_note( 'Log URL', $url_log ) . "\n" .
        ( @LOGS ? _field_note( 'Logfile', join( "\n", @LOGS ) ) . "\n" : '' ) .
        ( $err  ? _field_note( 'Error', $err ) . "\n" : '' ) .
        ( $warn ? _field_note( 'Warning', $warn ) . "\n" : '' ) .
        " \n\n"
    );

    Test::More::is( $err, '', "_apache_status_geturl( ) did not throw any errors (die) for [ $input ]" );
    Test::More::is( $warn, '', "_apache_status_geturl( ) did not throw any warnings for [ $input ]" );

    return ( $url, $url_log );
}

# #
#   ApacheStatus › Core › Module List
#   
#   Print file being tested, and full list of all CSF modules and paths.
#   
#   File being tested are picked in order:
#       1.  RUNTIME_FILE_ENV        env var path (when set)
#       2.  %INC                    path perl loaded module from
#       3.  RUNTIME_INSTALLED       when testing installed instance
#       4.  ./src/RUNTIME_MODULE    when testing repo source
#   
#   @vars       $path_loaded        /tmp/csf/tests/../src/ConfigServer/ApacheStatus.pm
#               $path_full          /tmp/csf/src/ConfigServer/ApacheStatus.pm
#               $module             ConfigServer/ApacheStatus.pm
# #

print STDERR "\n";
print STDERR "\n";
print STDERR "  ", $C{greyd}, '-' x 140, "\n";

my $runtime             = defined( $ENV{ +RUNTIME_ENV() } ) ? $ENV{ +RUNTIME_ENV() } : "source";
my $module_path_env     = RUNTIME_FILE_ENV() ne '' ? $ENV{ +RUNTIME_FILE_ENV() } : undef;
my $module_path         = ( defined( $module_path_env ) and $module_path_env ne '' )
                            ? $module_path_env
                            : defined( $INC{ +RUNTIME_MODULE() } )
                                ? $INC{ +RUNTIME_MODULE() }
                                : $runtime eq "installed"
                                    ? RUNTIME_INSTALLED()
                                    : "$FindBin::Bin/../src/" . RUNTIME_MODULE();
my $module_path_full    = -e $module_path ? Cwd::abs_path( $module_path ) : undef;

$module_path_full = $module_path
    if !defined( $module_path_full ) and -e $module_path;

$module_path_full = "not found [ $module_path ]"
    if !defined( $module_path_full );

diag(
    "$C{fuchsial} [Runtime] " .
    "$C{yellowm}Running tests on $C{greenl} [ $runtime ] $C{yellowm} instance$C{end}"
);

diag(
    "$C{fuchsial} [Module Path] " .
    "$C{bluem}$module_path_full$C{end}"
);

my @modules_csf = sort grep
{
    /\AConfigServer\//
} keys( %INC );

for my $module ( @modules_csf )
{
    my $path_loaded     = $INC{$module};
    my $path_full       = Cwd::abs_path( $path_loaded );

    $path_full = $path_loaded
        if !defined( $path_full );

    diag(
        "$C{fuchsial} [Module] " .
        "$C{yellowm}$module$C{greyl} => " .
        "$C{bluem}$path_full$C{end}"
    );
}

# #
#   ApacheStatus › Core › Load LFD.pl Subs
#   
#   Copy each needed sub from lfd.pl, swap hard coded keyfile for
#   $WHM_KEY_FILE, then compile here.
# #

Test::More::ok( -r $module_path, "lfd file is readable [ $module_path_full ]" )
    or BAIL_OUT( "Cannot read lfd file [ $module_path ]; set " . RUNTIME_FILE_ENV() . "=/path/to/lfd" );

my $lfd_src = do
{
    open( my $fh, '<', $module_path ) or BAIL_OUT( "Cannot open $module_path: $!" );
    local $/;
    <$fh>;
};

$lfd_src =~ s/\r\n?/\n/g;

for my $sub_name (
    qw(
        _apache_status_whm_getkey
        _apache_status_geturl
    )
)
{
    my ( $sub_src ) = $lfd_src =~ /^(sub \Q$sub_name\E\b.*?^\})/ms;

    Test::More::ok( defined( $sub_src ), RUNTIME_MODULE() . " contains sub $sub_name( )" )
        or BAIL_OUT( "sub $sub_name( ) not found in $module_path" );

    if ( $sub_name eq '_apache_status_whm_getkey' )
    {
        my $count = ( $sub_src =~ s{(['"])\Q${\ RUNTIME_CPANEL_KEY_FILE }\E\1}{\$main::WHM_KEY_FILE}g );
        Test::More::ok( $count, "key file path in $sub_name( ) can be redirected for tests" )
            or BAIL_OUT( "Key file path " . RUNTIME_CPANEL_KEY_FILE . " not found in $sub_name( )" );
    }

    my $sub_ok = eval "$sub_src; 1";
    Test::More::ok( $sub_ok, "sub $sub_name( ) compiles" )
        or BAIL_OUT( "sub $sub_name( ) failed to compile: $@" );
}

# #
#   ApacheStatus › Core › Production Call
#   
#   Check lfd code uses safe url
#       Load Alert      HTML version, gets sent in alert emails
#       Statistics      ?auto 
# #

Test::More::like(
    $lfd_src,
    qr{
        my\s*\(\s*\$url\s*,\s*\$log_url\s*\)\s*=\s*
        _apache_status_geturl\(
            \s*\$config\{PT_APACHESTATUS\}\s*
        \)\s*;
    }x,
    "load alert gets status url from sub _apache_status_geturl( )",
);

Test::More::like(
    $lfd_src,
    qr{
        my\s*\(\s*\$url\s*,\s*\$log_url\s*\)\s*=\s*
        _apache_status_geturl\(
            \s*\$config\{PT_APACHESTATUS\}\s*\.\s*["']\?\Q$apache_param_auto\E["']\s*
        \)\s*;
    }x,
    "statistics get ?$apache_param_auto status url from sub _apache_status_geturl( )",
);

Test::More::like(
    $lfd_src,
    qr{
        my\s*\(\s*\$status\s*,\s*\$apache\s*\)\s*=\s*
        \$urlget->urlget\(\s*\$url\s*\)\s*;
    }x,
    "load alert requests apache status with real url \$url",
);

Test::More::like(
    $lfd_src,
    qr{Unable\s+to\s+retrieve\s+Apache\s+Server\s+Status\s*\[\$log_url\]},
    "load alert error message shows redacted url \$log_url",
);

Test::More::unlike(
    $lfd_src,
    qr{Unable\s+to\s+retrieve\s+Apache\s+Server\s+Status\s*\[\$url\]},
    "load alert error message never shows real url \$url",
);

# #
#   ApacheStatus › Module › API
#   
#   Make sure module has all subs and constants we need for tests
# #

for my $sub_name (
    qw(
        _apache_status_whm_getkey
        _apache_status_geturl
    )
)
{
    my $sub_ref             = main->can( $sub_name );
    my $sub_available       = defined( $sub_ref ) ? 'Yes' : 'No';
    my $sub_ref_type        = ref( $sub_ref ) ne '' ? ref( $sub_ref ) : 'None';

    ok( $sub_ref, RUNTIME_PACKAGE() . " provides $sub_name()" );

    note(
        _field_note( 'Package', RUNTIME_PACKAGE() ) . "\n" .
        _field_note( 'Sub', "$sub_name( )" ) . "\n" .
        _field_note(
            'Available',
            "Expect:    Yes\nActual:    $sub_available",
        ) . "\n" .
        _field_note(
            'Reference',
            "Expect:    CODE\nActual:    $sub_ref_type",
        ) . "\n" .
        " \n\n"
    );
}

for my $constant_name (
    qw(

    )
)
{
    my $const_ref           = main->can( $constant_name );
    my $const_available     = defined( $const_ref ) ? 'Yes' : 'No';
    my $const_ref_type      = ref( $const_ref ) ne '' ? ref( $const_ref ) : 'None';

    ok( $const_ref, RUNTIME_PACKAGE() . " provides $constant_name" );

    note(
        _field_note( 'Package', RUNTIME_PACKAGE() ) . "\n" .
        _field_note( 'Constant', $constant_name ) . "\n" .
        _field_note(
            'Available',
            "Expect:    Yes\nActual:    $const_available",
        ) . "\n" .
        _field_note(
            'Reference',
            "Expect:    CODE\nActual:    $const_ref_type",
        ) . "\n" .
        " \n\n"
    );
}

# #
#   ApacheStatus › Tests › Valid Key
#   
#   Path '/whm-server-status replaced' by /<key>; redact key
# #

my $key_valid = RUNTIME_APACHE_KEY_TEST;
_write_key_secret( "$key_valid\n" );
$codename = RUNTIME_PANEL_DEFAULT;

Test::More::is( _apache_status_whm_getkey( ), $key_valid, "key is read from the key file, trailing newlines removed" );

my ( $url, $url_log ) = _status_url( PT_APACHESTATUS );
Test::More::is( $url, RUNTIME_APACHE_HOST . "/$key_valid", "/whm-server-status is replaced by the key in the request url" );
Test::More::is( $url_log, RUNTIME_APACHE_HOST . "/REDACTED", "log url shows /REDACTED in place of the key" );
Test::More::unlike( $url_log, qr/\Q$key_valid\E/, "key does not appear anywhere in the log url" );

# #
#   ApacheStatus › Tests › Query String
#   
#   ?auto       plaintext output
#               kept after key
#               used by lfd stats
# #

( $url, $url_log ) = _status_url( PT_APACHESTATUS . "?$apache_param_auto" );
Test::More::is( $url, RUNTIME_APACHE_HOST . "/$key_valid?$apache_param_auto", "?$apache_param_auto url uses the key as its path and keeps ?$apache_param_auto" );
Test::More::is( $url_log, RUNTIME_APACHE_HOST . "/REDACTED?$apache_param_auto", "?$apache_param_auto log url shows /REDACTED in the place of the key and keeps ?$apache_param_auto" );
Test::More::unlike( $url_log, qr/\Q$key_valid\E/, "key does not appear anywhere in the ?$apache_param_auto log url" );

# #
#   ApacheStatus - Tests - Trailing Slash
#   
#   Slash after '/whm-server-status' should be kept after path replaced.
# #

( $url, $url_log ) = _status_url( PT_APACHESTATUS . "/" );
Test::More::is( $url, RUNTIME_APACHE_HOST . "/$key_valid/", "trailing slash is kept after the key" );
Test::More::is( $url_log, RUNTIME_APACHE_HOST . "/REDACTED/",   "log url keeps the trailing slash" );

# #
#   ApacheStatus - Tests - Existing Key URL
#   
#   Custom url already with the current key is still redacted before
#   being used in errors or a log msg.
# #

( $url, $url_log ) = _status_url( RUNTIME_APACHE_HOST . "/$key_valid?$apache_param_auto" );
Test::More::is( $url, RUNTIME_APACHE_HOST . "/$key_valid?$apache_param_auto", "existing key url is not changed" );
Test::More::is( $url_log, RUNTIME_APACHE_HOST . "/REDACTED?$apache_param_auto", "existing key is redacted in log url" );
Test::More::unlike( $url_log, qr/\Q$key_valid\E/, "existing key is not present in log url" );

# #
#   ApacheStatus › Tests › Whitespace
#   
#   Make sure spaces, tabs, crlf and other junk in key file are removed.
# #

_write_key_secret( "  $key_valid \t\r\n" );

Test::More::is( _apache_status_whm_getkey( ), $key_valid, "spaces, tabs, and crlf are removed from the key" );

# #
#   ApacheStatus › Tests › Similar Path
#   
#   Only exact '/whm-server-status' path segment replaced.
# #

_write_key_secret( "$key_valid\n" );

( $url, $url_log ) = _status_url( RUNTIME_APACHE_HOST . "/whm-server-status-old" );
Test::More::is( $url, RUNTIME_APACHE_HOST . "/whm-server-status-old", "/whm-server-status-old is returned unchanged; key only replaces an exact /whm-server-status" );
Test::More::is( $url_log, $url, "log url is the same as the configured url" );

# #
#   ApacheStatus › Tests › Custom URL
#   
#   If csf.conf setting PT_APACHESTATUS does not contain
#   '/whm-server-status', do not add the key even on cpanel. Regardless
#   if the key is valid. 
#   
#   Return both urls exactly as set.
# #

( $url, $url_log ) = _status_url( RUNTIME_APACHE_HOST . "/server-status" );
Test::More::is( $url, RUNTIME_APACHE_HOST . "/server-status", "PT_APACHESTATUS set to /server-status returned unchanged; key only replaces /whm-server-status" );
Test::More::is( $url_log, $url, "log url is the same as the configured url" );

# #
#   ApacheStatus › Tests › Not cPanel
#   
#   Other panels never read / use cpanel key
# #

{
    no warnings "redefine";

    my $key_reads_i = 0;
    local *main::_apache_status_whm_getkey = sub
    {
        $key_reads_i++;
        return $key_valid;
    };

    for my $pnl ( qw( generic directadmin interworx cyberpanel ) )
    {
        $codename = $pnl;
        ( $url, $url_log ) = _status_url( PT_APACHESTATUS );

        Test::More::is( $url, PT_APACHESTATUS, "[$pnl] /whm-server-status is returned unchanged, key is only used for cpanel" );
        Test::More::is( $url_log, PT_APACHESTATUS, "[$pnl] log url is the same as the configured url" );
    }

    Test::More::is( $key_reads_i, 0, "cpanel key file is never read on servers not running cpanel" );
}

$codename = RUNTIME_PANEL_DEFAULT;

# #
#   ApacheStatus › Tests › Bad Key Files
#   
#   Keys that are missing, invalid, too long, or undef.
#   Url left unchanged.
# #

my $log_invalid = 'Invalid characters or oversized Apache server status key.';

my @bad_keys =
(
    [ 'missing file',       undef,              undef ],
    [ 'empty file',         "",                 undef ],
    [ 'whitespace only',    "   \n",            undef ],
    [ 'invalid chars',      "bad/key?x=1\n",    $log_invalid ],
    [ 'shell chars',        "abc;rm -rf\n",     $log_invalid ],
    [ 'too long (257)',     ( 'a' x 257 ),      $log_invalid ],
);

for my $item ( @bad_keys )
{
    my ( $name, $content, $log_expect ) = @$item;

    my $key_text    = defined( $content ) ? "$content" : '';
    $key_text       =~ s/\A\s+|\s+\z//g;

    _write_key_secret( $content );
    @LOGS = ( );

    my $key = _apache_status_whm_getkey( );
    Test::More::is( $key, undef, "[$name] bad key is rejected; _apache_status_whm_getkey() returns undef" );

    if ( defined( $log_expect ) )
    {
        Test::More::ok( ( grep { /\Q$log_expect\E/i } @LOGS ), "[$name] _apache_status_whm_getkey( ) logs: $log_expect" );
        Test::More::unlike( join( "\n", @LOGS ), qr/\Q$key_text\E/, "[$name] _apache_status_whm_getkey( ) does not write the bad key to the log" );
    }

    ( $url, $url_log ) = _status_url( PT_APACHESTATUS );
    Test::More::is( $url, PT_APACHESTATUS, "[$name] /whm-server-status is returned unchanged; bad key is not used" );
    Test::More::is( $url_log, PT_APACHESTATUS, "[$name] log url is the same as the configured url" );

    if ( defined( $log_expect ) )
    {
        Test::More::ok( ( grep { /\Q$log_expect\E/i } @LOGS ), "[$name] _apache_status_geturl( ) logs: $log_expect" );
        Test::More::unlike( join( "\n", @LOGS ), qr/\Q$key_text\E/, "[$name] _apache_status_geturl( ) does not write the bad key to the log" );
    }
}

# #
#   ApacheStatus › Tests › Max Length
#   
#   256 char key should still be accepted.
# #

my $key_max = join( '', map { ( 'a' .. 'z', 0 .. 9, '_', '-' )[ $_ % 38 ] } 1 .. 256 );
_write_key_secret( $key_max );

Test::More::is( _apache_status_whm_getkey( ), $key_max, "key with 256 char max limit is accepted" );

( $url, $url_log ) = _status_url( PT_APACHESTATUS );
Test::More::is( $url, RUNTIME_APACHE_HOST . "/$key_max", "request url uses the 256 key as its path" );
Test::More::is( $url_log, RUNTIME_APACHE_HOST . "/REDACTED", "log url shows /REDACTED in place of 256 char key" );
Test::More::unlike( $url_log, qr/\Q$key_max\E/, "256 char key does not appear anywhere in the log url" );

# #
#   ApacheStatus › Tests › Live cPanel
#   
#   Use real cpanel key and send real request from apache only if
#   the key is readable and valid.
# #

SKIP:
{
    my $live_tests = 16;

    Test::More::skip( "live tests need cpanel and root; cannot read " . RUNTIME_CPANEL_KEY_FILE, $live_tests )
        if !-r RUNTIME_CPANEL_KEY_FILE;

    diag( "$C{fuchsial} [Live] $C{yellowm}Testing real key against $C{bluem}" . PT_APACHESTATUS . "$C{end}" );

    local $WHM_KEY_FILE = RUNTIME_CPANEL_KEY_FILE;
    local $codename     = RUNTIME_PANEL_DEFAULT;

    my $key = _apache_status_whm_getkey( );
    $key = ''
        if !defined( $key );

    Test::More::ok( length( $key ), "real cpanel key is read from " . RUNTIME_CPANEL_KEY_FILE );

    my ( $live_url, $live_log ) = _status_url( PT_APACHESTATUS );
    Test::More::is( $live_url, RUNTIME_APACHE_HOST . "/$key", "/whm-server-status is replaced by the real cpanel key in the request url" );
    Test::More::is( $live_log, RUNTIME_APACHE_HOST . "/REDACTED", "log url shows /REDACTED in the place of the real cpanel key" );

    my $live_log_text = defined( $live_log ) ? $live_log : '';
    Test::More::ok( length( $key ) && index( $live_log_text, $key ) < 0, "real cpanel key does not appear anywhere in the log url" );

    my $urlget              = ConfigServer::URLGet->new( 1, "csf/test", "" );
    my ( $status, $body )   = $urlget->urlget( $live_url );
    my $body_text           = defined( $body ) ? $body : '';

    if ( TESTS_DEBUG_LEVEL )
    {
        note( _field_note( 'Status', $status ) . "\n" . _field_note( 'Body', substr( $body_text, 0, 300 ) ) . "\n \n\n" );
    }

    Test::More::is( $status, 0, "Apache accepted the request; status page returned without error" );
    Test::More::like( $body_text, qr/Apache Server Status|ServerVersion/i, "Apache returned its status page, not an error or the other page" );

    ( $live_url, $live_log ) = _status_url( PT_APACHESTATUS . "?$apache_param_auto" );
    Test::More::is( $live_url, RUNTIME_APACHE_HOST . "/$key?$apache_param_auto", "?$apache_param_auto url uses the real cpanel key as its path and keeps ?$apache_param_auto" );
    Test::More::is( $live_log, RUNTIME_APACHE_HOST . "/REDACTED?$apache_param_auto", "?$apache_param_auto shows /REDACTED in place of the real cpanel key" );

    ( $status, $body ) = $urlget->urlget( $live_url );
    $body_text = defined( $body ) ? $body : '';

    Test::More::is( $status, 0, "Apache accepted the ?$apache_param_auto request; returned without error" );
    Test::More::like( $body_text, qr/^ServerVersion:/m, "?$apache_param_auto output includes the apache version (ServerVersion)" );
    Test::More::like( $body_text, qr/^BusyWorkers:/m, "?$apache_param_auto output includes active worker count (BusyWorkers)" );
    Test::More::like( $body_text, qr/^Scoreboard:/m, "?$apache_param_auto output includes worker states (Scoreboard)" );
}

# #
#   ApacheStatus › Core › Summary (Output)
#   
#   Display final test info and either remove or retain the temp log
#   files created during testing.
#   
#   @note       Test::More() => note() prefixes each diagnostic
#               printed line with a pound symbol (#).
#                   
#               Using print() avoids this prefix in the summary.
#               Do not use print() for diagnostic output while tests
#               are running because the output order can change, 
#               screwing up what prints show where.
#   
#   @vars       $tests_i        arrayref    Num tests completed
#                                                       197
# #

my $tests_i = Test::More->builder->current_test;

# #
#   ApacheStatus › Core › Text Colors
#   
#   Colors used by the summary.
#   
#   On Windows, 'prove --color' only knows the 16 basic colors, and
#   reads the others wrong:
#       greenl      \e[38;5;47m         47 = white background
#       bluem       \e[38;5;33m         33 = yellow text
#   
#   Windows must use the basic colors here.
# #

my $win_color   = ( $^O eq 'MSWin32' and $C{end} ne '' ) ? 1 : 0;
my $clr_orange  = $win_color ? "\e[93m" : $C{orangel};
my $clr_yellow  = $win_color ? "\e[93m" : $C{yellowm};
my $clr_grey    = $win_color ? "\e[90m" : $C{greyl};
my $clr_green   = $win_color ? "\e[92m" : $C{greenl};
my $clr_blue    = $win_color ? "\e[94m" : $C{bluem};
my $clr_red     = $win_color ? "\e[91m" : $C{redl};
my $clr_end     = $C{end};

my $summary = "$clr_orange" . "Test Summary$clr_end\n" .
    "   $clr_grey" . "Tests Run:                    " .
    "$clr_green$tests_i$clr_end\n" .
    "   $clr_grey" . "Platform:                     " .
    "$clr_green$^O$clr_end\n" .
    "   $clr_grey" . "Process ID:                   " .
    "$clr_green" . $$ . "$clr_end\n" .
    "   $clr_grey" . "Instance:                     " .
    "$clr_green$runtime$clr_end\n" .
    "   $clr_grey" . "Instance Path:                " .
    "$clr_green$module_path_full$clr_end\n" .
    "   $clr_grey" . "Debug Level:                  " .
    "$clr_green" . TESTS_DEBUG_LEVEL . "$clr_end\n\n" .
    "   $clr_grey" . "Module File:                  " .
    "$clr_blue" . RUNTIME_MODULE() . "$clr_end\n" .
    "   $clr_grey" . "Perl Package:                 " .
    "$clr_blue" . RUNTIME_PACKAGE() . "$clr_end\n" .
    "   $clr_grey" . "Test Source:                  " .
    "$clr_blue" .
    "sudo env CSF_SOURCE=source prove --color -v tests/" . RUNTIME_TEST() . "$clr_end\n" .
    "   $clr_grey" . "Test Installed:               " .
    "$clr_blue" .
    "sudo env CSF_SOURCE=installed prove --color -v tests/" . RUNTIME_TEST() . "$clr_end\n";

note( $summary );

Test::More::done_testing( );