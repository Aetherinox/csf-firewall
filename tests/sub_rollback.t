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
#   @updated            12.25.2026
#   @file               sub_rollback.t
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
#           ./tests/sub_rollback.t
#   
#       Run the USAGE commands below from the root of the git repo.
#   
#   
#   ENV VARS:
#       CSF_SOURCE
#           Test csf.pl from the git repo; OR the one installed on the server.
#               source          ./src/csf.pl (default)
#               installed       /usr/sbin/csf
#           Eg:     sudo env CSF_SOURCE=installed prove tests/sub_rollback.t
#   
#       CSF_CSF
#           Test a csf.pl that is somewhere else (eg: old version) or a copy
#           being worked on elsewhere.
#           Eg:     sudo env CSF_CSF=/tmp/csf.pl prove tests/sub_rollback.t
#   
#       CSF_ROLLBACK_STEP
#           Tests break one iptables cmd each restart, and verify if the admin
#           could still connect to the server. This picks which cmds to break.
#               1               Break the most cmds     (slow; 262 tests)
#               3               Break fewer cmds        (def; 186 tests)
#           Eg:     sudo env CSF_ROLLBACK_STEP=1 prove tests/sub_rollback.t
#   
#       CSF_ROLLBACK_NOSKIP
#           What to do if the tests can't run (eg: ran without root)
#               1               Fail
#               not set         Skip (default)
#           Eg:     sudo env CSF_ROLLBACK_NOSKIP=1 prove tests/sub_rollback.t
#   
#   
#   USAGE:
#       -   Check test for syntax errors:
#               sudo perl -I. -c tests/sub_rollback.t
#   
#       -   Run test suite (Linux only; needs root and iptables):
#               sudo env CSF_SOURCE=source prove --color -v tests/sub_rollback.t
#               sudo env CSF_SOURCE=installed prove --color -v tests/sub_rollback.t
#   
#       -   Run test suite (fail/errors only):
#               sudo env CSF_SOURCE=source CSF_ROLLBACK_NOSKIP=1 prove tests/sub_rollback.t
#   
#       -   Break all iptable cmds one at a time; def is every 3rd (slow):
#               sudo env CSF_SOURCE=source CSF_ROLLBACK_STEP=1 prove --color -v tests/sub_rollback.t
#               sudo env CSF_SOURCE=source CSF_ROLLBACK_STEP=3 prove --color -v tests/sub_rollback.t    (def)
#   
#       -   GitHub; fail if Github tests can't run; instead of skipping them:
#               sudo env CSF_SOURCE=source CSF_ROLLBACK_NOSKIP=1 prove --color -v tests/sub_rollback.t
#   
#   
#   NOTES:
#       Runs the real csf.pl with the real iptables.
#       
#       Doesn't change the firewall / files on the server. Tests
#       run in their own network, with a temp copy of:
#           /etc
#           /var/lib
#           /var/log
#           /usr/local
#   
#       Both are gone when tests finish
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
#   TESTS_FOLDER
#       Folder for files the tests create; only exists while testing.
#   
#   TESTS_IP_SERVER, TESTS_IP_ADMIN, TESTS_IP_BLOCKED
#       Bogus example ips; not used by real servers.
#   
#   RUNTIME_ENV
#       Env var used to select which CSF files are tested:
#           source, src, local      Test files from the repo ./src dir
#           installed, install      Test installed files ( RUNTIME_INSTALLED )
#   
#   RUNTIME_FILE_ENV
#       (Optional) Env var that forces a specific file path to test.
#       Empty str when not used.
#           Eg: sudo env CSF_CSF=/path/to/csf.pl prove --color -v tests/sub_rollback.t
#   
#   RUNTIME_ENV_STEP
#       (Optional) Env var; which steps of a restart to make fail:
#           1       Every step
#           3       Every 3rd step (default)
#   
#   RUNTIME_ENV_NOSKIP
#       (Optional) Env var; 1 = fail if the tests can't run here.
#   
#   RUNTIME_ENV_SANDBOX
#       Set by this test; do not set it yourself.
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
# #

use constant
{
    TESTS_DEBUG_LEVEL   => 0,
    TESTS_FOLDER        => "/run/csf_test",
    TESTS_IP_SERVER     => "203.0.113.10",
    TESTS_IP_ADMIN      => "203.0.113.77",
    TESTS_IP_BLOCKED    => "198.51.100.7",
    RUNTIME_ENV         => "CSF_SOURCE",
    RUNTIME_FILE_ENV    => "CSF_CSF",
    RUNTIME_ENV_STEP    => "CSF_ROLLBACK_STEP",
    RUNTIME_ENV_NOSKIP  => "CSF_ROLLBACK_NOSKIP",
    RUNTIME_ENV_SANDBOX => "CSF_ROLLBACK_SANDBOX",
    RUNTIME_MODULE      => "csf.pl",
    RUNTIME_INSTALLED   => "/usr/sbin/csf",
    RUNTIME_PACKAGE     => "main",
    RUNTIME_TEST        => "sub_rollback.t",
};

BEGIN
{
    $ENV{DEBUG} = TESTS_DEBUG_LEVEL
        if !$ENV{CSF_TEST_CHILD};
}

# #
#   Add folders that programs like 'iptables' should be in.
#   
#   With sudo / cron, they can be missing from PATH, tests would think
#   that iptables isn't installed
# #

BEGIN
{
    $ENV{PATH} = ( defined( $ENV{PATH} ) ? $ENV{PATH} : '' ) . ":/usr/sbin:/usr/bin:/sbin:/bin";
}

# #
#   Rollback › Sandbox › Find Program
#   
#   Find where program is installed. Searches each and all folders
#   in PATH.
#   
#   @usage      _find_prog( "iptables" ) returns "/usr/sbin/iptables"
#   
#   @params     name            str             Name of the program
#   @return     path            str             Full path to the program
#                                                   ''              not installed
# #

sub _find_prog
{
    my ( $name ) = @_;

    for my $folder ( split( /:/, $ENV{PATH} ) )
    {
        return "$folder/$name"
            if $folder ne '' and -x "$folder/$name" and !-d "$folder/$name";
    }

    return '';
}

# #
#   Rollback › Sandbox › Can't Run
#   
#   Skip all tests.
#   
#   If CSF_ROLLBACK_NOSKIP is set, fails instead, so that github can't
#   pass releases that were never tested
#   
#   @params     reason          str         Why tests can't run
#   @return     void
# #

sub _tests_skip
{
    my ( $reason ) = @_;

    die "Cannot run tests: $reason\n"
        if $ENV{ +RUNTIME_ENV_NOSKIP() };

    print "1..0 # SKIP $reason\n";
    exit( 0 );
}

# #
#   Rollback › Sandbox › Start
#   
#   Start test again in own network. Make sure the firewall on the
#   running server can't be changed/broken.
# #

BEGIN
{
    if ( !$^C and !$ENV{ +RUNTIME_ENV_SANDBOX() } )
    {
        _tests_skip( "needs Linux" )
            if $^O ne 'linux';

        _tests_skip( "needs root; run it with sudo" )
            if $> != 0;

        for my $name ( qw( unshare mount ip timeout iptables iptables-save iptables-restore ) )
        {
            _tests_skip( "needs the program [ $name ]" )
                if _find_prog( $name ) eq '';
        }

        _tests_skip( "this server can't start a separate network" )
            if system( "unshare -n -m true >/dev/null 2>&1" ) != 0;

        my $network = readlink( "/proc/self/ns/net" );
        _tests_skip( "can't read network name" )
            if !defined( $network );

        $ENV{ +RUNTIME_ENV_SANDBOX() } = $network;
        exec( "unshare", "-n", "-m", $^X, __FILE__, @ARGV );
        die "Cannot start unshare: $!\n";
    }
}

# #
#   Rollback › Sandbox › Check
#   
#   Stop if this is still the real network / real files. Nothing 
#   below can run outside sandbox
# #

BEGIN
{
    if ( !$^C )
    {
        my $network = readlink( "/proc/self/ns/net" );
        die "Not in a separate network; aborted to protect your firewall\n"
            if !defined( $network ) or $network eq $ENV{ +RUNTIME_ENV_SANDBOX() } or $ENV{ +RUNTIME_ENV_SANDBOX() } !~ /\Anet:/;

        my $files       = readlink( "/proc/self/ns/mnt" );
        my $files_init  = readlink( "/proc/1/ns/mnt" );
        die "Not in a separate file system; aborted to protect your files\n"
            if !defined( $files ) or ( defined( $files_init ) and $files eq $files_init );

        system( "mount", "--make-rprivate", "/" ) == 0
            or die "Cannot separate the file system; aborted to protect your files\n";
    }
}

# #
#   Rollback › Modules › List
#   
#   Add project root to the front of perl's module search path before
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
    IO::Socket::INET
    IPC::Open3
    POSIX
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
    #   Test the csf files within this repo (source files), not the
    #   csf files installed on the server.
    #   
    #   Every csf module tells perl to look in /usr/local/csf/lib
    #   first. This makes perl ignore that folder.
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
#   Rollback › Modules › Load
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
#   Rollback › Core › Manually Load Modules
#   
#   These are commented out because I opted to change the loading 
#   order below, and load local copies first.
# #

# use ConfigServer::Secrets ( );
# use ConfigServer::CheckIP ( );
# use ConfigServer::Config;

# #
#   Rollback › Core › Colors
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
#   Rollback › Core › Colors › On / Off
#   
#   Colored output is turned off when:
#       -   Env var NO_COLOR set
#       -   Output sent to a file or another cmd. No check when ran
#           by 'prove', since prove always captures output.
#       -   Old Windows terminal that can't show any colors
# #

our @WIN_CONSOLE;       # keep; if removed, perl closes the output

# #
#   Rollback › Core › Colors › Windows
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
#   Rollback › Helpers › Field › Note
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
#   Rollback › Helpers › Field › Parse Value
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
#   Rollback › Helpers › Field › Show Value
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
#   Rollback › Helpers › Show Text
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
#   Rollback › Helpers › Show Escapes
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
#   Rollback › Helpers › Run Sub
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
#   Rollback › Core › Module List
#   
#   Print file being tested, and full list of all CSF modules and paths.
#   
#   File being tested are picked in order:
#       1.  RUNTIME_FILE_ENV        env var path (when set)
#       2.  %INC                    path perl loaded module from
#       3.  RUNTIME_INSTALLED       when testing installed instance
#       4.  ./src/RUNTIME_MODULE    when testing repo source
#   
#   @vars       $path_loaded        /tmp/csf/tests/../src/csf.pl
#               $path_full          /tmp/csf/src/csf.pl
#               $module             csf.pl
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
#   Rollback › Core › Load csf.pl Subs
#   
#   Gets all rollback_* subs from csf.pl, call the subs w/o running csf.
#   
#   These subs use vars listed below; won't load if a var is missing
#   
#   @vars       %rollback           Copy of old firewall
#               %config             Settings from csf.conf
#               $faststart          How csf adds firewall rules
#                                       0               one at a time
#                                       1               all at once
#               $cleanreg           Clean linebreaks from csf.allow
# #

our %rollback;
our %config     = ( ROLLBACK_ENABLE => 1 );
our $faststart  = 0;
our $cleanreg   = qr/[\r\n]/;

Test::More::ok( -r $module_path, "csf.pl is readable [ $module_path_full ]" )
    or BAIL_OUT( "Cannot read csf.pl [ $module_path ]; set " . RUNTIME_FILE_ENV() . "=/path/to/csf.pl" );

my $src_dir = Cwd::abs_path( "$FindBin::Bin/../src" );

my $csf_src = do
{
    open( my $fh, '<', $module_path ) or BAIL_OUT( "Cannot open $module_path: $!" );
    local $/;
    <$fh>;
};

$csf_src =~ s/\r\n?/\n/g;

while ( $csf_src =~ /^(sub (rollback_\w+)\b.*?^\})/msg )
{
    my ( $sub_src, $sub_name ) = ( $1, $2 );

    my $sub_ok = eval "$sub_src; 1";
    Test::More::ok( $sub_ok, "sub $sub_name( ) compiles" )
        or BAIL_OUT( "sub $sub_name( ) failed to compile: $@" );
}

# #
#   Rollback › Module › API
#   
#   Make sure module has all the subs and constants we need for
#   tests.
# #

for my $sub_name (
    qw(
        rollback_run
        rollback_save
        rollback_usable
        rollback_open
        rollback_ports
        rollback_session
        rollback_peer
        rollback_allow
        rollback_restore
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

# #
#   Might be blank if this package does not have exported consts.
# #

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
#   Rollback › Helpers › Run Command
#   
#   Runs a cmd that must work; stop tests if cmd fails.
#   
#   @params     cmd             array       Cmd and args
#   @return     void
# #

sub _runcmd
{
    system( @_ ) == 0
        or die "Command failed [ @_ ]\n";

    return;
}

# #
#   Rollback › Helpers › Write File
#   
#   Write text to file (eg: csf.conf / csf.allow).
#   Create file if missing. All old text in file deleted.
#   
#   Stop all tests if file can't be written to
#   
#   @params     path            str             File to write
#               text            str             Text to put in file
#   @return     void
# #

sub _file_write
{
    my ( $path, $text ) = @_;

    open( my $fh, '>', $path )
        or die "Cannot write $path: $!\n";

    print { $fh } $text;
    close( $fh );

    return;
}

# #
#   Rollback › Helpers › Read File
#   
#   Gets text from a file (eg: lfd.log)
#   
#   @params     path            str             File to read
#   @return     text            str             Text from file
#                                                   ''              file empty, missing,
#                                                                   or can't be opened
# #

sub _file_read
{
    my ( $path ) = @_;

    open( my $fh, '<', $path )
        or return '';

    my $text = do { local $/; <$fh> };
    close( $fh );

    return defined( $text ) ? $text : '';
}

# #
#   Rollback › Sandbox › Files
#   
#   Everything that csf writes will go in a tmp folder. Real files
#   can be read, but changes are only done in sandbox
# #

_runcmd( "mount", "-t", "tmpfs", "tmpfs", "/run" );
mkdir( TESTS_FOLDER ) or die "Cannot create [ " . TESTS_FOLDER . " ]: $!\n";

for my $folder ( qw( /etc /var/lib /var/log /usr/local ) )
{
    ( my $name = $folder ) =~ s{/}{_}g;
    my $changes = TESTS_FOLDER . "/$name";

    _runcmd( "mkdir", "-p", "$changes/upper", "$changes/work" );
    _runcmd( "mount", "-t", "overlay", "overlay", "-o", "lowerdir=$folder,upperdir=$changes/upper,workdir=$changes/work", $folder );
}

# #
#   Rollback › Sandbox › Install CSF
#   
#   source          Use the files from ./src
#   installed       Use the files that are already on this server
# #

_runcmd( "rm", "-rf", "/etc/csf", "/var/lib/csf" );
_runcmd( "mkdir", "-p", "/etc/csf", "/usr/local/csf/bin", map { "/var/lib/csf/$_" } qw( backup lock stats ui webmin zone Geo ) );

if ( $runtime eq "source" )
{
    _runcmd( "rm", "-rf", "/usr/local/csf/lib" );
    _runcmd( "mkdir", "-p", "/usr/local/csf/lib" );
    _runcmd( "cp", "-r", ( grep { -d $_ } map { "$src_dir/$_" } qw( ConfigServer Crypt HTTP JSON Module Net version ) ), "$src_dir/sanity.txt", "/usr/local/csf/lib/" );
    _runcmd( "cp", "$src_dir/regex.custom.pm", "/usr/local/csf/bin/" );
}

_runcmd( "cp", "$src_dir/version.txt", "/etc/csf/" );

for my $name (
    qw(
        csf.allow       csf.blocklists      csf.cloudflare      csf.deny
        csf.dirwatch    csf.dyndns          csf.fignore         csf.ignore
        csf.logfiles    csf.logignore       csf.mignore         csf.pignore
        csf.rblconf     csf.redirect        csf.resellers       csf.rignore
        csf.signore     csf.sips            csf.smtpauth        csf.suignore
        csf.syslogs     csf.syslogusers     csf.uidignore
    )
)
{
    _file_write( "/etc/csf/$name", '' );
}

# #
#   Clean pre/post files/folders
# #

unlink( glob( "/usr/local/csf/bin/csfp*.sh" ), glob( "/usr/local/include/csf/pre.d/*" ), glob( "/usr/local/include/csf/post.d/*" ) );

# #
#   Rollback › Sandbox › Network
#   
#   No sandbox network, but csf needs one to start/run.
#   
#   This creates a fake network, the real network on the server is
#   never changed.
#   
#       lo              Has ip for admin; used by ssh tests
#       eth0            Fake network card; has ip for server
#       csfpeer         Other end of eth0; eth0 doesn't work w/o it
# #

_runcmd( "ip", "link", "set", "lo", "up" );
_runcmd( "ip", "link", "add", "eth0", "type", "veth", "peer", "name", "csfpeer" );
system( "ip link set eth0 addrgenmode none 2>/dev/null" );                              # no random ip6 addr
_runcmd( "ip", "addr", "add", TESTS_IP_SERVER . "/24", "dev", "eth0" );
_runcmd( "ip", "link", "set", "eth0", "up" );
_runcmd( "ip", "link", "set", "csfpeer", "up" );
_runcmd( "ip", "addr", "add", TESTS_IP_ADMIN . "/32", "dev", "lo" );

# #
#   CSF adds rules for the dns server in this file, Always uses same
#   one, or rules can be diff while testing
# #

unlink( "/etc/resolv.conf" );
_file_write( "/etc/resolv.conf", "nameserver 192.0.2.53\n" );

# #
#   Rollback › Sandbox › Fake Iptables
#   
#   Runs real iptables, but can make one cmd fail.
#   
#   Reads these numbers from the file 'step':
#       1       Cmds ran so far
#       2       Cmd that must fail; 0 = none
#       3       1 = every cmd after it fails too
#   
#   Writes the cmd that failed to the file 'failed'.
# #

my $fake_folder     = TESTS_FOLDER . "/fake";
my $fake_step       = TESTS_FOLDER . "/step";
my $fake_failed     = TESTS_FOLDER . "/failed";

mkdir( $fake_folder ) or die "Cannot create [ $fake_folder ]: $!\n";

for my $name ( qw( iptables iptables-restore ip6tables ip6tables-restore ) )
{
    my $real = _find_prog( $name );
    next
        if $real eq '';

    ( my $printed = $name ) =~ s/-restore\z//;

    # #
    #   Create fake iptables
    #   Runs real one, except for the cmd that the test wants to fail
    # #

    _file_write( "$fake_folder/$name", <<"EOF" );
#!/bin/sh
if [ -e $fake_step ]; then
    read count fail all < $fake_step
    count=\$(( count + 1 ))
    echo "\$count \$fail \$all" > $fake_step
    if [ "\$fail" != 0 ] && { [ "\$count" = "\$fail" ] || { [ "\$all" = 1 ] && [ "\$count" -gt "\$fail" ]; }; }; then
        [ -e $fake_failed ] || echo "$name \$*" > $fake_failed
        case "\$0" in *-restore) cat > /dev/null;; esac
        echo "$printed: Bad rule (made to fail by the test)."
        exit 1
    fi
fi
exec $real "\$@"
EOF
    chmod( 0755, "$fake_folder/$name" );
}

# #
#   Rollback › Helpers › Config
#   
#   Write '/etc/csf/csf.conf'; only change the settings listed
#   
#   @usage      _write_config( TCP_IN => "22,80" );
#   
#   @params     settings        hash        Settings to change
#   @return     void
# #

my $config_default  = _file_read( "$src_dir/csf.generic.conf" );
my %config_tests    =
(
    TESTING             => 0,
    FASTSTART           => 1,
    IPV6                => 0,
    LF_IPSET            => 0,
    LFDSTART            => 0,
    AUTO_UPDATES        => 0,
    ROLLBACK_ENABLE     => 1,
    TCP_IN              => "22,80,443",
    IPTABLES            => "$fake_folder/iptables",
    IPTABLES_RESTORE    => "$fake_folder/iptables-restore",
    IP6TABLES           => "$fake_folder/ip6tables",
    IP6TABLES_RESTORE   => "$fake_folder/ip6tables-restore",
    MODPROBE            => "/bin/true",
    SENDMAIL            => "/bin/true",
    SYSTEMCTL           => "/bin/false",
);

sub _write_config
{
    my ( %settings ) = @_;

    my %all     = ( %config_tests, %settings );
    my $text    = $config_default;

    for my $name ( keys( %all ) )
    {
        $text =~ s/^$name = ".*"$/$name = "$all{$name}"/m
            or die "Setting [ $name ] not in csf.conf\n";
    }

    _file_write( "/etc/csf/csf.conf", $text );

    return;
}

# #
#   Rollback › Helpers › Run CSF
#   
#   Run csf cmd, get what it printed (w/o clrs).
#   Stops csf if it takes longer than 2 mins.
#   
#   @params     args            array           csf cmd to run
#                                                   "-r"            csf -r
#                                                   "-a", $ip       csf -a <ip>
#   @return     exit            int             If csf worked
#                                                   0               worked
#                                                   1               failed
#                                                   124             took too long; stopped
#               output          str             Text that csf printed
# #

sub _run_csf
{
    my ( @args ) = @_;

    my ( $in, $out );
    my $pid     = IPC::Open3::open3( $in, $out, undef, "timeout", "120", $^X, $module_path, @args );
    close( $in );
    $out        = do { local $/; <$out> };

    waitpid( $pid, 0 );

    my $exit    = $? >> 8;

    $out = ''
        if !defined( $out );

    $out =~ s/\e\[[\d;]*m//g;

    return ( $exit, $out );
}

# #
#   Rollback › Helpers › Run CSF Over SSH
#   
#   Run csf from a program with the name of the ssh server, and with
#   a connection from the ip of the admin.
#   
#   @usage      my ( $exit, $out ) = _run_csf_ssh( "-r" );
#   
#   @params     args            array       Args for csf
#   @return     exit            int         Exit code:
#                                               0           worked
#               out             str         What csf printed
# #

sub _run_csf_ssh
{
    my ( @args ) = @_;

    my $server = IO::Socket::INET->new( LocalAddr => TESTS_IP_SERVER, Listen => 1, Proto => "tcp" )
        or die "Cannot listen: $!\n";

    pipe( my $reader, my $writer ) or die "Cannot create a pipe: $!\n";

    my $pid = fork( );
    die "Cannot start a program: $!\n"
        if !defined( $pid );

    if ( !$pid )
    {
        # #
        #   Don't print results
        # #

        eval
        {
            $0 = "sshd: csf-test";
            close( $reader );

            my $login = $server->accept( );
            close( $server );

            my ( $exit, $out ) = _run_csf( @args );
            print { $writer } "$exit\n$out";
            close( $writer );
            close( $login );
        };

        POSIX::_exit( 0 );
    }

    close( $writer );
    my $client = IO::Socket::INET->new( LocalAddr => TESTS_IP_ADMIN, PeerAddr => TESTS_IP_SERVER, PeerPort => $server->sockport( ), Proto => "tcp" )
        or die "Cannot connect: $!\n";

    my $result = do { local $/; <$reader> };
    close( $reader );
    close( $client );
    close( $server );
    waitpid( $pid, 0 );

    return split( /\n/, defined( $result ) ? $result : "undef\n", 2 );
}

# #
#   Rollback › Helpers › Firewall
#   
#   Get all rules active now.
#   Leaves out parts that are always diff (eg: num of packets)
#   
#   @return     rules           str         ip4 rules, ip6 rules and ipsets
# #

sub _firewall
{
    my $rules = '';

    for my $cmd ( "iptables-save", "ip6tables-save", "ipset save" )
    {
        my ( $name ) = split( / /, $cmd );
        next
            if _find_prog( $name ) eq '';

        $rules .= "$name\n" . `$cmd 2>/dev/null`;
    }

    $rules =~ s/^#.*\n//mg;
    $rules =~ s/\[\d+:\d+\]//g;
    $rules =~ s/ initval \S+//g;

    return $rules;
}

# #
#   Rollback › Helpers › Status
#   
#   @params     before          str         Rules from before; see _firewall( )
#               rules           str         Rules that are active now
#   @return     status          str         What happened to the firewall
#                                               same            Same rules as before
#                                               open            No rules; all traffic allowed
#                                               running         Other rules, and SSH works
#                                               locked out      SSH port blocked
# #

sub _status
{
    my ( $before, $rules ) = @_;

    return "same"
        if $rules eq $before;

    my ( $filter ) = $rules =~ /^\*filter\n(.*?)^COMMIT/ms;
    $filter = ''
        if !defined( $filter );

    my $is_blocked  = $filter =~ /^:INPUT DROP/m || $filter =~ /^-A INPUT ! -i lo -j LOGDROPIN/m;
    my $has_ssh     = $filter =~ /^-A INPUT .*--dport 22 .*-j ACCEPT/m;

    return $is_blocked ? ( $has_ssh ? "running" : "locked out" ) : ( $filter =~ /^-A INPUT /m ? "running" : "open" );
}

# #
#   Rollback › Helpers › Changed Rules
#   
#   Show which rules are diff. Used in the notes.
#   
#   @params     before          str             Rules from before
#               rules           str             Rules active now
#   @return     changes         str             Rules that changed; one per line
#                                                   - <rule>        rule removed
#                                                   + <rule>        rule added
#                                                   ... 3 more      more than 6 changes; only the first 5 shown
#                                                   none            nothing changed
# #

sub _rules_changed
{
    my ( $before, $rules ) = @_;

    my %is_before   = map { $_ => 1 } split( /\n/, $before );
    my %is_now      = map { $_ => 1 } split( /\n/, $rules );
    my @changes     =
    (
        ( map { "- $_" } grep { !$is_now{$_} } split( /\n/, $before ) ),
        ( map { "+ $_" } grep { !$is_before{$_} } split( /\n/, $rules ) ),
    );

    my $changes_i   = scalar( @changes );
    @changes        = ( @changes[ 0 .. 4 ], "... " . ( $changes_i - 5 ) . " more" )
                        if $changes_i > 6;

    return @changes ? join( "\n", @changes ) : 'none';
}

# #
#   Rollback › Helpers › Printed
#   
#   CSF prints crap tons of lines when it restarts.
#   Get only the lines that we really need, show them in the test result:
#       -   Errs
#       -   Warn (except TESTING mode)
#       -   Rollback msgs (eg: "Your IP blah ...")
#   
#   Cut long lines. If there are more than 6 lines; only the first
#   5 are to be shown.
#   
#   @params     out             str             Text that csf printed
#   @return     lines           str             Lines that matter
#                                                   no err          none were found
# #

sub _printed
{
    my ( $out ) = @_;

    my @lines = grep
    {
        /Error|\*WARNING\*|Opened |Your IP|Only the command/ and !/TESTING mode is enabled/
    } split( /\n/, $out );

    for my $line ( @lines )
    {
        $line =~ s/\A\s+|\s+\z//g;
        $line =~ s/\s+/ /g;
    }

    @lines = ( @lines[ 0 .. 4 ], "..." )
        if @lines > 6;

    return @lines ? join( "\n", map { length( $_ ) > 110 ? substr( $_, 0, 107 ) . '...' : $_ } @lines ) : 'no errors';
}

# #
#   Rollback › Helpers › Reset
#   
#   Reset to a working firewall config before next test happens.
#   
#   @params     settings        hash        Settings to change in csf.conf
#   @return     before          str         Rules of working firewall
# #

sub _reset
{
    my ( %settings ) = @_;

    unlink( $fake_step, $fake_failed, "/etc/csf/csf.error" );
    _runcmd( "rm", "-rf", "/etc/csf/csf.deny" );
    _file_write( "/etc/csf/csf.allow", "192.0.2.50\n" );
    _file_write( "/etc/csf/csf.deny", TESTS_IP_BLOCKED . "\n" );
    _file_write( "/var/log/lfd.log", '' );
    _write_config( %settings );

    my ( $exit, $out ) = _run_csf( "-r" );
    if ( $exit != 0 )
    {
        diag( $out );
        BAIL_OUT( "csf does not start with a working config; see output above" );
    }

    return _firewall( );
}

# #
#   Rollback › Helpers › Check CSF
#   
#   Run csf cmd, check for two things:
#       1.  Did cmd work or fail as expected
#       2.  Is the firewall in the state expected
#   
#   @params     name            str             Test name
#               opts            hashref         Options
#                   args            arrayref        csf cmd to run
#                                                       [ "-r" ]        csf -r
#                   before          str             Firewall rules before the cmd
#                   exit            int             If csf should work / fail
#                                                       0               should work
#                                                       1               should fail
#                   status          str             What the firewall should be after
#                                                       same            same rules as before
#                                                       open            no rules, allow everything
#                                                       running         rules changed, ssh still works
#                   change          str             (Optional) What the admin changed; only shown
#                                                   in the results
#                   ssh             int             (Optional) If csf is run over ssh
#                                                       0               not over ssh (def)
#                                                       1               over ssh
#   @return     out             str             Text that csf printed
#               rules           str             Firewall rules after the cmd
# #

sub _check_csf
{
    my ( $name, $opts ) = @_;

    local $Test::Builder::Level = $Test::Builder::Level + 1;        # show line of test, not this sub

    my @args                = @{ $opts->{args} };
    my ( $exit, $out )      = $opts->{ssh} ? _run_csf_ssh( @args ) : _run_csf( @args );
    my $rules               = _firewall( );
    my $status              = _status( $opts->{before}, $rules );

    Test::More::is( $exit, $opts->{exit}, "$name; csf @args " . ( $opts->{exit} ? "fails" : "works" ) );
    Test::More::is( $status, $opts->{status}, "$name; firewall is " . ( $opts->{status} eq "same" ? "the same" : $opts->{status} ) );
    Test::More::note(
        _field_note( 'Change', defined( $opts->{change} ) ? $opts->{change} : 'none' ) . "\n" .
        _field_note( 'Command', "csf @args" . ( $opts->{ssh} ? ' ( over SSH )' : '' ) ) . "\n" .
        _field_note(
            'Exit',
            "Expect:    $opts->{exit}\nActual:    $exit",
        ) . "\n" .
        _field_note(
            'Firewall',
            "Expect:    $opts->{status}\nActual:    $status",
        ) . "\n" .
        _field_note( 'Rules', $status eq 'open' ? 'none left' : _rules_changed( $opts->{before}, $rules ) ) . "\n" .
        _field_note( 'Printed', _printed( $out ) ) . "\n" .
        " \n\n"
    );

    return ( $out, $rules );
}

# #
#   Rollback › Helpers › Check Text
#   
#   Searches for a line. Test passes if the line is found.
#   To pass when the line is NOT found, use 0 instead of 1.
#   
#   @params     name            str             Test name
#               text            str             Text to search
#               regex           regexp          Line to search for
#               expect          int             If line should be found
#                                                   1           pass if found
#                                                   0           pass if not found
#   @return     void
# #

sub _check_text
{
    my ( $name, $text, $regex, $expect ) = @_;

    local $Test::Builder::Level = $Test::Builder::Level + 1;        # show line of test, not this sub

    my ( $line )    = grep { /$regex/ } split( /\n/, $text );
    my $found       = defined( $line ) ? 1 : 0;
    ( my $search    = "$regex" ) =~ s/\A\(\?\^?\w*(?:-\w+)?:(.*)\)\z/$1/s;

    Test::More::is( $found, $expect, $name );
    Test::More::note(
        _field_note( 'Search', $search ) . "\n" .
        _field_note( 'Expect', $expect ? 'found' : 'not found' ) . "\n" .
        _field_note( 'Result', $found ? $line : 'not found' ) . "\n" .
        " \n\n"
    );

    return;
}

# #
#   Rollback › Helpers › Check File
#   
#   Check if file exists
#   
#   @params     name            str         Test name
#               path            str         Path for file
#               expect          int             1           exists
#                                               0           doesn't exist
#   @return     void
# #

sub _check_file
{
    my ( $name, $path, $expect ) = @_;

    local $Test::Builder::Level = $Test::Builder::Level + 1;        # show line of test, not this sub

    my $exists = -e $path ? 1 : 0;

    Test::More::is( $exists, $expect, $name );
    Test::More::note(
        _field_note( 'File', $path ) . "\n" .
        _field_note( 'Expect', $expect ? 'exists' : 'does not exist' ) . "\n" .
        _field_note( 'Result', $exists ? "exists\n" . _file_read( $path ) : 'does not exist' ) . "\n" .
        " \n\n"
    );

    return;
}

# #
#   Rollback › Tests › Can It Be Used
#   
#   When the saved firewall can be put back; and when it can't
#   
#   Each test:
#       1       Name
#       2       Saved firewall
#       3       Err csf stopped on
#       4       Expect;
#                   1       can be used
#                   0       can't be used
# #

diag( "$C{fuchsial} [Usable] $C{yellowm}When the saved firewall can be used$C{end}" );

my $rules_csf       = "*filter\n:INPUT DROP [0:0]\n:LOCALINPUT - [0:0]\nCOMMIT\n";
my $rules_docker    = "*filter\n:INPUT ACCEPT [0:0]\n:DOCKER - [0:0]\nCOMMIT\n";

for my $case (
    [ 'csf firewall',               { ipv4 => $rules_csf },                     'Invalid TCP_IN port [abc]',                            1 ],
    [ 'no error text',              { ipv4 => $rules_csf },                     undef,                                                  1 ],
    [ 'rules from Docker',          { ipv4 => $rules_docker },                  'Invalid TCP_IN port [abc]',                            0 ],
    [ 'no rules were saved',        { },                                        'Invalid TCP_IN port [abc]',                            0 ],
    [ 'VPS has no room for rules',  { ipv4 => $rules_csf },                     'The VPS iptables rule limit (numiptent) is too low',   0 ],
    [ 'already being put back',     { ipv4 => $rules_csf, restoring => 1 },     'Invalid TCP_IN port [abc]',                            0 ],
)
{
    my ( $name, $saved, $error, $expect ) = @{$case};

    %rollback                   = %{$saved};
    my ( $res, $err, $warn )    = _runsub( sub { rollback_usable( $error ) } );

    Test::More::is( $res, $expect, "[Usable] $name" );
    Test::More::is( $err . $warn, '', "[Usable] $name; no errs or warnings" );
    Test::More::note(
        _field_note( 'Saved', _field_parse( $saved, 'ipv4' ) ) . "\n" .
        _field_note( 'Error', $error ) . "\n" .
        _field_note( 'Expect', $expect ? 'can be used (1)' : 'can not be used (0)' ) . "\n" .
        _field_note( 'Result', $res ? 'can be used (1)' : 'can not be used (0)' ) . "\n" .
        " \n\n"
    );
}

# #
#   Rollback › Tests › Run A Command
#   
#   Test rollback_run( ); runs:
#       iptables-save
#       iptables-restore
#   
#   Each test:
#       1       Name
#       2       Cmd and args
#       3       Text to send to the cmd
#       4       Expect:
#                   1   worked
#                   0   failed
#       5       Text that the cmd must print
# #

diag( "$C{fuchsial} [Run] $C{yellowm}Running commands$C{end}" );

for my $case (
    [ 'command that works',         [ _find_prog( 'echo' ), 'hello' ],              undef,          1,  "hello\n" ],
    [ 'command that fails',         [ _find_prog( 'false' ) ],                      undef,          0,  '' ],
    [ 'command is not installed',   [ '/csftest/missing' ],                         undef,          0,  'command not found' ],
    [ 'no command',                 [ undef ],                                      undef,          0,  'command not found' ],
    [ 'text is sent to command',    [ _find_prog( 'cat' ) ],                        "rule 1\n",     1,  "rule 1\n" ],
    [ 'no shell is used',           [ _find_prog( 'echo' ), 'a; echo b | cat' ],    undef,          1,  "a; echo b | cat\n" ],
)
{
    my ( $name, $cmd, $input, $expect, $text ) = @{$case};

    my ( $res, $err, $warn )    = _runsub( sub { [ rollback_run( $cmd, $input ) ] } );
    my ( $ok, $out )            = ref( $res ) eq 'ARRAY' ? @{$res} : ( );

    Test::More::is( $ok, $expect, "[Run] $name" );
    Test::More::is( $out, $text, "[Run] $name; out is correct" );
    Test::More::is( $err . $warn, '', "[Run] $name; no errs or warnings" );
    Test::More::note(
        _field_note( 'Command', join( ' ', map { _field_show( $_ ) } @{$cmd} ) ) . "\n" .
        _field_note( 'Input', _field_show( $input ) ) . "\n" .
        _field_note( 'Worked', "Expect:    $expect\nActual:    " . ( defined( $ok ) ? $ok : 'undef' ) ) . "\n" .
        _field_note( 'Output', "Expect:    " . _field_show( $text ) . "\nActual:    " . _field_show( $out ) ) . "\n" .
        " \n\n"
    );
}

# #
#   Rollback › Tests › Normal Restart
#   
#   Everything good, firewall must remain the same after restart
# #

diag( "$C{fuchsial} [Restart] $C{yellowm}Restart with a working config$C{end}" );

my $before = _reset( );

_check_text( "[Restart] firewall running",          $before, qr/^:INPUT DROP/, 1 );
_check_text( "[Restart] SSH port open",             $before, qr/^-A INPUT .*--dport 22 .*ACCEPT/, 1 );
_check_text( "[Restart] IP from csf.deny blocked",  $before, qr/^-A DENYIN -s \Q${\TESTS_IP_BLOCKED}\E/, 1 );

my ( $out, $rules ) = _check_csf( "[Restart] nothing wrong",
{
    args    => [ "-r" ],
    before  => $before,
    exit    => 0,
    status  => "same"
} );

_check_text( "[Restart] rollback not used", $out, qr/Previous firewall/, 0 );

# #
#   Rollback › Tests › Failed Restart
#   
#   If the admin of the server screws up, the old firewall should be
#   put back.
#   
#       name            Test name
#       needs           Skip test if this app not installed
#       start           csf.conf settings before mistake
#       broken          csf.conf settings with mistake
#       allow           Bad line to put in csf.allow
# #

my @failed_restarts =
(
    {
        name    => "bad port in TCP_IN",
        broken  => { TCP_IN => "22,80,abc" },
    },
    {
        name    => "bad rule in csf.allow",
        allow   => "icmp|in|d=bogus|s=192.0.2.9",
    },
    {
        name    => "FASTSTART off",
        start   => { FASTSTART => 0 },
        broken  => { FASTSTART => 0, TCP_IN => "22,80,abc" },
    },
    {
        name    => "WAITLOCK on",
        start   => { WAITLOCK => 1 },
        broken  => { WAITLOCK => 1, TCP_IN => "22,80,abc" },
    },
    {
        name    => "IPv6 on",
        needs   => "ip6tables-restore",
        start   => { IPV6 => 1 },
        broken  => { IPV6 => 1, TCP_IN => "22,80,abc" },
    },
    {
        name    => "ipset on",
        needs   => "ipset",
        start   => { LF_IPSET => 1 },
        broken  => { LF_IPSET => 1, TCP_IN => "22,80,abc" },
    },
);

for my $case ( @failed_restarts )
{
    my $name    = "[Failed Restart] $case->{name}";
    my $needs   = $case->{needs};

    SKIP:
    {
        Test::More::skip( "$name; needs the program [ $needs ]", 6 )
            if defined( $needs ) and _find_prog( $needs ) eq '';

        diag( "$C{fuchsial} [Failed Restart] $C{yellowm}$case->{name}$C{end}" );

        $before = _reset( %{ $case->{start} || { } } );

        my $change;
        if ( $case->{broken} )
        {
            _write_config( %{ $case->{broken} } );
            $change = join( "\n", map { "$_ = \"$case->{broken}{$_}\"" } sort( keys( %{ $case->{broken} } ) ) );
        }

        if ( $case->{allow} )
        {
            _file_write( "/etc/csf/csf.allow", "192.0.2.50\n$case->{allow}\n" );
            $change = "csf.allow: $case->{allow}";
        }

        ( $out, $rules ) = _check_csf( $name,
        {
            args    => [ "-r" ],
            before  => $before,
            exit    => 1,
            status  => "same",
            change  => $change
        } );

        _check_text( "$name; shows the error", $out, qr/Error: /, 1 );
        _check_text( "$name; tells the admin", $out, qr/Previous firewall rules have been restored/, 1 );
        _check_text( "$name; is in lfd.log", _file_read( "/var/log/lfd.log" ), qr/csf restart failed/, 1 );
        _check_file( "$name; csf.error not created, it would stop lfd", "/etc/csf/csf.error", 0 );
    }
}

# #
#   Rollback › Tests › Admin Can Still Connect
#   
#   Admin changes ssh port, but restart fails.
#   New port must still work, or the admin will be locked out
# #

diag( "$C{fuchsial} [Admin] $C{yellowm}New SSH port and new IP, then restart fails twice$C{end}" );

$before = _reset( );
_write_config( TCP_IN => "2222,80,abc" );
_file_write( "/etc/csf/csf.allow", "192.0.2.50\n192.0.2.88\n" );

my $change          = "TCP_IN = \"2222,80,abc\"\ncsf.allow: 192.0.2.88";
( $out, $rules )    = _check_csf( "[Admin] first time", { args => [ "-r" ], before => $before, exit => 1, status => "running", change => $change } );

_check_text( "[Admin] new SSH port is opened", $rules, qr/^-A LOCALINPUT .*--dport 2222 -j ACCEPT$/, 1 );
_check_text( "[Admin] new IP from csf.allow is allowed", $rules, qr/^-A ALLOWIN -s 192\.0\.2\.88/, 1 );
_check_text( "[Admin] old SSH port still open", $rules, qr/^-A INPUT .*--dport 22 .*ACCEPT/, 1 );
_check_text( "[Admin] blocked IP still blocked", $rules, qr/^-A DENYIN -s \Q${\TESTS_IP_BLOCKED}\E/, 1 );

_check_csf( "[Admin] second time; rules not added twice", { args => [ "-r" ], before => $rules, exit => 1, status => "same" } );

_write_config( TCP_IN => "22,80,443" );
_file_write( "/etc/csf/csf.allow", "192.0.2.50\n" );
_check_csf( "[Admin] config is fixed; temp rules are gone", { args => [ "-r" ], before => $before, exit => 0, status => "same", change => "TCP_IN = \"22,80,443\"" } );

# #
#   Rollback › Tests › SSH Login
#   
#   IP addr of the admin is only allowed IF the restart of CSF fails
# #

diag( "$C{fuchsial} [SSH] $C{yellowm}Admin restarts csf over SSH$C{end}" );

my $re_admin    = qr/^-A LOCALINPUT -s \Q${\TESTS_IP_ADMIN}\E\S* ! -i lo -p tcp -j ACCEPT$/;
$before         = _reset( );
_check_csf( "[SSH] restart works; no rule is added", { args => [ "-r" ], before => $before, exit => 0, status => "same", ssh => 1 } );

SKIP:
{
    Test::More::skip( "[SSH] this csf.pl does not log who restarted csf", 1 )
        if $csf_src !~ /ran over SSH by user/;

    _check_text( "[SSH] lfd.log shows who restarted csf", _file_read( "/var/log/lfd.log" ), qr/command \[ -r \] ran over SSH by user \[ \S+ \] by ip \[ \Q${\TESTS_IP_ADMIN}\E \]/, 1 );
}

_write_config( TCP_IN => "22,80,abc" );
_file_write( "/etc/csf/csf.deny", TESTS_IP_ADMIN . "\n" );

$change             = "TCP_IN = \"22,80,abc\"\ncsf.deny: " . TESTS_IP_ADMIN;
( $out, $rules )    = _check_csf( "[SSH] restart fails", { args => [ "-r" ], before => $before, exit => 1, status => "running", change => $change, ssh => 1 } );

_check_text( "[SSH] admin is told that their ip is allowed", $out, qr/Your IP \Q${\TESTS_IP_ADMIN}\E stays allowed/, 1 );
_check_text( "[SSH] admin ip is allowed", $rules, $re_admin, 1 );
_check_text( "[SSH] admin ip is removed after a restart that works", _reset( ), $re_admin, 0 );

# #
#   Rollback › Tests › No Firewall To Put Back
#   
#   Server must be left open, so admin can fix it.
# #

diag( "$C{fuchsial} [Open] $C{yellowm}Old firewall can't be put back$C{end}" );

$before = _reset( );
_run_csf( "-f" );
_write_config( TCP_IN => "22,80,abc" );

_check_csf( "[Open] first start",
{
    args    => [ "-s" ],
    before  => $before,
    exit    => 1,
    status  => "open",
    change  => "TCP_IN = \"22,80,abc\""
} );

_check_file( "[Open] first start; csf.error is created", "/etc/csf/csf.error", 1 );

$before = _reset( );
_write_config( IPTABLES_RESTORE => "/bin/false", TCP_IN => "22,80,abc" );

$change             = "TCP_IN = \"22,80,abc\"\nIPTABLES_RESTORE = \"/bin/false\"";
( $out, $rules )    = _check_csf( "[Open] iptables-restore is broken", { args => [ "-r" ], before => $before, exit => 1, status => "open", change => $change } );

_check_text( "[Open] iptables-restore broken; doesnt say it was put back", $out, qr/Previous firewall rules have been restored/, 0 );
_check_file( "[Open] iptables-restore broken; csf.error created", "/etc/csf/csf.error", 1 );

# #
#   Rollback › Tests › Setting
#   
#   Test each value of ROLLBACK_ENABLE in csf.conf. Restart fails
#   on each attempt.
#   
#   Each test:
#       1       Name
#       2       Val of ROLLBACK_ENABLE
#                   undef       not in csf.conf; same as being "0"
#       3       Expected firewall
#                   open        no rules, allow everything
#                   same        old firewall put back
# #

diag( "$C{fuchsial} [Setting] $C{yellowm}ROLLBACK_ENABLE in csf.conf$C{end}" );

for my $case (
    [ 'off',            "0",        "open" ],
    [ 'on',             "1",        "same" ],
    [ 'missing',        undef,      "open" ],
)
{
    my ( $name, $value, $status ) = @{$case};

    $before = _reset( );
    _write_config( ROLLBACK_ENABLE => defined( $value ) ? $value : "0", TCP_IN => "22,80,abc" );

    if ( !defined( $value ) )
    {
        ( my $text = _file_read( "/etc/csf/csf.conf" ) ) =~ s/^ROLLBACK_ENABLE = .*\n//m;
        _file_write( "/etc/csf/csf.conf", $text );
    }

    $change             = "TCP_IN = \"22,80,abc\"\nROLLBACK_ENABLE = " . ( defined( $value ) ? "\"$value\"" : "missing" );
    ( $out, $rules )    = _check_csf( "[Setting] $name", { args => [ "-r" ], before => $before, exit => 1, status => $status, change => $change } );

    _check_text( "[Setting] $name; rollback message", $out, qr/Previous firewall rules have been restored/, $status eq "same" ? 1 : 0 );
    _check_file( "[Setting] $name; csf.error file", "/etc/csf/csf.error", $status eq "open" ? 1 : 0 );
}

# #
#   Rollback › Tests › Setting › Default
#   
#   Rollback must be OFF in each csf.conf that is included with csf.
#   This is for the src folder, NOT the installed copy of csf.
# #

for my $path ( sort( glob( "$src_dir/csf*.conf" ) ) )
{
    my ( $file ) = $path =~ /([^\/]+)\z/;
    _check_text( "[Setting] $file; off by default", _file_read( $path ), qr/^ROLLBACK_ENABLE = "0"$/, 1 );
}

# #
#   Rollback › Tests › Single Command
#   
#   If a cmd like 'csf -dr' fails, firewall untouched. A folder
#   with the name csf.deny makes it fail
# #

diag( "$C{fuchsial} [Command] $C{yellowm}A single command fails$C{end}" );

$before = _reset( );
_runcmd( "rm", "-f", "/etc/csf/csf.deny" );
mkdir( "/etc/csf/csf.deny" );

_check_csf( "[Command] csf is running", { args => [ "-dr", TESTS_IP_BLOCKED ], before => $before, exit => 1, status => "same", change => "csf.deny is a folder" } );

_runcmd( "rm", "-rf", "/etc/csf/csf.deny", "/etc/csf/csf.error" );
_run_csf( "-f" );
mkdir( "/etc/csf/csf.deny" );
_runcmd( "iptables -N DOCKER 2>/dev/null" );
_runcmd( "iptables -A FORWARD -j DOCKER 2>/dev/null" );

$change = "csf.deny is a folder\ncsf is stopped, Docker has rules";
_check_csf( "[Command] csf is stopped; Docker rules are kept", { args => [ "-dr", TESTS_IP_BLOCKED ], before => _firewall( ), exit => 1, status => "same", change => $change } );

_runcmd( "iptables -F 2>/dev/null" );
_runcmd( "iptables -X 2>/dev/null" );

# #
#   Rollback › Tests › Every Step
#   
#   Restarting CSF runs alot of iptable cmds. Make a different one
#   fail each time. Whatever happens, admin must never be locked out.
#   
#       name            Shown in test res
#       settings        Settings for csf.conf
#       skip            How many steps to go forward each time
#       all             1 = every cmd after it fails too
# #

my $step_skip = $ENV{ +RUNTIME_ENV_STEP() };
$step_skip = 3
    if !defined( $step_skip ) or $step_skip !~ /\A[1-9]\d*\z/;

my @every_step =
(
    {
        name        => "FASTSTART on",
        settings    => { TESTING => 1, FASTSTART => 1 },
        skip        => $step_skip,
        all         => 0,
    },
    {
        name        => "FASTSTART off",
        settings    => { TESTING => 1, FASTSTART => 0 },
        skip        => $step_skip * 5,
        all         => 0,
    },
    {
        name        => "iptables stops working",
        settings    => { TESTING => 1, FASTSTART => 1 },
        skip        => $step_skip * 3,
        all         => 1,
    },
);

for my $case ( @every_step )
{
    my $name = "[Every Step] $case->{name}";
    diag( "$C{fuchsial} [Every Step] $C{yellowm}$case->{name}$C{end}" );

    $before = _reset( %{ $case->{settings} } );

    _file_write( $fake_step, "0 0 0\n" );
    _run_csf( "-r" );

    my ( $steps_i ) = split( / /, _file_read( $fake_step ) );
    Test::More::cmp_ok( $steps_i, '>', 10, "$name; restart runs iptables many times" );
    Test::More::note(
        _field_note( 'Expect', 'more than 10' ) . "\n" .
        _field_note( 'Result', $steps_i ) . "\n" .
        " \n\n"
    );

    for ( my $step = 1; $step <= $steps_i; $step += $case->{skip} )
    {
        unlink( $fake_failed );
        _file_write( $fake_step, "0 $step $case->{all}\n" );
        my ( $exit, $printed ) = _run_csf( "-r" );
        unlink( $fake_step );

        $rules          = _firewall( );
        my $status      = _status( $before, $rules );

        # #
        #   CSF stopped with err, old firewall needs to be put back.
        #   CSF continued, or iptables broken, ssh must still work
        # #

        my $must_be_same    = ( $exit and !$case->{all} ) ? 1 : 0;
        my $expect          = $must_be_same ? 'same' : 'not locked out';
        my $is_ok           = $must_be_same ? $status eq 'same' : $status ne 'locked out';
        ( my $failed        = _file_read( $fake_failed ) ) =~ s/\s+\z//;

        Test::More::ok( $is_ok, "$name; step $step of $steps_i fails, " . ( $must_be_same ? "old firewall is put back" : "admin is not locked out" ) );
        Test::More::note(
            _field_note( 'Failed', $failed . ( $case->{all} ? "\nand every command after it" : '' ) ) . "\n" .
            _field_note( 'Exit', $exit ) . "\n" .
            _field_note(
                'Firewall',
                "Expect:    $expect\nActual:    $status",
            ) . "\n" .
            _field_note( 'Rules', $status eq 'open' ? 'none left' : _rules_changed( $before, $rules ) ) . "\n" .
            _field_note( 'Printed', _printed( $printed ) ) . "\n" .
            " \n\n"
        );

        _reset( %{ $case->{settings} } )
            if $status ne "same";
    }
}

# #
#   Rollback › Core › Summary (Output)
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
#   Rollback › Core › Text Colors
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
