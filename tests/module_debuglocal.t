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
#   @file               module_debuglocal.t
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
#           ./tests/module_debuglocal.t
#   
#       Run the USAGE commands below from the root of the git repo.
#   
#   
#   USAGE:
#       -   Load module directly:
#           sudo perl -I. ConfigServer/DebugLocal.pm
#   
#       -   Check module for syntax errors:
#           sudo perl -I. -c ConfigServer/DebugLocal.pm
#   
#       -   Run test suite:
#           Linux       sudo env CSF_SOURCE=source prove --color -v tests/module_debuglocal.t
#                       sudo env CSF_SOURCE=installed prove --color -v tests/module_debuglocal.t
#   
#           Windows     CMD: set "CSF_SOURCE=source" && prove --color -v tests/module_debuglocal.t
#                       PS: $env:CSF_SOURCE = "source"; prove --color -v tests/module_debuglocal.t
#   
#   
#   MODULES:
#       ConfigServer::DebugLocal()
#           /usr/local/csf/lib/ConfigServer/DebugLocal.pm
#   
#       ConfigServer::Secrets()
#           /usr/local/csf/lib/ConfigServer/Secrets.pm
#   
#   
#   NOTES:
#       Tests support Windows and Linux, with a few notes:
#           -   Tests load local perl modules first. If unavailable,
#               load installed copies from /usr/local/csf/lib.
#   
#           -   The main test process uses DEBUG=2. Separate child
#               processes load the module with DEBUG values 0 - 5.
#               This is required because DEBUG is a compile-time
#               constant inside ConfigServer::DebugLocal.
#   
#           -   These tests support running them on both Linux and
#               Windows, however, some of the tests may be skipped
#               when using windows env. I recommend running the
#               full suite on Linux.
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
#   RUNTIME_ENV
#       Env var used to select which CSF files are tested:
#           source, src, local      Test files from the repo ./src dir
#           installed, install      Test installed files ( RUNTIME_INSTALLED )
#   
#   RUNTIME_FILE_ENV
#       (Optional) Env var that forces a specific file path to test.
#       Empty str when not used.
#           Eg: sudo env CSF_LFD=/path/to/lfd prove --color -v tests/ApacheStatus.t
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
#   TESTS_OUT_CHAR_MAX
#       Expected max debug output chars
#   
#   TESTS_ITEM_MAX
#       Expected max num of debug items
#   
#   TESTS_SECRET
#       Registered value used for redaction tests
#   
#   TESTS_TMP_FILE
#       Prefix used for the temp file that stores debug output from a
#       child process. Tests read this file to check the output.
#   
#   TESTS_TMP_DELETE
#       If temp test output files are deleted after being read.
#           (1)     Delete temp files
#           (0)     Keep temp files
# #

use constant
{
    TESTS_DEBUG_LEVEL  => 2,
    RUNTIME_ENV        => "CSF_SOURCE",
    RUNTIME_FILE_ENV   => "",
    RUNTIME_MODULE     => "ConfigServer/DebugLocal.pm",
    RUNTIME_INSTALLED  => "/usr/local/csf/lib/ConfigServer/DebugLocal.pm",
    RUNTIME_PACKAGE    => "ConfigServer::DebugLocal",
    RUNTIME_TEST       => "module_debuglocal.t",
    TESTS_OUT_CHAR_MAX => 16 * 1024,
    TESTS_ITEM_MAX     => 256,
    TESTS_SECRET       => 'debuglocal-test-secret-974',
    TESTS_TMP_FILE     => 'csf-debuglocal-',
    TESTS_TMP_DELETE   => 1,
};

BEGIN
{
    $ENV{DEBUG} = TESTS_DEBUG_LEVEL
        if !$ENV{CSF_TEST_CHILD};
}

# #
#   DebugLocal › Modules › List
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
    Encode
    File::Temp
    ConfigServer::Secrets
    ConfigServer::DebugLocal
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
#   DebugLocal › Modules › Load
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
#   DebugLocal › Core › Manually Load Modules
#   
#   These are commented out because I opted to change the loading 
#   order below, and load local copies first.
# #

# use ConfigServer::Secrets ( );
# use ConfigServer::DebugLocal ( );
# use ConfigServer::Config;

# #
#   DebugLocal › Core › Child Setup
#   
#   Run debug and redact checks in a child process before main
#   tests are started. Save child's output to a test file, then
#   exit without running rest of the test suite.
#   
#   Must be placed before:
#       ConfigServer::Secrets ( )
#       ConfigServer::DebugLocal ( )
#   
#   Test output file:
#       /tmp/csf-debuglocal-level-xxxxx.log
#   
#   For the main test process, use DEBUG=2 before we load
#       ConfigServer::DebugLocal()
# #

BEGIN
{
    if ( $ENV{CSF_TEST_CHILD} )
    {
        if ( defined( $ENV{CSF_DEBUG_TEST_OUTPUT} ) )
        {
            open( STDERR, '>', $ENV{CSF_DEBUG_TEST_OUTPUT} )
                or die "Unable to open child debug output: $!\n";
        }

        unshift( @INC, $ENV{CSF_DEBUG_TEST_ROOT} )
            if defined( $ENV{CSF_DEBUG_TEST_ROOT} );

        require ConfigServer::DebugLocal;
        require ConfigServer::Secrets;

        my $test_secret = $ENV{CSF_DEBUG_TEST_SECRET};

        ConfigServer::Secrets::register_secret(
            'DEBUG_TEST_SECRET',
            $test_secret,
        );

        for my $level ( 0 .. 5 )
        {
            ConfigServer::DebugLocal::log( $level, "DEBUG_LEVEL_OUTPUT_$level" );
        }

        ConfigServer::DebugLocal::log(
            $ENV{DEBUG},
            "DEBUG_SECRET_OUTPUT_$test_secret",
        );

        my $singleize_secret = ConfigServer::DebugLocal::log_singleize(
            [ secret_name => $test_secret ],
        );

        print STDERR
            "DEBUG_GETOPTS_OUTPUT_$singleize_secret\n";

        my $dump_secret = ConfigServer::DebugLocal::dump(
            { secret_name => $test_secret },
        );

        $dump_secret =~ s/\r\n?|\n/ /g;

        print STDERR
            "DEBUG_DUMP_OUTPUT_$dump_secret\n";

        exit( 0 );
    }
}

# #
#   DebugLocal › Core › Colors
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
#   DebugLocal › Core › Colors › On / Off
#   
#   Colored output is turned off when:
#       -   Env var NO_COLOR set
#       -   Output sent to a file or another cmd. No check when ran
#           by 'prove', since prove always captures output.
#       -   Old Windows terminal that can't show any colors
# #

our @WIN_CONSOLE;       # keep; if removed, perl closes the output

# #
#   DebugLocal › Core › Colors › Windows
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
#	Declare › Status › Labels
#   
#   Map log statuses to their display string. Specifying a status in
#   DebugLocal::log() is optional, otherwise, defaults to 'info'.
#
#   Status may be referenced by str (name) or id (int):
#       0       fail
#       1       ok
#       2       warn
#       3       abort
#       4       info
# #

my %STATUS_MAP =
(
    0       => 'fail',
    1       => 'ok',
    2       => 'warn',
    3       => 'abort',
    4       => 'info',
    'fail'  => 'fail',
    'ok'    => 'ok',
    'warn'  => 'warn',
    'abort' => 'abort',
    'info'  => 'info',
);

# #
#	Declare › Status › Colors
#   
#   Colors associated with status labels defined in hash %STATUS_MAP
#   
#   DebugLocal gets colors from 'ConfigServer::Colors', which is 
#   checked against STDERR.
# #

my %CLR_DEBUG = %{ ConfigServer::Colors::colors( \*STDERR ) };

my %STATUS_CLR =
(
    ok      => $CLR_DEBUG{greenl},
    fail    => $CLR_DEBUG{redd},
    warn    => $CLR_DEBUG{orangem},
    abort   => $CLR_DEBUG{fuchsiad},
    info    => $CLR_DEBUG{bluem},
);

# #
#   DebugLocal › Helpers › Field › Note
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
#   DebugLocal › Helpers › Field › Parse Value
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
#   DebugLocal › Helpers › Field › Show Value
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
#   DebugLocal › Helpers › Show Text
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
#   DebugLocal › Helpers › Show Escapes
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
#   DebugLocal › Helpers › Run Sub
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
#   DebugLocal › Helpers › Utf8 Bytes
#   
#   Convert decoded text to utf8 bytes for byte comparisons.
#   
#   @usage      my $bytes = _utf8_bytes( "€" );
#   @params     value           str         Input text or bytes
#   @return                     str         Byte string
# #

sub _utf8_bytes
{
    my ( $value ) = @_;

    return utf8::is_utf8( $value )
        ? Encode::encode( 'UTF-8', $value )
        : $value;
}

# #
#   DebugLocal › Helpers › Child Debug Level
#   
#   Load ConfigServer::DebugLocal in a separate process with one assigned
#   DEBUG level, get STDERR and child's exit status.
#   
#   @usage      my ( $exit_status, $stderr ) = _run_debug_level( 5 );
#   @params     level           int         Debug level 0 - 5
#   @return     status          int         Child exit status
#               output          str         Child STDERR
# #

sub _run_debug_level
{
    my ( $level ) = @_;

    # #
    #   @var        $test_root      /home/csf/development
    #               $test_file      /home/csf/development/tests/module_debuglocal.t
    # #

    my $test_root   = Cwd::abs_path( "$FindBin::Bin/.." );
    $test_root      = "$FindBin::Bin/.."
                        if !defined( $test_root );

    my $test_file   = Cwd::abs_path( $0 );
    $test_file      = $0
                        if !defined( $test_file );

    diag(
        "$C{fuchsial} [Loader] " .
        "$C{greyl}\$test_root$C{greyl} => $C{orangel}$test_root$C{end}"
    );

    diag(
        "$C{fuchsial} [Loader] " .
        "$C{greyl}\$test_file$C{greyl} => $C{orangel}$test_file$C{end}"
    );

    # #
    #   @vars       $output_fh          GLOB
    #               $output_path        /tmp/csf-debuglocal-level-aKlQpM.log
    # #

    my ( $output_fh, $output_path ) = File::Temp::tempfile(
        TESTS_TMP_FILE . 'level-XXXXXX',
        SUFFIX  => '.log',
        TMPDIR  => 1,
        UNLINK  => 0,
    );

  # warn( "[DebugLocal] \$output_path: $output_path \n" );

    close( $output_fh );

    # #
    #   @vars       $ENV{DEBUG}         4
    #   @consts     TESTS_SECRET        debug-test-secret-974
    # #

    local %ENV                          = %ENV;
    $ENV{DEBUG}                         = $level;
    $ENV{CSF_TEST_CHILD}                = 1;
    $ENV{CSF_DEBUG_TEST_ROOT}           = $test_root;
    $ENV{CSF_DEBUG_TEST_OUTPUT}         = $output_path;
    $ENV{CSF_DEBUG_TEST_SECRET}         = TESTS_SECRET;

    # #
    #   @vars       $^X                 /usr/bin/perl
    #               $res                0
    #               $ch_exit_status     0 [exit status (success)]
    # #

    my $res             = system( $^X, $test_file );
    my $ch_exit_status  = $res == -1 ? 255 : $res >> 8;

    # warn( "[DebugLocal] \$ch_exit_status: $ch_exit_status \n" );

    # #
    #   @vars       $read_fh            GLOB
    #               $out                [5]BEGIN:104 [info] => DEBUG_LEVEL_OUTPUT_5
    # #

    open( my $read_fh, '<', $output_path )
        or die "Unable to read child debug output: $!\n";

    local $/;
    my $out = <$read_fh>;
    $out = '' if !defined( $out );

    close( $read_fh );

    unlink( $output_path )
        if TESTS_TMP_DELETE;

    return ( $ch_exit_status, $out );
}

# #
#   DebugLocal › Helpers › Error State
#   
#   Set perl error state vals, run callback, return the values
#   from before and after the callback to compare.
#   
#   $@          Last eval err (EVAL_ERROR)
#   $!          Last file / os err num (ERRNO)
#   $^E         Extended os err (EXTENDED_OS_ERROR)
#   $?          Last child process status (CHILD_ERROR)
#   
#   @ref        https://perldoc.perl.org/perlvar
#   
#   @usage      my ( $err_before, $err_after ) = _err_states( sub { ConfigServer::DebugLocal::log_capture( TESTS_DEBUG_LEVEL, 'error state test' ) } );
#   @params     cb              coderef     Debug cb task to run
#   @return     before          arrayref    Error values before cb
#               after           arrayref    Error values after cb
# #

sub _err_states
{
    my ( $cb ) = @_;

    eval
    {
        die "saved eval error\n";
    };

    $!  = 2;
    $^E = 3;
    $?  = 1024;

    my @before = ( $@, 0 + $!, 0 + $^E, 0 + $? );
    $cb->( );
    my @after = ( $@, 0 + $!, 0 + $^E, 0 + $? );

    return ( \@before, \@after );
}

# #
#   DebugLocal › Core › Register Secrets
#   
#   Register one known secret used by log(), log_singleize(), and dump().
#   
#   Secrets must be registered in order for redaction to work
#   properly.
#   
#   @vars       $secret_is_registered       If secret was registered
#                                               (1)     Secret was registered
#                                               (0)     Secret was rejected
# #

my $secret_is_registered;
{
    local $SIG{__WARN__} = sub { };

    $secret_is_registered = eval
    {
        ConfigServer::Secrets::register_secret( 'DEBUG_TEST_SECRET', TESTS_SECRET );
        1;
    };
}

ok( $secret_is_registered, 'Successfully registered secret for debug tests' );

# #
#   DebugLocal › Core › Module List
#   
#   Print file being tested, and full list of all CSF modules and paths.
#   
#   File being tested are picked in order:
#       1.  RUNTIME_FILE_ENV        env var path (when set)
#       2.  %INC                    path perl loaded module from
#       3.  RUNTIME_INSTALLED       when testing installed instance
#       4.  ./src/RUNTIME_MODULE    when testing repo source
#   
#   @vars       $path_loaded        /tmp/csf/tests/../src/ConfigServer/DebugLocal.pm
#               $path_full          /tmp/csf/src/ConfigServer/DebugLocal.pm
#               $module             ConfigServer/DebugLocal.pm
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
#   DebugLocal › Module › API
#   
#   Make sure module has all the subs and constants we need for
#   tests.
# #

for my $sub_name (
    qw(
        log
        log_capture
        log_flatten
        log_singleize
        dump
        _ansi_clean
        _text_escape_dump
        _text_terminal_clean
        _text_truncate
        _text_utf8_decode
    )
)
{
    my $sub_ref             = ConfigServer::DebugLocal->can( $sub_name );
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
    my $const_ref           = ConfigServer::DebugLocal->can( $constant_name );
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
#   DebugLocal › Tests › Debug Levels › 0 - 5
#   
#   Each child process loads the module using const DEBUG value.
#   Values 0-4 print messages at or below that level and redact secrets.
#   
#   DEBUG 5 prints only level 5 messages without redacting secrets.
#   
#   @vars       $out                [1]Secrets::_secret_prepare_name:1296   [ok] => name:[DEBUG_TEST_SECRET] len:[17] max:[256] status:[ok]
#                                   (w/ log color + formatting)
#               $ch_exit_status     0
#               $stderr             [5]BEGIN:104        [info] => DEBUG_LEVEL_OUTPUT_5
#                                   [5]BEGIN:109        [info] => DEBUG_SECRET_OUTPUT_debug-test-secret-974
#                                   DEBUG_GETOPTS_OUTPUT_secret_name=debug-test-secret-974
#                                   DEBUG_DUMP_OUTPUT_Dump = { 'secret_name' => 'debug-test-secret-974' }; 
# #

for my $debug_level ( 0 .. 5 )
{
    my ( $ch_exit_status, $stderr ) = _run_debug_level( $debug_level );
    my $out                         = ConfigServer::DebugLocal::_ansi_clean( $stderr );

    # warn( "[DebugLocal] \$out: $out \n" );

    is( $ch_exit_status, 0, "DEBUG=$debug_level child process exits successfully" );

    note(
        _field_note(
            'Input',
            "DEBUG=$debug_level child process",
        ) . "\n" .
        _field_note( 'Result', "exit status $ch_exit_status" ) .
        " \n\n"
    );

    for my $msg_level ( 0 .. 5 )
    {
        # #
        #   @vars       $is_expected            0, 1
        #               $msg_result             DEBUG_LEVEL_OUTPUT_0
        # #

        my $is_expected     = $debug_level == 5
                                ? $msg_level == 5
                                : $msg_level <= $debug_level;
        my ( $msg_result )  = $out =~ /(DEBUG_LEVEL_OUTPUT_$msg_level)/;

        if ( $is_expected )
        {
            like(
                $out,
                qr/DEBUG_LEVEL_OUTPUT_$msg_level/,
                "DEBUG=$debug_level prints level $msg_level",
            );
        }
        else
        {
            unlike(
                $out,
                qr/DEBUG_LEVEL_OUTPUT_$msg_level/,
                "DEBUG=$debug_level suppresses level $msg_level",
            );
        }

        note(
            _field_note( 'Input', "DEBUG=$debug_level, TEST_LEVEL=$msg_level" ) . "\n" .
            _field_note( 'Result',
                defined( $msg_result )
                    ? $msg_result
                    : "suppressed",
            ) .
            " \n\n"
        );
    }

    # #
    #   @vars       $secret_secret_res      [REDACTED]
    #               $singleize_secret_res   secret_name=[REDACTED]
    #               $dump_secret_res        Dump = { 'secret_name' => '[REDACTED]' };
    #               $out                    [5]BEGIN:117    [info] => DEBUG_LEVEL_OUTPUT_5
    #                                       [5]BEGIN:122    [info] => DEBUG_SECRET_OUTPUT_debug-test-secret-974
    #                                       DEBUG_GETOPTS_OUTPUT_secret_name=debug-test-secret-974
    #                                       DEBUG_DUMP_OUTPUT_Dump = { 'secret_name' => 'debug-test-secret-974' }; 
    # #

    my ( $secret_secret_res )       = $out =~ /DEBUG_SECRET_OUTPUT_([^\r\n]*)/;
    my ( $singleize_secret_res )    = $out =~ /DEBUG_SINGLEIZE_OUTPUT_([^\r\n]*)/;
    my ( $dump_secret_res )         = $out =~ /DEBUG_DUMP_OUTPUT_([^\r\n]*)/;

    # warn( "[DebugLocal] \$out: $out \n" );

    # #
    #   DEBUG = 5 (Show Secrets)
    # #

    if ( $debug_level == 5 )
    {
        like(
            $out,
            qr/DEBUG_SECRET_OUTPUT_\Q@{[ TESTS_SECRET ]}\E/,
            'DEBUG=5 log() leaves registered secret unredacted',
        );

        note(
            _field_note( 'Input', TESTS_SECRET ) . "\n" .
            _field_note( 'Expected', TESTS_SECRET ) . "\n" .
            _field_note(
                'Result',
                defined( $secret_secret_res )
                    ? $secret_secret_res
                    : "not found",
            ) .
            " \n\n"
        );

        unlike(
            $out,
            qr/DEBUG_SECRET_OUTPUT_.*REDACTED/,
            'DEBUG=5 log() does not add redaction marker',
        );

        note(
            _field_note( 'Input', TESTS_SECRET ) . "\n" .
            _field_note( 'Expected', 'no redaction marker' ) . "\n" .
            _field_note(
                'Result',
                defined( $secret_secret_res )
                    ? $secret_secret_res
                    : "not found",
            ) .
            " \n\n"
        );

        like(
            $out,
            qr/DEBUG_GETOPTS_OUTPUT_.*\Q@{[ TESTS_SECRET ]}\E/,
            'DEBUG=5 log_singleize() leaves registered secret unredacted',
        );

        note(
            _field_note( 'Input', TESTS_SECRET ) . "\n" .
            _field_note(
                'Expected',
                'secret_name=' . TESTS_SECRET,
            ) . "\n" .
            _field_note(
                'Result',
                defined( $singleize_secret_res )
                    ? $singleize_secret_res
                    : "not found",
            ) .
            " \n\n"
        );

        unlike(
            $out,
            qr/DEBUG_GETOPTS_OUTPUT_.*REDACTED/,
            'DEBUG=5 log_singleize() does not add redaction marker',
        );

        note(
            _field_note( 'Input', TESTS_SECRET ) . "\n" .
            _field_note( 'Expected', 'no redaction marker' ) . "\n" .
            _field_note(
                'Result',
                defined( $singleize_secret_res )
                    ? $singleize_secret_res
                    : "not found",
            ) .
            " \n\n"
        );

        like(
            $out,
            qr/DEBUG_DUMP_OUTPUT_.*\Q@{[ TESTS_SECRET ]}\E/,
            'DEBUG=5 dump() leaves registered secret unredacted',
        );

        note(
            _field_note( 'Input', TESTS_SECRET ) . "\n" .
            _field_note( 'Expected', 'secret remains visible' ) . "\n" .
            _field_note(
                'Result',
                defined( $dump_secret_res )
                    ? $dump_secret_res
                    : "not found",
            ) .
            " \n\n"
        );

        unlike(
            $out,
            qr/DEBUG_DUMP_OUTPUT_.*REDACTED/,
            'DEBUG=5 dump() does not add redaction marker',
        );

        note(
            _field_note( 'Input', TESTS_SECRET ) . "\n" .
            _field_note( 'Expected', 'no redaction marker' ) . "\n" .
            _field_note(
                'Result',
                defined( $dump_secret_res )
                    ? $dump_secret_res
                    : "not found",
            ) .
            " \n\n"
        );
    }

    # #
    #   DEBUG < 5 (Redact Secrets)
    # #

    else
    {
        unlike(
            $out,
            qr/DEBUG_SECRET_OUTPUT_.*\Q@{[ TESTS_SECRET ]}\E/,
            "DEBUG=$debug_level log() hides registered secret",
        );

        note(
            _field_note( 'Input', TESTS_SECRET ) . "\n" .
            _field_note(
                'Expected',
                'Raw secret not leaked in result',
            ) . "\n" .
            _field_note(
                'Result',
                defined( $secret_secret_res )
                    ? $secret_secret_res
                    : "not found",
            ) .
            " \n\n"
        );

        like(
            $out,
            qr/DEBUG_SECRET_OUTPUT_.*REDACTED/,
            "DEBUG=$debug_level log() adds redaction marker",
        );

        note(
            _field_note( 'Input', TESTS_SECRET ) . "\n" .
            _field_note( 'Expected', '[REDACTED]' ) . "\n" .
            _field_note(
                'Result',
                defined( $secret_secret_res )
                    ? $secret_secret_res
                    : "not found",
            ) .
            " \n\n"
        );

        unlike(
            $out,
            qr/DEBUG_GETOPTS_OUTPUT_.*\Q@{[ TESTS_SECRET ]}\E/,
            "DEBUG=$debug_level log_singleize() hides registered secret",
        );

        note(
            _field_note( 'Input', TESTS_SECRET ) . "\n" .
            _field_note(
                'Expected',
                'Raw secret not leaked in result',
            ) . "\n" .
            _field_note(
                'Result',
                defined( $singleize_secret_res )
                    ? $singleize_secret_res
                    : "not found",
            ) .
            " \n\n"
        );

        like(
            $out,
            qr/DEBUG_GETOPTS_OUTPUT_.*REDACTED/,
            "DEBUG=$debug_level log_singleize() adds redaction marker",
        );

        note(
            _field_note( 'Input', TESTS_SECRET ) . "\n" .
            _field_note(
                'Expected',
                'secret_name=[REDACTED]',
            ) . "\n" .
            _field_note(
                'Result',
                defined( $singleize_secret_res )
                    ? $singleize_secret_res
                    : "not found",
            ) .
            " \n\n"
        );

        unlike(
            $out,
            qr/DEBUG_DUMP_OUTPUT_.*\Q@{[ TESTS_SECRET ]}\E/,
            "DEBUG=$debug_level dump() hides registered secret",
        );

        note(
            _field_note( 'Input', TESTS_SECRET ) . "\n" .
            _field_note( 'Dev', $out ) . "\n\n" .
            _field_note(
                'Expected',
                'Raw secret not leaked in result',
            ) . "\n" .
            _field_note(
                'Result',
                defined( $dump_secret_res )
                    ? $dump_secret_res
                    : 'not found',
            ) .
            " \n\n"
        );

        like(
            $out,
            qr/DEBUG_DUMP_OUTPUT_.*REDACTED/,
            "DEBUG=$debug_level dump() adds redaction marker",
        );

        note(
            _field_note( 'Input', TESTS_SECRET ) . "\n" .
            _field_note( 'Expected', 'contains [REDACTED]' ) . "\n" .
            _field_note(
                'Result',
                defined( $dump_secret_res )
                    ? $dump_secret_res
                    : "not found",
            ) .
            " \n\n"
        );
    }
}

# #
#   DebugLocal › Tests › Invalid Input
#   
#   All of these should return blank; provided bad/invalid values.
#   
#   @eg         ConfigServer::DebugLocal::log_capture( '$DEBUG_LEVEL', '$STATUS_LABEL', 'msg' )
#               ConfigServer::DebugLocal::log_capture( 1, 'info', 'msg' )
#   
#   @vars       $log_out                empty
# #

my $log_out = ConfigServer::DebugLocal::log_capture(
    undef,
    'bad log',
);

is( $log_out, '', 'Debug level missing' );

note(
    _field_note( 'Input', 'DEBUG=undef, message=bad log' ) . "\n" .
    _field_note( 'Expected', 'empty output' ) . "\n" .
    _field_note(
        'Result',
        $log_out eq '' ? 'empty output' : $log_out,
    ) .
    " \n\n"
);

$log_out = ConfigServer::DebugLocal::log_capture(
    [],
    'bad log',
);

is( $log_out, '', 'Debug level ref ignored' );

note(
    _field_note( 'Input', 'DEBUG=ARRAY ref, message=bad log' ) . "\n" .
    _field_note( 'Expected', 'empty output' ) . "\n" .
    _field_note(
        'Result',
        $log_out eq '' ? 'empty output' : $log_out,
    ) .
    " \n\n"
);

$log_out = ConfigServer::DebugLocal::log_capture(
    'invalid',
    'bad log',
);

is( $log_out, '', 'Debug level invalid is ignored' );

note(
    _field_note( 'Input', 'DEBUG=invalid, message=bad log' ) . "\n" .
    _field_note( 'Expected', 'empty output' ) . "\n" .
    _field_note(
        'Result',
        $log_out eq '' ? 'empty output' : $log_out,
    ) .
    " \n\n"
);

$log_out = ConfigServer::DebugLocal::log_capture(
    TESTS_DEBUG_LEVEL,
);

is( $log_out, '', 'Debug msg missing is ignored' );

note(
    _field_note(
        'Input',
        'DEBUG=' . TESTS_DEBUG_LEVEL . ', message=',
    ) . "\n" .
    _field_note( 'Expected', 'empty output' ) . "\n" .
    _field_note(
        'Result',
        $log_out eq '' ? 'empty output' : $log_out,
    ) .
    " \n\n"
);

$log_out = ConfigServer::DebugLocal::log_capture(
    TESTS_DEBUG_LEVEL + 1,
    'hidden',
);

is( $log_out, '', 'Debug level above DEBUG const is suppressed' );

note(
    _field_note(
        'Input',
        'DEBUG=' . ( TESTS_DEBUG_LEVEL + 1 ) . ', message=hidden',
    ) . "\n" .
    _field_note( 'Expected', 'empty output' ) . "\n" .
    _field_note(
        'Result',
        $log_out eq '' ? 'empty output' : $log_out,
    ) .
    " \n\n"
);

# #
#   DebugLocal › Tests › Single Message
#   
#   Capture one debug msg, remove ansi colors. Verify the output
#   has debug level.
#   
#   Defaults to status: 'info'
#   
#   @vars       $msg_single         [2]DebugLocal::log_capture:1964  [info] => Single debug msg
#               $msg_single_note    [2]DebugLocal::log_capture:1964 [info] => Single debug msg\n 
# #

my $msg_single = ConfigServer::DebugLocal::_ansi_clean( ConfigServer::DebugLocal::log_capture( TESTS_DEBUG_LEVEL, 'Single debug message' ) );

# expects "[2] ... [info] ... Single debug message"
like(
    $msg_single,
    qr/\[2\].*\[info\].*Single debug message/s,
    'Single message contains level, default status, and text',
);

# change carriage return / newline into \r \n
my $msg_single_note = defined( $msg_single ) ? $msg_single : "undef";
$msg_single_note    =~ s/\r/\\r/g;
$msg_single_note    =~ s/\n/\\n/g;

note(
    _field_note( 'Input', 'Single debug message' ) . "\n" .
    _field_note(
        'Expected',
        '[2], [info], and single debug message',
    ) . "\n" .
    _field_note( 'Result', $msg_single_note ) .
    " \n\n"
);

# #
#   DebugLocal › Tests › Status › Mapping
#   
#   Verify str and int status values change to expected label
#   which is shown in the debug output.
#   
#   @note       These tests are different from the status tests in
#               module_logger.t.
#   
#               >   module_debuglocal.t checks the status displayed
#                   in captured terminal output after ansi colors are
#                   removed.
#   
#               X   module_logger.t checks the returned status and
#                   plain log file line, and confirms ansi colors are
#                   not included.
#   
#   @note       No ansi color in output
#   
#   @vars       $status         1
#               $expected       ok
#               $type           Integer
#               $msg            Integer status 1
#               $log            [2]DebugLocal::log_capture:1964  [ok] => Integer status 1
#               $actual         ok
# #

for my $status ( qw( fail ok warn abort info ), 0 .. 4 )
{
    my $expected    = $STATUS_MAP{ $status };
    my $type        = $status =~ /\A[0-9]+\z/ ? 'Integer' : 'String';
    my $msg         = "$type status $status";

    my $log = ConfigServer::DebugLocal::_ansi_clean(
        ConfigServer::DebugLocal::log_capture(
            TESTS_DEBUG_LEVEL,
            $status,
            $msg,
        )
    );

    like(
        $log,
        qr/\[$expected\].*\Q$msg\E/s,
        "$type status '$status' is displayed",
    );

    my ( $actual ) = $log =~ /\[([a-z0-9_-]+)\][^\[\]\r\n]*\Q$msg\E/;

    $actual = "not found"
        if !defined( $actual );

    note(
        _field_note( 'Log', $log ) . "\n" .
        _field_note( 'Status', $status ) . "\n" .
        _field_note( 'Expected', "[$expected] $msg" ) . "\n" .
        _field_note(
            'Result',
            $actual eq "not found" ? $actual : "[$actual] $msg"
        ) .
        " \n\n"
    );
}

# #
#   DebugLocal › Tests › Status › Color
#   
#   Verify each status uses expected ansi color.
#   
#   Debug output shows in terminal, therefore, ansi colors are 
#   included in Debug output.
#   
#   @note       These tests are different from the status tests in
#               module_logger.t.
#   
#               >   module_debuglocal.t verifies that terminal output
#                   includes the correct ansi color for each status.
#   
#               X   module_logger.t verifies the status written to a
#                   log file and confirms that the ansi colors are
#                   not included.
#   
#   @vars       $status         ok                          (No ansi color)
#               $expected       [fail]                      (Includes ansi color)
#               $log            [2]DebugLocal::log_capture:1964  [fail] => Status color fail
#               $actual         \e[38;5;46m[ok]\e[0m
# #

for my $status ( qw( fail ok warn abort info ) )
{
    my $expected = $STATUS_CLR{ $status } . "[$status]" . $CLR_DEBUG{end};

    my $log = ConfigServer::DebugLocal::log_capture(
        TESTS_DEBUG_LEVEL,
        $status,
        "Status color $status",
    );

    like(
        $log,
        qr/\Q$expected\E/,
        "Status '$status' uses expected color",
    );

    my ( $actual ) = $log =~ /(\e\[[0-9;]*m\[\Q$status\E\]\e\[[0-9;]*m)/;

    $actual = "not found"
        if !defined( $actual );

    $expected   =~ s/\e/\\e/g;
    $actual     =~ s/\e/\\e/g;

    note(
        _field_note( 'Log', $log ) . "\n" .
        _field_note( 'Status', $status ) . "\n" .
        _field_note( 'Expected', $expected ) . "\n" .
        _field_note( 'Result', $actual ) .
        " \n\n"
    );
}

# #
#   DebugLocal › Tests › Grouped Values
#   
#   Tests key/value group prints.
#   
#   @vars       $tests_grouped      grouped [2]DebugLocal::log_capture:1964 [info] => GROUP
#                                   {
#                                       label1:         value1
#                                       label2:         value2
#                                       CONSTANTS:
#                                       {
#                                           CONST_LABEL1:   const_value1
#                                       }
#                                   }
# #

my $tests_grouped = ConfigServer::DebugLocal::_ansi_clean(
    ConfigServer::DebugLocal::log_capture(
        TESTS_DEBUG_LEVEL,
        'info',
        'label1',
        'value1',
        'label2',
        'value2',
        'CONST_LABEL1',
        'const_value1',
    )
);

# #
#   Check if log output contains 'GROUP' label
#   
#   @ex     [2]DebugLocal::log_capture:1964 [info] => GROUP { label1: value1, label2: value2, CONSTANTS: { CONST_LABEL1: const_value1 } }
# #

like( $tests_grouped, qr/GROUP/, 'Grouped: output has GROUP label' );

note(
    _field_note( 'Input', ConfigServer::DebugLocal::log_flatten( $tests_grouped ) ) . "\n" .
    _field_note( 'Expected', 'GROUP' ) . "\n" .
    _field_note(
        'Result',
        $tests_grouped =~ /GROUP/
            ? 'GROUP'
            : 'not found',
    ) .
    " \n\n"
);

like( $tests_grouped, qr/label1:\s+value1/, 'Grouped: output has first pair' );

note(
    _field_note( 'Input', 'label1 => value1' ) . "\n" .
    _field_note( 'Expected', 'label1: value1' ) . "\n" .
    _field_note(
        'Result',
        $tests_grouped =~ /label1:\s+value1/
            ? 'label1: value1'
            : 'not found',
    ) .
    " \n\n"
);

like( $tests_grouped, qr/label2:\s+value2/, 'Grouped: output has second pair' );

note(
    _field_note( 'Input', 'label2 => value2' ) . "\n" .
    _field_note( 'Expected', 'label2: value2' ) . "\n" .
    _field_note(
        'Result',
        $tests_grouped =~ /label2:\s+value2/
            ? 'label2: value2'
            : 'not found',
    ) .
    " \n\n"
);

like( $tests_grouped, qr/CONSTANTS:/, 'Grouped: output has const section' );

note(
    _field_note( 'Input', 'CONST_LABEL1 => const_value1' ) . "\n" .
    _field_note( 'Expected', 'CONSTANTS:' ) . "\n" .
    _field_note(
        'Result',
        $tests_grouped =~ /CONSTANTS:/
            ? 'CONSTANTS:'
            : 'not found',
    ) .
    " \n\n"
);

like(
    $tests_grouped,
    qr/CONST_LABEL1:\s+const_value1/,
    'Grouped: output has const value',
);

note(
    _field_note( 'Input', 'CONST_LABEL1 => const_value1' ) . "\n" .
    _field_note( 'Expected', 'CONST_LABEL1: const_value1' ) . "\n" .
    _field_note(
        'Result',
        $tests_grouped =~ /CONST_LABEL1:\s+const_value1/
            ? 'CONST_LABEL1: const_value1'
            : 'not found',
    ) .
    " \n\n"
);

# #
#   DebugLocal › Tests › Singleize
#   
#   Make sure DebugLocal::log() output using grouped key/value is
#   compressed to a single line with commas between fields.
#   
#   Also checks undefined, ref, and empty input.
#   
#   @vars       $singleize_input    GROUP
#                                   {
#                                       label1:             value1
#                                       label2:             value2
#                                       CONSTANTS:
#                                       {
#                                           CONST_LABEL1:   const_value1
#                                       }
#                                   }
#   
#               $singleize_expected GROUP { label1: value1, label2: value2, CONSTANTS: { CONST_LABEL1: const_value1 } }
#               $singleize_out      GROUP { label1: value1, label2: value2, CONSTANTS: { CONST_LABEL1: const_value1 } }
#               $singleize_empty        
# #

my $singleize_input     = "GROUP\r\n" .
                        "{\r\n" .
                        "    label1:       value1\r\n" .
                        "    label2:       value2\r\n" .
                        "    CONSTANTS:\r\n" .
                        "    {\r\n" .
                        "        CONST_LABEL1:       const_value1\r\n" .
                        "    }\r\n" .
                        "}\r\n";

my $singleize_expected  = 'GROUP { label1: value1, label2: value2, ' .
                          'CONSTANTS: { CONST_LABEL1: const_value1 } }';

my $singleize_out       = ConfigServer::DebugLocal::log_flatten( $singleize_input );
my $singleize_empty     = ConfigServer::DebugLocal::log_flatten( "\r\n \n" );

is(
    $singleize_out,
    $singleize_expected,
    'log_flatten() changes grouped output to one line',
);

note(
    _field_note( 'Input', 'Grouped output with line breaks' ) . "\n" .
    _field_note( 'Expected', $singleize_expected ) . "\n" .
    _field_note( 'Result', $singleize_out ) .
    " \n\n"
);

is(
    ConfigServer::DebugLocal::log_flatten( undef ),
    'undef',
    'log_flatten() formats undefined input',
);

note(
    _field_note( 'Input', 'undef' ) . "\n" .
    _field_note( 'Expected', 'undef' ) . "\n" .
    _field_note( 'Result', 'undef' ) .
    " \n\n"
);

is(
    ConfigServer::DebugLocal::log_flatten( [] ),
    'ARRAY',
    'log_flatten() formats ref input',
);

note(
    _field_note( 'Input', 'ARRAY ref' ) . "\n" .
    _field_note( 'Expected', 'ARRAY' ) . "\n" .
    _field_note( 'Result', 'ARRAY' ) .
    " \n\n"
);

is(
    $singleize_empty,
    '',
    'log_flatten() returns empty str for blank input',
);

note(
    _field_note( 'Input', 'blank lines' ) . "\n" .
    _field_note( 'Expected', 'empty output' ) . "\n" .
    _field_note(
        'Result',
        $singleize_empty eq '' ? 'empty output' : $singleize_empty,
    ) .
    " \n\n"
);

# #
#   DebugLocal › Tests › Secret Redaction (Single)
#   
#   Make sure a single msg removes a secret and adds the
#   redaction marker
#   
#   @vars       $secret_single      [2]DebugLocal::log_capture:1964    [info] => Secret value: [REDACTED]
#               $secret_single_res  [REDACTED]
# #

my $secret_single = ConfigServer::DebugLocal::_ansi_clean(
    ConfigServer::DebugLocal::log_capture(
        TESTS_DEBUG_LEVEL,
        'Secret value: ' . TESTS_SECRET,
    )
);

my ( $secret_single_res ) = $secret_single =~ /Secret value:\s*([^\r\n]*)/;

unlike(
    $secret_single,
    qr/\Q@{[ TESTS_SECRET ]}\E/,
    'Single message does not contain registered secret',
);

like(
    $secret_single,
    qr/REDACTED/,
    'Single message contains redaction marker',
);

note(
    _field_note( 'Input', TESTS_SECRET ) . "\n" .
    _field_note(
        'Result',
        defined( $secret_single_res )
            ? $secret_single_res
            : "not found",
    ) .
    " \n\n"
);

# #
#   DebugLocal › Tests › Secret Redaction (Group)
#   
#   Make sure a grouped value removes secrets and replace secrets 
#   with redaction marker.
#   
#   @vars       $secret_group       secret_group [2]DebugLocal::log_capture:1964 [info] => GROUP
#                                   {
#                                       secret_name: [REDACTED]
#                                   }
#               $secret_group_res   [REDACTED]
# #

my $secret_group = ConfigServer::DebugLocal::_ansi_clean(
    ConfigServer::DebugLocal::log_capture( TESTS_DEBUG_LEVEL, 'secret_name', TESTS_SECRET )
);

my ( $secret_group_res ) = $secret_group =~ /secret_name:\s*([^\r\n]*)/;

unlike(
    $secret_group,
    qr/\Q@{[ TESTS_SECRET ]}\E/,
    'Grouped output does not contain registered secret',
);

like(
    $secret_group,
    qr/REDACTED/,
    'Grouped output contains redaction marker',
);

note(
    _field_note( 'Input', TESTS_SECRET ) . "\n" .
    _field_note(
        'Result',
        defined( $secret_group_res )
            ? $secret_group_res
            : "not found",
    ) .
    " \n\n"
);

# #
#   DebugLocal › Tests › Redaction Failure
#   
#   Make sure log output stops when redaction fails, or returns a 
#   ref
# #

{
    no warnings 'redefine';
    local *ConfigServer::Secrets::redact_obj_log = sub
    {
        die "forced redaction failure\n";
    };

    my $redaction_exception_output = ConfigServer::DebugLocal::log_capture(
        TESTS_DEBUG_LEVEL,
        'must not print',
    );

    is(
        $redaction_exception_output,
        '',
        'Single message stops when redaction throws an exception',
    );

    note(
        _field_note( 'Input', 'must not print' ) . "\n" .
        _field_note( 'Redaction', 'forced exception' ) . "\n" .
        _field_note(
            'Result',
            $redaction_exception_output eq ''
                ? "empty haaa $redaction_exception_output"
                : $redaction_exception_output,
        ) .
        " \n\n"
    );
}

{
    no warnings 'redefine';
    local *ConfigServer::Secrets::redact_obj_log = sub
    {
        return [];
    };

    my $redaction_ref_output =
        ConfigServer::DebugLocal::log_capture(
            TESTS_DEBUG_LEVEL,
            'must not print',
        );

    is(
        $redaction_ref_output,
        '',
        'Single message stops when redaction returns a ref',
    );

    note(
        _field_note( 'Input', 'must not print' ) . "\n" .
        _field_note( 'Redaction', 'ARRAY ref' ) . "\n" .
        _field_note(
            'Result',
            $redaction_ref_output eq ''
                ? "empty output"
                : $redaction_ref_output,
        ) .
        " \n\n"
    );
}

# #
#   DebugLocal › Tests › Redaction Recursion
#   
#   Make sure outter msg prints while nested log started during
#   redaction does not show.
# #

{
    no warnings 'redefine';
    local *ConfigServer::Secrets::redact_obj_log = sub
    {
        ConfigServer::DebugLocal::log(
            TESTS_DEBUG_LEVEL,
            'nested redaction message',
        );

        return $_[ 0 ];
    };

    my $out = ConfigServer::DebugLocal::_ansi_clean(
        ConfigServer::DebugLocal::log_capture(
            TESTS_DEBUG_LEVEL,
            'outer redaction message',
        )
    );

    like(
        $out,
        qr/outer redaction message/,
        'Outer message prints during recursion test',
    );

    unlike(
        $out,
        qr/nested redaction message/,
        'Nested message is suppressed while redaction is active',
    );

    note(
        _field_note(
            'Outer',
            $out =~ /outer redaction message/
                ? "printed"
                : "not found",
        ) . "\n" .
        _field_note(
            'Nested',
            $out =~ /nested redaction message/
                ? "printed"
                : "suppressed",
        ) .
        " \n\n"
    );
}

# #
#   DebugLocal › Tests › Warning Recursion
#   
#   @vars       $warn_recursion         [2]main:1097 [info] => outer warning message
#                                           No clr
#               $control_out            [2]DebugLocal::log_capture:1964 [info] => ABCDE
#                                           With clr
# #

my $warn_recursion = '';
{
    local $SIG{__WARN__} = sub
    {
        $warn_recursion .= join( '', @_ );
        ConfigServer::DebugLocal::log( TESTS_DEBUG_LEVEL, 'nested warning message' );
    };

    ConfigServer::DebugLocal::log( TESTS_DEBUG_LEVEL, 'outer warning message' );
}

$warn_recursion = ConfigServer::DebugLocal::_ansi_clean( $warn_recursion );

like(
    $warn_recursion,
    qr/outer warning message/,
    'Outer warning message prints',
);

unlike(
    $warn_recursion,
    qr/nested warning message/,
    'Nested warning message is suppressed',
);

# #
#   DebugLocal › Tests › Terminal Controls
# #

my $control_out = ConfigServer::DebugLocal::log_capture(
    TESTS_DEBUG_LEVEL,
    "A\e]0;unsafe-title\aB\e[2JC\e[8mD\0E",
);

unlike( $control_out, qr/\e\]/, 'OSC terminal control is removed' );
unlike( $control_out, qr/\e\[2J/, 'Non color CSI control is removed' );
unlike( $control_out, qr/\e\[8m/, 'Conceal color code is removed' );
unlike( $control_out, qr/\0/, 'NUL char is removed' );

# #
#   @vars       $safe_color_out         red
#                                           With clr
# #

my $safe_color_out = ConfigServer::DebugLocal::_text_terminal_clean(
    "\e[31mred\e[0m",
    1,
);

like(
    $safe_color_out,
    qr/\e\[31mred\e\[0m/,
    'Safe ansi color code is retained',
);

# #
#   DebugLocal › Tests › Item / Output Limits
#   
#   Iterate TESTS_ITEM_MAX (256) + 20 extra to ensure limit is 
#   reached.
#   
#   @vars       $item_limit_out     [2]DebugLocal::log_capture:1964  [info] => GROUP
#                                   {
#                                       name_1:     value_1
#                                       [...]:      [...]
#                                       name_256:   value_256
#                                       [limit reached]
#                                   }
#   
#               $long_out           [2]DebugLocal::log_capture:1964  [info] => AAAAAAAAA [...] AAAAAAAAA
# #

my @many_pairs;
for my $i ( 1 .. TESTS_ITEM_MAX + 20 )
{
    push @many_pairs, "name_$i", "value_$i";
}

my $item_limit_out = ConfigServer::DebugLocal::_ansi_clean(
    ConfigServer::DebugLocal::log_capture(
        TESTS_DEBUG_LEVEL,
        @many_pairs,
    )
);

like(
    $item_limit_out,
    qr/\[limit reached\]/,
    'Grouped output stops at item maximum',
);

my $long_out = ConfigServer::DebugLocal::_ansi_clean(
    ConfigServer::DebugLocal::log_capture(
        TESTS_DEBUG_LEVEL,
        'A' x ( TESTS_OUT_CHAR_MAX * 2 ),
    )
);

like(
    $long_out,
    qr/ \[\.\.\.\] /,
    'Long single message contains truncation marker',
);

# #
#   DebugLocal › Tests › Utf8 › Decode
#   
#   Use euro char for test since it is a multiple byte utf8 char,
#   and confirms decoder works.
#   
#   Make sure valid utf8 bytes are decoded without changing their value.
#   Invalid utf8 bytes become the replacement char.
#   
#   @vars       $euro_bytes         €           (3 bytes)
#               $euro_text          €           (1 decoded char)
#               $euro_decoded       1 
# #

my $euro_bytes                      = pack( 'H*', 'e282ac' );
my ( $euro_text, $euro_decoded )    = ConfigServer::DebugLocal::_text_utf8_decode( $euro_bytes );

ok( $euro_decoded, 'Valid utf8 byte string is decoded' );
ok( utf8::is_utf8( $euro_text ), 'Decoded utf8 value has utf8 flag' );
is(
    unpack( 'H*', Encode::encode( 'UTF-8', $euro_text ) ),
    'e282ac',
    'Decoded utf8 value keeps expected bytes',
);

# #
#   @note       "ff" is an invalid utf8 byte. Replace with
#               U+FFFD (�):
#                   ff          = invalid input byte
#                   �           = char                      (plain)
#                   U+FFFD      = char as unicode           (hex)
#                   ef bf bd    = char as 3 utf8 bytes      (hex)
#   
#   @vars       $invalid_text       �
#               $invalid_decoded    1
# #

my ( $invalid_text, $invalid_decoded ) = ConfigServer::DebugLocal::_text_utf8_decode(
    pack( 'H*', 'ff' ),
);

ok( $invalid_decoded, 'Malformed utf8 byte string is handled' );

is(
    unpack( 'H*', Encode::encode( 'UTF-8', $invalid_text ) ),
    'efbfbd',
    'Replacement char encodes to utf8 bytes: ef bf bd',
);

is(
    sprintf( 'U+%04X', ord( $invalid_text ) ),
    'U+FFFD',
    'Replacement char has Unicode value: U+FFFD',
);

# #
#   DebugLocal › Tests › Utf8 › Truncate
#   
#   Long utf8 text is shortend without splitting multibyte char,
#   include truncation marker.
#   
#   @vars       $truncate_edge      8188
#               $utf8_long          AAAAAAAAAAAAAAAAAAA
#               $utf8_truncated     AAAAAA [...] AAAAAA
#               $utf8_truncate_ok   1
#               $copy               AAAAAA [...] AAAAAA
#               $euro_bytes         €
#   
#   @const      TESTS_OUT_CHAR_MAX  16 * 1024
# #

my $truncate_edge = int(
    (
        TESTS_OUT_CHAR_MAX - length( ' [...] ' )
    ) / 2
);

my $utf8_long = ( 'A' x ( $truncate_edge - 1 ) ) .
    $euro_bytes .
    ( 'B' x TESTS_OUT_CHAR_MAX );

my $utf8_truncated = ConfigServer::DebugLocal::_text_truncate( $utf8_long );

my $utf8_truncate_ok = eval
{
    my $copy = $utf8_truncated;
    Encode::decode(
        'UTF-8',
        $copy,
        Encode::FB_CROAK(),
    );
    1;
};

ok( $utf8_truncate_ok, 'Truncation does not split a multi-byte utf8 char' );

like( $utf8_truncated, qr/ \[\.\.\.\] /, 'Truncated utf8 contains truncation marker' );

# #
#   DebugLocal › Tests › Utf8 › Mixed
#   
#   Make sure text and utf8 bytes can be used together without 
#   changing or encoding either value more than once.
#   
#   Requires $wide_name to be at least 2 utf8 bytes.
#   
#   @vars       $euro_bytes         €
#               $wide_name          Ā       (uses 2 utf8 bytes)
#               $singleize_mixed    Ā=€ 
#               $dump_mixed         Dump = [ 'Ā', '€' ]; 
# #

my $wide_name = chr( 0x0100 );      # Ā (latin)
my $singleize_mixed = _utf8_bytes(
    ConfigServer::DebugLocal::log_singleize(
        [ $wide_name, $euro_bytes ],
    )
);

like(
    unpack( 'H*', $singleize_mixed ),
    qr/c4803de282ac/,       # Ā
    'log_singleize() keeps mixed utf8 values correct',
);

my $dump_mixed = _utf8_bytes(
    ConfigServer::DebugLocal::dump(
        [ $wide_name, $euro_bytes ],
    )
);

unlike(
    unpack( 'H*', $dump_mixed ),
    qr/c3a2c282c2ac/,
    'dump() does not encode utf8 a second time',
);

# #
#   DebugLocal › Tests › log_singleize() › Formatting
#   
#   log_singleize() should format options properly, reject empty / bad / 
#   invalid / oversized lists.
# #

is(
    ConfigServer::DebugLocal::log_singleize(
        {
            csf_field_b     => 2,
            csf_field_a     => 1,
        }
    ),
    'csf_field_a=1, csf_field_b=2',
    'log_singleize() sorts hash names alphabetically',
);

is(
    ConfigServer::DebugLocal::log_singleize(
        'colon',
        [ csf_field_b => 2, csf_field_a => 1 ],
    ),
    'csf_field_b:[2] csf_field_a:[1]',
    'log_singleize() preserves array order with colon style',
);

is(
    ConfigServer::DebugLocal::log_singleize( {} ),
    '(none)',
    'log_singleize() reports an empty hash',
);

is(
    ConfigServer::DebugLocal::log_singleize( [] ),
    '(none)',
    'log_singleize() reports an empty array',
);

is(
    ConfigServer::DebugLocal::log_singleize( 'invalid', {} ),
    '(invalid)',
    'log_singleize() rejects invalid style',
);

is(
    ConfigServer::DebugLocal::log_singleize( [ csf_field_a => 1, 'odd' ] ),
    '(invalid)',
    'log_singleize() rejects unmatched array name',
);

# #
#   @vars       $options_over_limit =
#               {
#                   'name_51'   => 'value_51',
#                   'name_32'   => 'value_32',
#                   'name_21'   => 'value_21',
#                   'name_179'  => 'value_179',
#                   'name_45'   => 'value_45',
#               };
#               # max 255
# #

my %options_over_limit = map
{
    ( "name_$_" => "value_$_" )
} 1 .. TESTS_ITEM_MAX + 1;

is(
    ConfigServer::DebugLocal::log_singleize( \%options_over_limit ),
    '(invalid)',
    'log_singleize() rejects too many fields',
);

is(
    ConfigServer::DebugLocal::log_singleize( [ csf_field_a => undef ] ),
    'csf_field_a=undef',
    'log_singleize() formats undefined value',
);

is(
    ConfigServer::DebugLocal::log_singleize( [ csf_field_a => [] ] ),
    'csf_field_a=ARRAY',
    'log_singleize() formats array ref value',
);

is(
    ConfigServer::DebugLocal::log_singleize( [ undef, 'value' ] ),
    '(invalid)',
    'log_singleize() rejects undefined field name',
);

is(
    ConfigServer::DebugLocal::log_singleize( [ [], 'value' ] ),
    '(invalid)',
    'log_singleize() rejects field name ref',
);

# #
#   DebugLocal › Tests › log_singleize() › Redaction / Limits
#   
#   Make sure registered secret is redacted.
#   
#   @vars       $singleize_secret_norm      secret_name=[REDACTED]
#               $singleize_secret_res       [REDACTED]
# #

my $singleize_secret_norm = ConfigServer::DebugLocal::log_singleize(
    [ secret_name => TESTS_SECRET ],
);

my ( $singleize_secret_res ) = $singleize_secret_norm =~ /\Asecret_name=([^\r\n]*)\z/;

unlike(
    $singleize_secret_norm,
    qr/\Q@{[ TESTS_SECRET ]}\E/,
    'log_singleize() does not return registered secret',
);

like(
    $singleize_secret_norm,
    qr/REDACTED/,
    'log_singleize() returns redaction marker',
);

note(
    _field_note( 'Input', TESTS_SECRET ) . "\n" .
    _field_note(
        'Result',
        defined( $singleize_secret_res )
            ? $singleize_secret_res
            : "not found",
    ) .
    " \n\n"
);

# #
#   Make sure private uid field is redacted.
#   
#   @vars       $singleize_secret_uid       uid=[REDACTED]
#               $singleize_secret_uid_res   [REDACTED]
# #

my $singleize_secret_uid = ConfigServer::DebugLocal::log_singleize(
    [ uid => 974 ],
);

unlike(
    $singleize_secret_uid,
    qr/uid=974/,
    'log_singleize() redacts private field with unregistered value',
);

like(
    $singleize_secret_uid,
    qr/REDACTED/,
    'log_singleize() marks private field as redacted',
);

my ( $singleize_secret_uid_res ) = $singleize_secret_uid =~ /\Auid=([^\r\n]*)\z/;

note(
    _field_note( 'Input', 'uid=974' ) . "\n" .
    _field_note(
        'Result',
        defined( $singleize_secret_uid_res )
            ? $singleize_secret_uid_res
            : "not found",
    ) .
    " \n\n"
);

# #
#   DebugLocal › Tests › log_singleize() › Oversized Field
#   
#   Make sure a field that exceeds the size limit is replaced.
#   
#   When log_singleize() returns too many, it will throw
#   "DEBUG VALUE TOO LARGE" within the output.
# #

is(
    ConfigServer::DebugLocal::log_singleize(
        [ large => 'A' x ( TESTS_OUT_CHAR_MAX + 1 ) ],
    ),
    '[DEBUG VALUE TOO LARGE]',
    'log_singleize() replaces oversized field before redaction',
);

# #
#   DebugLocal › Tests › log_singleize() › Complete Output Limit
#   
#   Make sure the complete output stays within the max allowed size.
#   
#   @vars       @singleize_limit_values [
#                                           'name_1',
#                                           'AAAAAAAA',
#                                           '[...]',
#                                           'name_256',
#                                           'AAAAAAAA'
#                                       ];
#   
#               $singleize_limit_out    name_1=AAAAAAAA,
#                                       [...],
#                                       name_37=AAAAAAAA,
#                                       [DEBUG OUTPUT LIMIT REACHED] 
# #

my @singleize_limit_values;
for my $i ( 1 .. TESTS_ITEM_MAX )
{
    push @singleize_limit_values,
        "name_$i",
        'A' x 100;
}

my $singleize_limit_out = ConfigServer::DebugLocal::log_singleize( \@singleize_limit_values );

like(
    $singleize_limit_out,
    qr/\[DEBUG OUTPUT LIMIT REACHED\]/,
    'log_singleize() reports complete output limit',
);

cmp_ok(
    length( $singleize_limit_out ),
    '<=',
    TESTS_OUT_CHAR_MAX,
    'log_singleize() stays within complete output maximum',
);

# #
#   DebugLocal › Tests › log_singleize() › Redaction Active
#   
#   Make sure log_singleize() stops when redaction already running.
# #

{
    local $ConfigServer::DebugLocal::debug_redaction_active = 1;

    is(
        ConfigServer::DebugLocal::log_singleize( { csf_field_1 => 1 } ),
        '(redaction active)',
        'log_singleize() stops while redaction is active',
    );
}

# #
#   DebugLocal › Tests › log_singleize() › Redaction Failure
#   
#   Make sure log_singleize() reports when redaction fails.
# #

{
    no warnings 'redefine';
    local *ConfigServer::Secrets::redact_obj_log = sub
    {
        die "forced redaction failure\n";
    };

    is(
        ConfigServer::DebugLocal::log_singleize( { csf_field_1 => 1 } ),
        '(redaction failed)',
        'log_singleize() reports redaction failure',
    );
}

# #
#   DebugLocal › Tests › dump() › Scalars and Refs
#   
#   dump() should format undef values, nums, text, and scalar refs.
#   
#   @vars       $scalar_value       scalar ref
# #

my $scalar_value = 'scalar ref';

like(
    ConfigServer::DebugLocal::dump( ),
    qr/\ADump = undef;\s*\z/,
    'dump() formats missing value as undefined',
);

like(
    ConfigServer::DebugLocal::dump( undef ),
    qr/\ADump = undef;\s*\z/,
    'dump() formats explicit undefined value',
);

like(
    ConfigServer::DebugLocal::dump( -12.5 ),
    qr/\ADump = -12\.5;\s*\z/,
    'dump() leaves negative decimal unquoted',
);

like(
    ConfigServer::DebugLocal::dump( '01' ),
    qr/\ADump = '01';\s*\z/,
    'dump() quotes number with leading zero',
);

like(
    ConfigServer::DebugLocal::dump( 'plain' ),
    qr/\ADump = 'plain';\s*\z/,
    'dump() formats text scalar',
);

like(
    ConfigServer::DebugLocal::dump( 974 ),
    qr/\ADump = 974;\s*\z/,
    'dump() leaves number unquoted',
);

like(
    ConfigServer::DebugLocal::dump( \$scalar_value ),
    qr/\ADump = \\'scalar ref';\s*\z/,
    'dump() follows scalar ref',
);

# #
#   DebugLocal › Tests › dump() › Arrays and Hashes
#   
#   dump() should format empty, populated, and nested arrays and
#   hashes. 
#   
#   Sorts hash names alphabetically.
# #

like(
    ConfigServer::DebugLocal::dump( 'one', 2 ),
    qr/\ADump = \[\s*'one',\s+2\s*\];\s*\z/,
    'dump() formats multiple values as array',
);

like(
    ConfigServer::DebugLocal::dump( [] ),
    qr/\ADump = \[\];\s*\z/,
    'dump() formats empty array',
);

like(
    ConfigServer::DebugLocal::dump( {} ),
    qr/\ADump = \{\};\s*\z/,
    'dump() formats empty hash',
);

like(
    ConfigServer::DebugLocal::dump(
        {
            csf_field_1 => [ 1, 'csf_value_1' ],
        }
    ),
    qr/'csf_field_1'\s*=>\s*\[\s*1,\s+'csf_value_1'\s*\]/,
    'dump() formats nested hash and array',
);

# #
#   @vars       $dump_arr           Dump = [ 'one', 2 ];
#                                       [ ]         = array
#                                       'field_1'   = str
#                                       1           = number
# #

my $dump_arr = ConfigServer::DebugLocal::dump(
    [ 'field_1', 2 ],
);

like( $dump_arr, qr/\ADump = \[\s/, 'dump() opens array' );
like( $dump_arr, qr/'field_1'/, 'dump() includes array string' );
like( $dump_arr, qr/'field_1',\s+2/, 'dump() includes array number' );

# #
#   Add hash fields in reverse order, verify they are returned in
#   alphabetical order.
#   
#   @vars       $dump_hash              Dump = { 'csf_field_1' => 1, 'csf_field_2' => 2 }; 
# #

my $dump_hash = ConfigServer::DebugLocal::dump(
    {
        csf_field_2 => 2,
        csf_field_1 => 1,
    }
);

like(
    $dump_hash,
    qr/'csf_field_1' => 1,\s+'csf_field_2' => 2/,
    'dump() sorts hash names alphabetically',
);

# #
#   DebugLocal › Tests › dump() › Objects
#
#   Create test obj, show as object, display all values,
#   and include class name, similar to Data::Dumper.
#   
#   @vars       $arr_bless              CSF::Test=ARRAY()
#                                       = bless( [
#                                           'field_value_2',
#                                           2,
#                                           {
#                                               'enabled' => 1
#                                           }
#                                       ], 'CSF::Test' );
#   
#               $arr_bless_dump         Dump = bless( [ 'field_value_2', 2, { 'enabled' => 1 } ], 'CSF::Test' );
# #

my $arr_bless = bless(
    [
        'field_value_2',
        2,
        {
            enabled => 1,
        },
    ],
    'CSF::Test',
);

my $arr_bless_dump = ConfigServer::DebugLocal::dump( $arr_bless );

like(
    $arr_bless_dump,
    qr/\ADump = bless\(\s+\[/,
    'dump() formats blessed array',
);

like(
    $arr_bless_dump,
    qr/'field_value_2',\s+2/,
    'dump() includes blessed array values',
);

like(
    $arr_bless_dump,
    qr/'enabled'\s*=>\s*1/,
    'dump() includes nested blessed array values',
);

like(
    $arr_bless_dump,
    qr/'CSF::Test'\s+\);\s*\z/,
    'dump() includes blessed array class',
);

# #
#   DebugLocal › Tests › dump() › File Handles
#   
#   Create temp file, pass open file handle to dump().
#   
#   dump() identifies file handle, report it is open, and report
#   it belongs to a regular file.
#   
#   @vars       $dump_handle            GLOB(0x55753e3cc780)
#               $dump_path              /tmp/csf-debug-dump-EzBm5_.log
#               $dump_glob              Dump = GLOB {
#                                           'accessed'      => 1791479406,
#                                           'changed'       => 1791479406,
#                                           'device'        => 64768,
#                                           'file_type'     => 'regular file',
#                                           'flags'         => 163842,
#                                           'gid'           => '[REDACTED]',
#                                           'glob_package'  => 'File::Temp',
#                                           'permissions'   => '0600',
#                                           'state'         => 'open',
#                                           'type'          => 'GLOB',
#                                           'uid'           => '[REDACTED]'
#                                       };
# #

my ( $dump_handle, $dump_path ) = File::Temp::tempfile(
    TESTS_TMP_FILE . 'dump-XXXXXX',
    SUFFIX  => '.log',
    TMPDIR  => 1,
    UNLINK  => 1,
);

my $dump_glob = ConfigServer::DebugLocal::dump( $dump_handle );

like(
    $dump_glob,
    qr/\bGLOB\s+\{/,
    'dump() identifies open file handle',
);

like(
    $dump_glob,
    qr/'state'\s*=>\s*'open'/,
    'dump() reports open file handle state',
);

like(
    $dump_glob,
    qr/'file_type'\s*=>\s*'regular file'/,
    'dump() reports regular file type',
);

close( $dump_handle );

# #
#   DebugLocal › Tests › dump() › Escapes
#   
#   Hidden / special chars should be changed into readable text:
#       \'          Single quote
#       \\          Backslash
#       \e          Esc char
#       \r          Carriage return
#       \n          Line break
#       \t          Tab
#       \x{0000}    NUL char
#   
#   @vars       $dump_escape            A\'\\\e\r\n\t\x{0000}B
# #

my $dump_escape = ConfigServer::DebugLocal::_text_escape_dump(
    "A'\\\e\r\n\t\0B",
);

like( $dump_escape, qr/\\'/, '_text_escape_dump() esc single quote' );
like( $dump_escape, qr/\\\\/, '_text_escape_dump() esc backslash' );
like( $dump_escape, qr/\\e/, '_text_escape_dump() displays esc char' );
like( $dump_escape, qr/\\r/, '_text_escape_dump() displays carriage return' );
like( $dump_escape, qr/\\n/, '_text_escape_dump() displays line break' );
like( $dump_escape, qr/\\t/, '_text_escape_dump() displays tab' );
like( $dump_escape, qr/\\x\{0000\}/, '_text_escape_dump() displays NUL char' );

# #
#   DebugLocal › Tests › dump() › Limits / Cycles
#   
#   Make sure dump() shortens long values, stop cyclic refs, stop at
#   the item limit, and keep output within the max size.
#   
#   @vars       $dump_scalar_long       Dump = 'VALUE_START_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA [...] AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA_VALUE_END';
#               $dump_limit_out         [
#                                           'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA1',
#                                           '[...]',
#                                           'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA255',
#                                           [limit reached]
#                                       ];
#   
#               %large_hash             Generated hash list with max number 256
#                                       {
#                                           'name_159' => 'value_159',
#                                           'name_194' => 'value_194',
#                                           'name_61' => 'value_61',
#                                           'name_133' => 'value_133',
#                                           'name_64' => 'value_64'
#                                       }
# #

my $dump_scalar_long = ConfigServer::DebugLocal::dump(
    'VALUE_START_' . ( 'A' x 1000 ) . '_VALUE_END',
);

like(
    $dump_scalar_long,
    qr/\ADump = 'VALUE_START_/,
    'dump() keeps beginning of long scalar',
);

like(
    $dump_scalar_long,
    qr/ \[\.\.\.\] /,
    'dump() truncates long scalar',
);

like(
    $dump_scalar_long,
    qr/_VALUE_END';\s*\z/,
    'dump() keeps ending of long scalar',
);

my $cycle = [];
push @{$cycle}, $cycle;

like(
    ConfigServer::DebugLocal::dump( $cycle ),
    qr/\.\.\./,
    'dump() stops cyclic value at nesting maximum',
);

my %large_hash = map
{
    ( "name_$_" => "value_$_" )
} 1 .. TESTS_ITEM_MAX + 1;

like(
    ConfigServer::DebugLocal::dump( \%large_hash ),
    qr/\[limit reached\]/,
    'dump() stops large hash at item maximum',
);

my @dump_limit_values = map
{
    'A' x 90 . $_
} 1 .. TESTS_ITEM_MAX;

my $dump_limit_out = ConfigServer::DebugLocal::dump( \@dump_limit_values );

like(
    $dump_limit_out,
    qr/ \[\.\.\.\] /,
    'dump() marks complete output truncation',
);

cmp_ok(
    length( $dump_limit_out ),
    '<=',
    TESTS_OUT_CHAR_MAX,
    'dump() stays within complete output maximum',
);

# #
#   DebugLocal › Tests › dump() › Registered Secret
#   
#   Redact TESTS_SECRET because its value is registered as a secret.
#   
#   @vars       $dump_secret        Dump = { 'secret_name' => '[REDACTED]' };
#               $dump_secret_res    [REDACTED]
# #

my $dump_secret             = ConfigServer::DebugLocal::dump( { secret_name => TESTS_SECRET } );
my ( $dump_secret_res )     = $dump_secret =~ /'secret_name'\s*=>\s*'([^']*)'/;

unlike(
    $dump_secret,
    qr/\Q@{[ TESTS_SECRET ]}\E/,
    'dump() does not return registered secret',
);

like(
    $dump_secret,
    qr/REDACTED/,
    'dump() returns redaction marker',
);

note(
    _field_note( 'Input', TESTS_SECRET ) . "\n" .
    _field_note(
        'Result',
        defined( $dump_secret_res )
            ? $dump_secret_res
            : "not found",
    ) .
    " \n\n"
);

# #
#   DebugLocal › Tests › dump() › Secret Field
#   
#   Redact 974 because it is stored in the uid field.
#   
#   @vars       $dump_uid       Dump = { 'uid' => '[REDACTED]' };
#               $dump_ui_res    [REDACTED]
# #

my $dump_uid            = ConfigServer::DebugLocal::dump( { uid => 974 } );
my ( $dump_ui_res )     = $dump_uid =~ /'uid'\s*=>\s*'([^']*)'/;

unlike(
    $dump_uid,
    qr/'uid'\s*=>\s*974/,
    'dump() redacts secret field with unregistered value',
);

like(
    $dump_uid,
    qr/REDACTED/,
    'dump() marks secret field as redacted',
);

note(
    _field_note( 'Input', 'uid => 974' ) . "\n" .
    _field_note(
        'Result',
        defined( $dump_ui_res )
            ? $dump_ui_res
            : "not found",
    ) .
    " \n\n"
);

{
    local $ConfigServer::DebugLocal::debug_redaction_active = 1;

    is(
        ConfigServer::DebugLocal::dump( 'plain' ),
        "Dump = '[REDACTION ACTIVE]';\n",
        'dump() stops while redaction is active',
    );
}

{
    no warnings 'redefine';
    local *ConfigServer::Secrets::redact_obj_log = sub
    {
        die "forced redaction failure\n";
    };

    is(
        ConfigServer::DebugLocal::dump( 'plain' ),
        "Dump = '[REDACTION FAILED]';\n",
        'dump() reports redaction failure',
    );
}

# #
#   DebugLocal › Tests › Caller Error Values
#   
#   Tests check if the 3 debugging subs preserve perl's error vars
#   without changing them.
#   
#   Each before / after array for test should have:
#       $@      "saved eval error\n"        Last eval err (EVAL_ERROR)
#       $!      3                           Last file / os err num (ERRNO)
#       $^E     3                           Extended OS err (EXTENDED_OS_ERROR)
#       $?      1024                        Last child process wait status (CHILD_ERROR)
#   
#   Both before / after array should return the same result:
#       [ "saved eval error\n", 3, 3, 1024 ]
#   
#   @vars       $log_err_before         arrayref    Err state before log()
#               $log_err_after          arrayref    Err state after log()
#               $singleize_err_before   arrayref    Err state before log_singleize()
#               $singleize_err_after    arrayref    Err state after log_singleize()
#               $dump_err_before        arrayref    Err state before dump()
#               $dump_err_after         arrayref    Err state after dump()
# #

my ( $log_err_before, $log_err_after ) = _err_states(
    sub
    {
        ConfigServer::DebugLocal::log_capture( TESTS_DEBUG_LEVEL, 'error state test' );
    }
);

is_deeply(
    $log_err_after,
    $log_err_before,
    'log() preserves caller error values',
);

my ( $singleize_err_before, $singleize_err_after ) = _err_states(
    sub
    {
        ConfigServer::DebugLocal::log_singleize( { csf_field_1 => 1 } );
    }
);

is_deeply(
    $singleize_err_after,
    $singleize_err_before,
    'log_singleize() preserves caller error values',
);

my ( $dump_err_before, $dump_err_after ) = _err_states(
    sub
    {
        ConfigServer::DebugLocal::dump( { csf_field_1 => 1 } );
    }
);

is_deeply(
    $dump_err_after,
    $dump_err_before,
    'dump() preserves caller error values',
);

# #
#   DebugLocal › Core › Summary (Output)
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
#   DebugLocal › Core › Text Colors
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