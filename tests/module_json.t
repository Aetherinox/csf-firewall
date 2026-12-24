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
#   @file               module_json.t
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
#           ./tests/module_json.t
#   
#       Run the USAGE commands below from the root of the git repo.
#   
#   
#   USAGE:
#       -   Load module directly:
#           sudo perl -I. ConfigServer/JSON.pm
#   
#       -   Check module for syntax errors:
#           sudo perl -I. -c ConfigServer/JSON.pm
#   
#       -   Run test suite:
#           Linux       sudo env CSF_SOURCE=source prove --color -v tests/module_json.t
#                       sudo env CSF_SOURCE=installed prove --color -v tests/module_json.t
#   
#           Windows     CMD: set "CSF_SOURCE=source" && prove --color -v tests/module_json.t
#                       PS: $env:CSF_SOURCE = "source"; prove --color -v tests/module_json.t
#   
#   
#   MODULES:
#       ConfigServer::JSON()
#           /usr/local/csf/lib/ConfigServer/JSON.pm
#   
#   
#   NOTES:
#       CSF includes our own JSON module, as certain older distros 
#       do not have one available for perl.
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
# #

use constant
{
    TESTS_DEBUG_LEVEL   => 0,
    RUNTIME_ENV         => "CSF_SOURCE",
    RUNTIME_FILE_ENV    => "",
    RUNTIME_MODULE      => "ConfigServer/JSON.pm",
    RUNTIME_INSTALLED   => "/usr/local/csf/lib/ConfigServer/JSON.pm",
    RUNTIME_PACKAGE     => "ConfigServer::JSON",
    RUNTIME_TEST        => "module_json.t",
};

BEGIN
{
    $ENV{DEBUG} = TESTS_DEBUG_LEVEL
        if !$ENV{CSF_TEST_CHILD};
}

# #
#   JSON › Modules › List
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
    ConfigServer::JSON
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
#   JSON › Modules › Load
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
#   JSON › Core › Manually Load Modules
#   
#   These are commented out because I opted to change the loading 
#   order below, and load local copies first.
# #

# use ConfigServer::Logger ( );
# use ConfigServer::Config;

# #
#   JSON › Core › Colors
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
#   JSON › Core › Colors › On / Off
#   
#   Colored output is turned off when:
#       -   Env var NO_COLOR set
#       -   Output sent to a file or another cmd. No check when ran
#           by 'prove', since prove always captures output.
#       -   Old Windows terminal that can't show any colors
# #

our @WIN_CONSOLE;       # keep; if removed, perl closes the output

# #
#   JSON › Core › Colors › Windows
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
#   JSON › Helpers › Field › Note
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
#   JSON › Helpers › Field › Parse Value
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
#   JSON › Helpers › Field › Show Value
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
#   JSON › Helpers › Show Text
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
#   JSON › Helpers › Show Escapes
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
#   JSON › Helpers › Run Sub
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
#   JSON › Core › Module List
#   
#   Print file being tested, and full list of all CSF modules and paths.
#   
#   File being tested are picked in order:
#       1.  RUNTIME_FILE_ENV        env var path (when set)
#       2.  %INC                    path perl loaded module from
#       3.  RUNTIME_INSTALLED       when testing installed instance
#       4.  ./src/RUNTIME_MODULE    when testing repo source
#   
#   @vars       $path_loaded        /tmp/csf/tests/../src/ConfigServer/JSON.pm
#               $path_full          /tmp/csf/src/ConfigServer/JSON.pm
#               $module             ConfigServer/JSON.pm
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
#   JSON › Module › API
#   
#   Make sure module has all the subs and constants we need for
#   tests.
# #

for my $sub_name (
    qw(
        decode_json
        encode_json
    )
)
{
    my $sub_ref             = ConfigServer::JSON->can( $sub_name );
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
    my $const_ref           = ConfigServer::JSON->can( $constant_name );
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
#   JSON › Helpers › Check Valid
#   
#   Decode valid json. Result must match, no warnings
#   
#   @usage      _check_valid( '[1,2]', [ 1, 2 ], 'array with numbers' );
#   
#   @params     json            str         Json to decode
#               expect          mixed       Expected result
#               name            str         Test name
#   @return     void
# #

sub _check_valid
{
    my ( $json, $expect, $name ) = @_;

    local $Test::Builder::Level = $Test::Builder::Level + 1;        # show line of test, not this sub

    my ( $res, $err, $warn ) = _runsub( sub { return ConfigServer::JSON::decode_json( $json ); } );
    Test::More::is_deeply( $res, $expect, "[Decode] $name" );
    Test::More::is( $err . $warn, '', "[Decode] $name; no warnings" );
    Test::More::note( _field_note( 'Input', _text_show( $json ) ) . " \n\n" );
}

# #
#   JSON › Helpers › Check Invalid
#   
#   Decode valid json. Result must be undef, with a warning saying it's
#   wrong.
#   
#   @usage      _check_invalid( '[1', qr/Expected ',' or '\]'/, 'array not closed' );
#   
#   @params     json            str         Json to decode
#               expect          regex       Expected warning
#               name            str         Test name
#   @return     void
# #

sub _check_invalid
{
    my ( $json, $expect, $name ) = @_;

    local $Test::Builder::Level = $Test::Builder::Level + 1;        # show line of test, not this sub

    my ( $res, $err, $warn ) = _runsub( sub
    {
        return ConfigServer::JSON::decode_json( $json );
    } );

    Test::More::is( $res, undef, "[Invalid] $name; rejected" );
    Test::More::is( $err, '', "[Invalid] $name; does not die" );
    Test::More::like( $warn, $expect, "[Invalid] $name; correct warning" );
    Test::More::note(
        _field_note( 'Input', _text_show( $json ) ) . "\n" .
        _field_note( 'Warning', _text_show( $warn ) ) .
        " \n\n"
    );
}

# #
#   JSON › Helpers › Check Encode
#   
#   Encode value. Json must match, with no warnings.
#   
#   @usage      _check_encode( [ 1, 2 ], '[1,2]', 'array with numbers' );
#   
#   @params     val             mixed       Value to encode
#               expect          str         Expected json
#               name            str         Test name
#   @return     void
# #

sub _check_encode
{
    my ( $val, $expect, $name ) = @_;

    local $Test::Builder::Level = $Test::Builder::Level + 1;     # show line of the test, not of this sub

    my ( $res, $err, $warn ) = _runsub( sub { return ConfigServer::JSON::encode_json( $val ); } );

    Test::More::is( $res, $expect, "[Encode] $name" );
    Test::More::is( $err . $warn, '', "[Encode] $name; no warnings" );

    Test::More::note( _field_note( 'Result', _text_show( $res ) ) . " \n\n" );
}

# #
#   JSON › Tests › Default Limits
#   
#   Limits that protect the server from json being too large
# #

Test::More::is( $ConfigServer::JSON::MAX_DEPTH, 64, "[Limits] default max depth" );
Test::More::is( $ConfigServer::JSON::MAX_SIZE, 10 * 1024 * 1024, "[Limits] default max size is 10MB" );
Test::More::is( $ConfigServer::JSON::MAX_STRING_LEN, 1000000, "[Limits] default max string length" );
Test::More::is( $ConfigServer::JSON::MAX_KEYS, 10000, "[Limits] default max keys in object" );
Test::More::is( $ConfigServer::JSON::MAX_ARRAY_LEN, 100000, "[Limits] default max items in array" );

# #
#   JSON › Tests › Decode › True, False, Null
#   
#   False must be 0, not undef. Because undef means the json is 
#   bad/invalid.
#   
#   Null is a hash with key '_null', for same reason
# #

_check_valid( 'true', 1, "true is 1" );
_check_valid( 'false', 0, "false is 0" );
_check_valid( 'null', { _null => 1 }, "null is { _null => 1 }" );
_check_valid( '[true,false,null]', [ 1, 0, { _null => 1 } ], "true, false and null inside array" );

# #
#   JSON › Tests › Decode › Numbers
# #

_check_valid( '0', 0, "zero" );
_check_valid( '443', 443, "whole number" );
_check_valid( '-5', -5, "negative number" );
_check_valid( '3.25', 3.25, "decimal number" );
_check_valid( '-0.5', -0.5, "negative decimal number" );
_check_valid( '1e3', 1000, "exponent" );
_check_valid( '1E+3', 1000, "exponent with E and plus sign" );
_check_valid( '25e-2', 0.25, "exponent with minus sign" );
_check_valid( '1700000000', 1700000000, "unix timestamp" );

# #
#   JSON › Tests › Decode › Strings
# #

_check_valid( '"csf"', 'csf', "string" );
_check_valid( '""', '', "empty string" );
_check_valid( '"0"', '0', "string with zero" );
_check_valid( '"true"', 'true', "word true in quotes stays a string" );
_check_valid( '"a b\'c"', "a b'c", "string with space and single quote" );
_check_valid( '"[1,{}]"', '[1,{}]', "brackets inside string are plain text" );

# #
#   JSON › Tests › Decode › Escapes
# #

for my $case (
    [ '\n',     "\n",       'newline' ],
    [ '\r',     "\r",       'carriage return' ],
    [ '\t',     "\t",       'tab' ],
    [ '\b',     "\x08",     'backspace' ],
    [ '\f',     "\f",       'form feed' ],
    [ '\"',     '"',        'double quote' ],
    [ '\/',     '/',        'slash' ],
    [ '\\\\',   '\\',       'backslash' ],
    [ '\\\\n',  '\\n',      'backslash followed by letter n' ],
    [ '\u0041', 'A',        'unicode code' ],
    [ '\u00e9', "\x{E9}",   'unicode code, lowercase' ],
    [ '\u00E9', "\x{E9}",   'unicode code, uppercase' ],
    [ '\u20ac', "\x{20AC}", 'unicode code, euro sign' ],
)
{
    my ( $esc, $char, $name ) = @{$case};
    _check_valid( '"a' . $esc . 'b"', 'a' . $char . 'b', "escape: $name" );
}

# #
#   JSON › Tests › Decode › Emoji
#   
#   An emoji does not fit in one \u code; so json sends it as two:
#       \ud83d\ude00    =>  U+1F600
#   
#   Both codes must be joined into one char. If one is missing, use
#   'unknown char' (U+FFFD); keep the rest of text.
# #

for my $case (
    [ '"\ud83d\ude00"',             "\x{1F600}",            'emoji is one char' ],
    [ '"a\uD83D\uDE00b"',           "a\x{1F600}b",          'emoji between other text' ],
    [ '"\ud83d\ude00\ud83d\ude80"', "\x{1F600}\x{1F680}",   'two emojis in a row' ],
    [ '"\ud83d"',                   "\x{FFFD}",             'first half only' ],
    [ '"\ude00b"',                  "\x{FFFD}b",            'second half only' ],
    [ '"\ud83d\u0041"',             "\x{FFFD}A",            'first half followed by a normal char' ],
)
{
    my ( $json, $expect, $name ) = @{$case};
    my ( $res, $err, $warn ) = _runsub( sub
    {
        return ConfigServer::JSON::decode_json( $json );
    } );

    Test::More::is( _text_show( $res ), _text_show( $expect ), "[Emoji] $name" );
    Test::More::is( $err . $warn, '', "[Emoji] $name; no warnings" );
    Test::More::note( _field_note( 'Input', _text_show( $json ) ) . " \n\n" );
}

# #
#   JSON › Tests › Decode › Obj and Arrays
# #

_check_valid( '{}',                     { },                                "empty object" );
_check_valid( '[]',                     [ ],                                "empty array" );
_check_valid( '{"a":1}',                { a => 1 },                         "object with one key" );
_check_valid( '{"a":1,"b":"x"}',        { a => 1, b => 'x' },               "object with two keys" );
_check_valid( '{"":1}',                 { '' => 1 },                        "object with empty key" );
_check_valid( '{"a\"b":1}',             { 'a"b' => 1 },                     "object with escaped key" );
_check_valid( '{"a":1,"a":2}',          { a => 2 },                         "same key twice uses the last value" );
_check_valid( '[1,"a",true]',           [ 1, 'a', 1 ],                      "array with different types" );
_check_valid( '[[],{},[[]]]',           [ [ ], { }, [ [ ] ] ],              "empty arrays and objects inside array" );
_check_valid( '{"a":{"b":[{"c":1}]}}',  { a => { b => [ { c => 1 } ] } },   "nested objects and arrays" );

# #
#   JSON › Tests › Decode › Whitespace
#   
#   Spaces, tabs, and new lines allowed around every val. Some
#   servers add a BOM (3 bytes) in front of the json.
# #

_check_valid( " \t\r\n[1]\n",                               [ 1 ],                          "whitespace before and after" );
_check_valid( "{ \"a\" : [ 1 , 2 ] ,\r\n \"b\" : { } }",    { a => [ 1, 2 ], b => { } },    "whitespace between everything" );
_check_valid( "[ ]",                                        [ ],                            "empty array with space" );
_check_valid( "\xEF\xBB\xBF{\"a\":1}",                      { a => 1 },                     "BOM in front is skipped" );

# #
#   JSON › Tests › Decode › License Response
#   
#   Same type of response License.pm gets for the download tokens.
# #

my $license_json = '{"code":200,"message":{"token":"abc_DEF-123","expires_in":3600},"ok":true}';

_check_valid(
    $license_json,
    {
        code        => 200,
        message     => { token => 'abc_DEF-123', expires_in => 3600 },
        ok          => 1,
    },
    "license server response",
);

# #
#   JSON › Tests › Decode › Empty Input
#   
#   No input returns undef without throwing a warning
# #

for my $case ( [ undef, 'undef' ], [ '', 'empty string' ] )
{
    my ( $input, $name )        = @{$case};
    my ( $res, $err, $warn )    = _runsub( sub { return ConfigServer::JSON::decode_json( $input ); } );

    Test::More::is( $res, undef, "[Empty] $name returns undef" );
    Test::More::is( $err . $warn, '', "[Empty] $name; no warnings" );
}

_check_invalid( " \n",              qr/Unexpected end of input/,    "only whitespace" );
_check_invalid( "\xEF\xBB\xBF",     qr/Unexpected end of input/,    "only a BOM" );

# #
#   JSON › Tests › Invalid › Values
# #

_check_invalid( 'csf',              qr/Unexpected character 'c' at position 0/,     "word without quotes" );
_check_invalid( 'nul',              qr/Unexpected character 'n'/,                   "null cut off" );
_check_invalid( 'TRUE',             qr/Unexpected character 'T'/,                   "uppercase TRUE" );
_check_invalid( 'truex',            qr/Unexpected data near end/,                   "text after true" );
_check_invalid( '[1] x',            qr/Unexpected data near end/,                   "text after json" );
_check_invalid( '[1]]',             qr/Unexpected data near end/,                   "one closing bracket too many" );
_check_invalid( '<html></html>',    qr/Unexpected character '<'/,                   "html page instead of json" );

# #
#   JSON › Tests › Invalid › Numbers
# #

_check_invalid( '01',               qr/Unexpected data near end/,                   "number starts with zero" );
_check_invalid( '+1',               qr/Unexpected character '\+'/,                  "number with plus sign" );
_check_invalid( '.5',               qr/Unexpected character '\.'/,                  "number starts with dot" );
_check_invalid( '1.',               qr/decimal point must be followed by digits/,   "number ends with dot" );
_check_invalid( '-',                qr/Invalid number at position 0/,               "minus sign only" );
_check_invalid( '1e',               qr/exponent must have digits/,                  "exponent without number" );
_check_invalid( '1e+',              qr/exponent must have digits/,                  "exponent with only a sign" );
_check_invalid( '1e309',            qr/exponent too large/,                         "exponent too large" );

# #
#   JSON › Tests › Invalid › Strings
# #

_check_invalid( '"abc',             qr/Unterminated string/,                        "string not closed" );
_check_invalid( "'abc'",            qr/Unexpected character '''/,                   "string with single quotes" );
_check_invalid( "\"a\nb\"",         qr/Unescaped control character/,                "new line inside string" );
_check_invalid( "\"a\tb\"",         qr/Unescaped control character/,                "tab inside string" );
_check_invalid( "\"a\x00b\"",       qr/Unescaped control character/,                "null byte inside string" );
_check_invalid( '"\x"',             qr/Invalid escape sequence '\\x'/,              "unknown escape" );
_check_invalid( '"a\\',             qr/Unexpected end of string escape/,            "json ends after backslash" );
_check_invalid( '"\u12"',           qr/Invalid unicode escape/,                     "unicode code too short" );
_check_invalid( '"\u12G4"',         qr/Invalid unicode escape '\\u12G4'/,           "unicode code with wrong letter" );

# #
#   JSON › Tests › Invalid › Objects & Arrays
# #

_check_invalid( '{',                qr/Expected string key/,                        "object cut off after bracket" );
_check_invalid( '{"a"',             qr/Expected ':' after object key/,              "object cut off after key" );
_check_invalid( '{"a":',            qr/Unexpected end of input/,                    "object cut off after colon" );
_check_invalid( '{"a":1',           qr/Expected ',' or '\}'/,                       "object not closed" );
_check_invalid( '{"a" 1}',          qr/Expected ':' after object key/,              "object without colon" );
_check_invalid( '{"a":1 "b":2}',    qr/Expected ',' or '\}'/,                       "object without comma" );
_check_invalid( '{"a":1,}',         qr/Expected string key/,                        "object with comma at the end" );
_check_invalid( '{a:1}',            qr/Expected string key/,                        "object key without quotes" );
_check_invalid( '{1:1}',            qr/Expected string key/,                        "object key is a number" );
_check_invalid( '[',                qr/Unexpected end of input/,                    "array cut off after bracket" );
_check_invalid( '[1',               qr/Expected ',' or '\]'/,                       "array not closed" );
_check_invalid( '[1 2]',            qr/Expected ',' or '\]'/,                       "array without comma" );
_check_invalid( '[1,]',             qr/Unexpected character '\]'/,                  "array with comma at the end" );
_check_invalid( '[1}',              qr/Expected ',' or '\]'/,                       "array closed with wrong bracket" );
_check_invalid( '{"a":[1,{"b":}]}', qr/Unexpected character '\}'/,                  "error deep inside rejects everything" );

# #
#   JSON › Tests › Limits
#   
#   Use small limits, so the tests are fast. Each limit is tested twice:
#   the largest size still allowed, then one more.
# #

{
    local $ConfigServer::JSON::MAX_DEPTH = 3;

    _check_valid( '[[[1]]]',                [ [ [ 1 ] ] ],                          "3 arrays deep; limit 3" );
    _check_valid( '[[[1]],[[2]]]',          [ [ [ 1 ] ], [ [ 2 ] ] ],               "arrays next to each other are not deeper" );
    _check_valid( '{"a":[{}],"b":[{}]}',    { a => [ { } ], b => [ { } ] },         "objects next to each other are not deeper" );
    _check_invalid( '[[[[1]]]]',            qr/Max nesting depth exceeded.*3/,      "4 arrays deep; limit 3" );
    _check_invalid( '{"a":{"b":{"c":{}}}}', qr/Max nesting depth exceeded.*3/,      "4 objects deep; limit 3" );
}

{
    local $ConfigServer::JSON::MAX_SIZE = 5;

    _check_valid( '[1,2]',          [ 1, 2 ],                                       "5 bytes; limit 5" );
    _check_invalid( '[1,23]',       qr/exceeds max size limit \(5 bytes\)/,         "6 bytes; limit 5" );
}

{
    local $ConfigServer::JSON::MAX_STRING_LEN = 3;

    _check_valid( '"abc"',          'abc',                                                  "3 chars; limit 3" );
    _check_invalid( '"abcd"',       qr/String exceeds max length limit \(3 characters\)/,   "4 chars; limit 3" );
    _check_invalid( '{"abcd":1}',   qr/String exceeds max length limit/,                    "object key with 4 chars; limit 3" );
}

{
    local $ConfigServer::JSON::MAX_KEYS = 2;

    _check_valid( '{"a":1,"b":2}',              { a => 1, b => 2 },                 "2 keys; limit 2" );
    _check_invalid( '{"a":1,"b":2,"c":3}',      qr/exceeds max key limit \(2\)/,    "3 keys; limit 2" );
}

{
    local $ConfigServer::JSON::MAX_ARRAY_LEN = 2;

    _check_valid( '[1,2]',                      [ 1, 2 ],                           "2 items; limit 2" );
    _check_invalid( '[1,2,3]',                  qr/exceeds max element limit \(2\)/, "3 items; limit 2" );
}

# #
#   JSON › Tests › Encode › Values
# #

_check_encode( undef,       'null',             "undef is null" );
_check_encode( \1,          'true',             "reference to 1 is true" );
_check_encode( \0,          'false',            "reference to 0 is false" );
_check_encode( 0,           '0',                "zero" );
_check_encode( 443,         '443',              "whole number" );
_check_encode( -5,          '-5',               "negative number" );
_check_encode( 1.5,         '1.5',              "decimal number" );
_check_encode( 'csf',       '"csf"',            "string" );
_check_encode( '',          '""',               "empty string" );
_check_encode( 'true',      '"true"',           "word true stays a string" );
_check_encode( 'null',      '"null"',           "word null stays a string" );

# #
#   JSON › Tests › Encode › Strings With Numbers
#   
#   A string that looks exactly like a number is sent as a number.
#   Anything perl would write differently stays a string, so that no
#   zeros are lost.
#       '16.05'     =>  16.05
#       '16.10'     =>  "16.10"
# #

_check_encode( '16.05',         '16.05',        "string '16.05' is sent as a number" );
_check_encode( '16.10',         '"16.10"',      "string '16.10' keeps the last zero" );
_check_encode( '0123',          '"0123"',       "string '0123' keeps the first zero" );
_check_encode( '1e5',           '"1e5"',        "string '1e5' stays a string" );
_check_encode( "1\n",           '"1\n"',        "number with new line stays a string" );
_check_encode( '192.0.2.10',    '"192.0.2.10"', "IP address stays a string" );
_check_encode( '80,443',        '"80,443"',     "list of ports stays a string" );

# #
#   JSON › Tests › Encode › Escapes
# #

_check_encode( 'a"b',               '"a\"b"',               "double quote" );
_check_encode( 'a\\b',              '"a\\\\b"',             "backslash" );
_check_encode( 'a/b',               '"a/b"',                "slash is not escaped" );
_check_encode( "a\n\r\t\f\x08b",    '"a\n\r\t\f\bb"',       "new line, return, tab, form feed, backspace" );
_check_encode( "\x00\x01\x1F",      '"\u0000\u0001\u001f"', "other control chars" );

# #
#   JSON › Tests › Encode › Objects & Arrays
# #

_check_encode( { },                                 '{}',                                   "empty hash" );
_check_encode( [ ],                                 '[]',                                   "empty array" );
_check_encode( [ 1, 'a', undef, \1 ],               '[1,"a",null,true]',                    "array with different types" );
_check_encode( { c => 3, a => 1, b => 2 },          '{"a":1,"b":2,"c":3}',                  "keys are sorted" );
_check_encode( { 'a"b' => 1 },                      '{"a\"b":1}',                           "key is escaped" );
_check_encode( { a => { b => [ { c => \0 } ] } },   '{"a":{"b":[{"c":false}]}}',            "nested hashes and arrays" );

# #
#   JSON › Tests › Encode › Types Not Supported
#   
#   Sent as null, with a warning.
# #

for my $case (
    [ sub { return 1; },        'CODE',     'sub' ],
    [ qr/x/,                    'Regexp',   'regex' ],
    [ bless( { }, 'CSFTest' ),  'CSFTest',  'object of a class' ],
)
{
    my ( $val, $type, $name )   = @{$case};
    my ( $res, $err, $warn )    = _runsub( sub
    {
        return ConfigServer::JSON::encode_json( { a => $val, b => 1 } );
    } );

    Test::More::is( $res, '{"a":null,"b":1}', "[Encode] $name is null; other keys are kept" );
    Test::More::is( $err, '', "[Encode] $name does not die" );
    Test::More::like( $warn, qr/Cannot encode reference type: '$type'/, "[Encode] $name; correct warning" );
}

# #
#   JSON › Tests › Encode › Max Depth
#   
#   Anything too deep is sent as null. An array that has itself 
#   must also stop at the limit, and not get stuck running forever.
# #

{
    local $ConfigServer::JSON::MAX_DEPTH = 2;

    _check_encode( [ [ 1 ], [ 2 ] ], '[[1],[2]]', "2 arrays deep; limit 2" );

    for my $case (
        [ [ [ [ 1 ] ] ],                '[[null]]',         'arrays' ],
        [ { a => { b => { c => 1 } } }, '{"a":{"b":null}}', 'hashes' ],
    )
    {
        my ( $val, $expect, $name ) = @{$case};
        my ( $res, $err, $warn ) = _runsub( sub
        {
            return ConfigServer::JSON::encode_json( $val );
        } );

        Test::More::is( $res, $expect, "[Encode] 3 $name deep; limit 2" );
        Test::More::like( $warn, qr/Max nesting depth exceeded/, "[Encode] 3 $name deep; correct warning" );
    }
}

{
    my $loop = [ ];
    push( @{$loop}, $loop );

    my ( $res, $err, $warn ) = _runsub( sub
    {
        return ConfigServer::JSON::encode_json( $loop );
    } );
    my $expect = ( '[' x 64 ) . 'null' . ( ']' x 64 );

    Test::More::is( $res, $expect, "[Encode] array that contains itself stops at max depth" );
    Test::More::like( $warn, qr/Max nesting depth exceeded/, "[Encode] array that contains itself; correct warning" );

    @{$loop} = ( );     # break loop; free memory
}

# #
#   JSON › Tests › Encode & Decode
#   
#   Data that is encoded and decoded again must be the same data.
#   The data passed to encode_json() can't be changed.
# #

{
    my %data =
    (
        name    => 'ConfigServer "CSF" \\ LFD',
        lines   => "one\ntwo\tthree\x01",
        text    => "caf\x{E9} \x{20AC}",
        ports   => [ 22, 80, 443 ],
        empty   => { list => [ ], str => '' },
        temp    => -1.5,
    );

    my %copy    = ( %data, ports => [ @{ $data{ports} } ], empty => { list => [ ], str => '' } );
    my $json    = ConfigServer::JSON::encode_json( \%data );

    Test::More::is_deeply( \%data, \%copy, "[Both] encode does not change the data" );

    my ( $res, $err, $warn ) = _runsub( sub { return ConfigServer::JSON::decode_json( $json ); } );
    Test::More::is_deeply( $res, \%data, "[Both] decoded data is the same as before" );
    Test::More::is( $err . $warn, '', "[Both] no warnings" );
    Test::More::is( ConfigServer::JSON::encode_json( $res ), $json, "[Both] encoding it again gives the same json" );

    Test::More::note( _field_note( 'Json', _text_show( $json ) ) . " \n\n" );
}

# #
#   JSON › Tests › Compare With JSON::PP
#   
#   JSON:PP is included ever since perl v5.14.
#   
#   ConfigServer::JSON and JSON::PP must be able to read JSON written
#   by the other module.
# #

SKIP:
{
    my $pp_avail = eval
    {
        require JSON::PP;
        1;
    };

    Test::More::skip( "JSON::PP is not installed", 2 )
        if !$pp_avail;

    my %data =
    (
        text    => "a\"b\\c/d\n\t\x01 \x{E9} \x{20AC}",
        list    => [ 1, -2, 'x', [ ], { } ],
        none    => undef,
    );

    my $pp = JSON::PP->new( )->canonical( 1 )->allow_nonref( 1 );

    Test::More::is_deeply(
        $pp->decode( ConfigServer::JSON::encode_json( \%data ) ),
        \%data,
        "[JSON::PP] can read json from encode_json( )",
    );

    delete( $data{none} );  # null decoded as: { _null => 1 }

    Test::More::is_deeply(
        ConfigServer::JSON::decode_json( $pp->ascii( 1 )->encode( \%data ) ),
        \%data,
        "[JSON::PP] decode_json( ) can read its json",
    );
}

# #
#   JSON › Core › Summary (Output)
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
#   JSON › Core › Text Colors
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