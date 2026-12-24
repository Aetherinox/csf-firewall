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
#   @file               module_linefilter.t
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
#           ./tests/module_linefilter.t
#   
#       Run the USAGE commands below from the root of the git repo.
#   
#   
#   USAGE:
#       -   Load module directly:
#           sudo perl -I. ConfigServer/LineFilter.pm
#   
#       -   Check module for syntax errors:
#           sudo perl -I. -c ConfigServer/LineFilter.pm
#   
#       -   Run test suite:
#           Linux       sudo env CSF_SOURCE=source prove --color -v tests/module_linefilter.t
#                       sudo env CSF_SOURCE=installed prove --color -v tests/module_linefilter.t
#   
#           Windows     CMD: set "CSF_SOURCE=source" && prove --color -v tests/module_linefilter.t
#                       PS: $env:CSF_SOURCE = "source"; prove --color -v tests/module_linefilter.t
#   
#   
#   MODULES:
#       ConfigServer::LineFilter()
#           /usr/local/csf/lib/ConfigServer/LineFilter.pm
#   
#   
#   NOTES:
#       Originally, LineFilter was a subroutine within csf.pl and lfd.pl.
#       Migrated it to its own individual module to allow tests and
#       remove duplicate code.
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
    TESTS_DEBUG_LEVEL => 0,
    RUNTIME_ENV       => "CSF_SOURCE",
    RUNTIME_FILE_ENV  => "",
    RUNTIME_MODULE    => "ConfigServer/LineFilter.pm",
    RUNTIME_INSTALLED => "/usr/local/csf/lib/ConfigServer/LineFilter.pm",
    RUNTIME_PACKAGE   => "ConfigServer::LineFilter",
    RUNTIME_TEST      => "module_linefilter.t",
};

BEGIN
{
    $ENV{DEBUG} = TESTS_DEBUG_LEVEL
        if !$ENV{CSF_TEST_CHILD};
}

# #
#   LineFilter › Modules › List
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
    ConfigServer::LineFilter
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
#   LineFilter › Modules › Load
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
#   LineFilter › Core › Manually Load Modules
#   
#   These are commented out because I opted to change the loading 
#   order below, and load local copies first.
# #

# use ConfigServer::Logger ( );
# use ConfigServer::Config;

# #
#   LineFilter › Core › Colors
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
#   LineFilter › Core › Colors › On / Off
#   
#   Colored output is turned off when:
#       -   Env var NO_COLOR set
#       -   Output sent to a file or another cmd. No check when ran
#           by 'prove', since prove always captures output.
#       -   Old Windows terminal that can't show any colors
# #

our @WIN_CONSOLE;       # keep; if removed, perl closes the output

# #
#   LineFilter › Core › Colors › Windows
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
#   LineFilter › Helpers › Field › Note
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
#   LineFilter › Helpers › Field › Parse Value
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
#   LineFilter › Helpers › Field › Show Value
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
#   LineFilter › Helpers › Show Text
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
#   LineFilter › Helpers › Show Escapes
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
#   LineFilter › Helpers › Run Sub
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
#   LineFilter › Core › Module List
#   
#   Print file being tested, and full list of all CSF modules and paths.
#   
#   File being tested are picked in order:
#       1.  RUNTIME_FILE_ENV        env var path (when set)
#       2.  %INC                    path perl loaded module from
#       3.  RUNTIME_INSTALLED       when testing installed instance
#       4.  ./src/RUNTIME_MODULE    when testing repo source
#   
#   @vars       $path_loaded        /tmp/csf/tests/../src/ConfigServer/LineFilter.pm
#               $path_full          /tmp/csf/src/ConfigServer/LineFilter.pm
#               $module             ConfigServer/LineFilter.pm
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
#   LineFilter › Module › API
#   
#   Make sure module has all the subs and constants we need for
#   tests.
# #

for my $sub_name (
    qw(
        parse_advanced_rule
    )
)
{
    my $sub_ref             = ConfigServer::LineFilter->can( $sub_name );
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
    my $const_ref           = ConfigServer::LineFilter->can( $constant_name );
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
#   LineFilter › Tests › Proper Syntax
#   
#   Valid inbound TCP rule parses the protocol, direction, dest port,
#   and src ipv4 addr
# #

my ( $rule, $err ) = ConfigServer::LineFilter::parse_advanced_rule(
    "tcp|in|d=443|s=192.0.2.10",
);

Test::More::is( $err, undef, "valid IP rule has no err" );
Test::More::is( $rule->{protocol}, "-p tcp", "TCP protocol was parsed" );
Test::More::is( $rule->{inout}, "in", "input direction was parsed" );
Test::More::is( $rule->{dport}, "--dport 443", "dest port was parsed" );
Test::More::is( $rule->{sip}, "-s 192.0.2.10", "src IPv4 addr was parsed" );

# #
#   LineFilter › Tests › UID owner without Dest IP (index 4)
#   
#   Valid outbound TCP rule parses the UID owner at index 4, without
#   needing a dest IP addr.
# #

( $rule, $err ) = ConfigServer::LineFilter::parse_advanced_rule(
    "tcp|out|d=22||u=974",
);

Test::More::is( $err, undef, "valid UID owner rule has no err" );
Test::More::is( $rule->{uid}, "--uid-owner 974", "UID owner at index 4 was parsed" );
Test::More::is( $rule->{dip}, undef, "UID owner rule has no dest IP" );

# #
#   LineFilter › Tests › GID owner (index 4)
#   
#   Valid outbound TCP rule parses GID owner at index 4
# #

( $rule, $err ) = ConfigServer::LineFilter::parse_advanced_rule(
    "tcp|out|d=22||g=974",
);

Test::More::is( $err, undef, "valid GID owner rule has no err" );
Test::More::is( $rule->{gid}, "--gid-owner 974", "GID owner at index 4 was parsed" );

# #
#   LineFilter › Tests › UID owner priority
#   
#   Valid UID owner rule takes priority over invalid dest IP addr,
#   ignores the unused IP field
# #

( $rule, $err ) = ConfigServer::LineFilter::parse_advanced_rule(
    "tcp|out|d=22|d=not-an-ip|u=974",
);

Test::More::is( $err, undef, "owner rule ignores its unused invalid IP field" );
Test::More::is( $rule->{uid}, "--uid-owner 974", "owner remains selected" );
Test::More::is( $rule->{dip}, undef, "unused invalid dest IP was not selected" );

# #
#   LineFilter › Tests › Bad Dest IP
#   
#   Rule with an invalid dest IP addr is rejected, and returns the
#   right error.
# #

( $rule, $err ) = ConfigServer::LineFilter::parse_advanced_rule(
    "tcp|out|d=22|d=not-an-ip",
);

Test::More::is( $rule, undef, "invalid dest IP returns no parsed rule" );
Test::More::is( $err, "dest ip", "invalid dest IP reports its field" );

# #
#   LineFilter › Tests › Bad UID
#   
#   Rule with an invalid UID owner is rejected, and the right error
#   is returned.
# #

( $rule, $err ) = ConfigServer::LineFilter::parse_advanced_rule(
    "tcp|out|d=22||u=root;test",
);

Test::More::is( $rule, undef, "invalid UID owner returns no parsed rule" );
Test::More::is( $err, "owner", "invalid UID owner reports its field" );

# #
#   LineFilter › Tests › Bad GID
#   
#   Rule with an invalid GID owner is rejected, and returns the right
#   error.
# #

( $rule, $err ) = ConfigServer::LineFilter::parse_advanced_rule(
    "tcp|out|d=22||g=root;test",
);

Test::More::is( $rule, undef, "invalid GID owner returns no parsed rule" );
Test::More::is( $err, "owner", "invalid GID owner reports its field" );

# #
#   LineFilter › Tests › Port Out Of Range
#   
#   Rule with an out of range dest port is rejected, and returns the
#   right error.
# #

( $rule, $err ) = ConfigServer::LineFilter::parse_advanced_rule(
    "tcp|in|d=70000|s=192.0.2.10",
);

Test::More::is( $rule, undef, "invalid port returns no parsed rule" );
Test::More::is( $err, "port", "invalid port reports its field" );

# #
#   LineFilter › Tests › Invalid Input
#   
#   Undef, empty, and ref inputs rejected, returns correct error for
#   each type.
# #

( $rule, $err ) = ConfigServer::LineFilter::parse_advanced_rule( undef );

Test::More::is( $rule, undef, "undef input returns no parsed rule" );
Test::More::is( $err, "rule", "undef input reports the rule field" );

( $rule, $err ) = ConfigServer::LineFilter::parse_advanced_rule( "" );

Test::More::is( $rule, undef, "empty input returns no parsed rule" );
Test::More::is( $err, "rule", "empty input reports the rule field" );

( $rule, $err ) = ConfigServer::LineFilter::parse_advanced_rule( [] );

Test::More::is( $rule, undef, "ref input returns no parsed rule" );
Test::More::is( $err, "rule", "ref input reports the rule field" );

# #
#   LineFilter › Tests › Normalize / Uppercase / Line Endings
#   
#   Uppercase rules normalized to lowercase, and remove trailing line
#   endings without errors.
# #

( $rule, $err ) = ConfigServer::LineFilter::parse_advanced_rule(
    "TCP|IN|D=443|S=192.0.2.10\r\n",
);

Test::More::is( $err, undef, "uppercase rule has no err" );
Test::More::is(
    $rule->{line},
    "tcp|in|d=443|s=192.0.2.10",
    "rule was lowercased and line endings were removed",
);

# #
#   LineFilter › Tests › Legacy Colon Separated Format
#   
#   Process legacy colon separated rules, which convert to pipe
#   separated fields, and src ipv4 addr is parsed without errors.
# #

( $rule, $err ) = ConfigServer::LineFilter::parse_advanced_rule(
    "tcp:in:d=443:s=192.0.2.10",
);

Test::More::is( $err, undef, "colon separated rule has no err" );
Test::More::is(
    $rule->{line},
    "tcp|in|d=443|s=192.0.2.10",
    "colon separated rule was converted to pipe separated fields",
);
Test::More::is( $rule->{sip}, "-s 192.0.2.10", "colon separated src IP was parsed" );

# #
#   LineFilter › Tests › Parse UDP
#   
#   Valid outbound UDP rule correctly parses protocol, direction, 
#   dest port, and dest ipv4 without errors.
# #

( $rule, $err ) = ConfigServer::LineFilter::parse_advanced_rule(
    "udp|out|d=53|d=198.51.100.53",
);

Test::More::is( $err, undef, "valid UDP rule has no err" );
Test::More::is( $rule->{protocol}, "-p udp", "UDP protocol was parsed" );
Test::More::is( $rule->{inout}, "out", "output direction was parsed" );
Test::More::is( $rule->{dport}, "--dport 53", "UDP dest port was parsed" );
Test::More::is(
    $rule->{dip},
    "-d 198.51.100.53",
    "UDP dest IPv4 addr was parsed",
);

# #
#   LineFilter › Tests › Parse ICMP
#   
#   Valid inbound ICMP rule parses protocol, converts dest port field
#   to ICMP type without errors.
# #

( $rule, $err ) = ConfigServer::LineFilter::parse_advanced_rule(
    "icmp|in|d=8|s=192.0.2.10",
);

Test::More::is( $err, undef, "valid ICMP rule has no err" );
Test::More::is( $rule->{protocol}, "-p icmp", "ICMP protocol was parsed" );
Test::More::is( $rule->{dport}, "--icmp-type 8", "ICMP type was parsed" );

# #
#   LineFilter › Tests › Parse Multiport
#   
#   Valid TCP multiport rule parses multiple dest ports, generates
#   expected multiport expression.
# #

( $rule, $err ) = ConfigServer::LineFilter::parse_advanced_rule(
    "tcp|in|d=80,443|s=192.0.2.10",
);

Test::More::is( $err, undef, "valid multiport rule has no err" );
Test::More::is(
    $rule->{dport},
    "-m multiport --dport 80,443",
    "dest multiport expression was parsed",
);

# #
#   LineFilter › Tests › Parse Src Ports
#   
#   Valid outbound TCP rule parses the src port range and dest ipv4
#   addr without errors.
# #

( $rule, $err ) = ConfigServer::LineFilter::parse_advanced_rule(
    "tcp|out|s=1024:65535|d=198.51.100.20",
);

Test::More::is( $err, undef, "valid src port rule has no err" );
Test::More::is(
    $rule->{sport},
    "--sport 1024:65535",
    "src port range was parsed",
);
Test::More::is(
    $rule->{dip},
    "-d 198.51.100.20",
    "dest IP following a src port was parsed",
);

# #
#   LineFilter › Tests › Parse IPv6
#   
#   Valid inbound TCP rule parses src ipv6 addr, identifies the
#   addr family as ipv6 without errors.
# #

( $rule, $err ) = ConfigServer::LineFilter::parse_advanced_rule(
    "tcp|in|d=443|s=2001:db8::10",
);

Test::More::is( $err, undef, "valid ipv6 rule has no err" );
Test::More::is( $rule->{iptype}, 6, "IPv6 addr reports addr family 6" );
Test::More::is( $rule->{sip}, "-s 2001:db8::10", "src ipv6 addr was parsed" );

# #
#   LineFilter › Tests › Reject Invalid Src IP
#   
#   Rule which has an invalid src IP is rejected, the right error
#   is returned.
# #

( $rule, $err ) = ConfigServer::LineFilter::parse_advanced_rule(
    "tcp|in|d=443|s=not-an-ip",
);

Test::More::is( $rule, undef, "invalid src IP returns no parsed rule" );
Test::More::is( $err, "src ip", "invalid src IP reports its field" );

# #
#   LineFilter › Tests › Reject Empty UID Fields
#   
#   Rule with an empty UID owner field is rejected, correct error is
#   returned.
# #

( $rule, $err ) = ConfigServer::LineFilter::parse_advanced_rule(
    "tcp|out|d=22||u=",
);

Test::More::is( $rule, undef, "empty UID owner returns no parsed rule" );
Test::More::is( $err, "owner", "empty UID owner reports its field" );

# #
#   LineFilter › Tests › Reject Empty GID Fields
#   
#   Rule with an empty GID owner field is rejected, correct error is
#   returned.
# #

( $rule, $err ) = ConfigServer::LineFilter::parse_advanced_rule(
    "tcp|out|d=22||g=",
);

Test::More::is( $rule, undef, "empty GID owner returns no parsed rule" );
Test::More::is( $err, "owner", "empty GID owner reports its field" );

# #
#   LineFilter › Tests › Owner Validation before IP
#   
#   Owner validation takes priority over IP validation, reports the
#   invalid owner when both fields are invalid.
# #

( $rule, $err ) = ConfigServer::LineFilter::parse_advanced_rule(
    "tcp|out|d=22|d=not-an-ip|u=root;test",
);

Test::More::is( $rule, undef, "rule with invalid IP and owner was rejected" );
Test::More::is(
    $err,
    "owner",
    "invalid owner was reported before the unused invalid IP",
);

# #
#   LineFilter › Tests › Parse Independent Rules
#   
#   UID and GID values from previous processed rules are not carried
#   over to the next rule.
# #

( $rule, $err ) = ConfigServer::LineFilter::parse_advanced_rule(
    "tcp|in|d=443|s=192.0.2.10",
);

Test::More::is( $err, undef, "rule after owner tests has no err" );
Test::More::is( $rule->{uid}, undef, "UID state did not leak from an earlier rule" );
Test::More::is( $rule->{gid}, undef, "GID state did not leak from an earlier rule" );

# #
#   LineFilter › Core › Summary (Output)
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
#   LineFilter › Core › Text Colors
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