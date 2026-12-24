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
#   @file               module_colors.t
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
#           ./tests/module_colors.t
#   
#       Run the USAGE commands below from the root of the git repo.
#   
#   
#   USAGE:
#       -   Load module directly:
#           sudo perl -I. ConfigServer/Colors.pm
#   
#       -   Check module for syntax errors:
#           sudo perl -I. -c ConfigServer/Colors.pm
#   
#       -   Run test suite:
#           Linux       sudo env CSF_SOURCE=source prove --color -v tests/module_colors.t
#                       sudo env CSF_SOURCE=installed prove --color -v tests/module_colors.t
#   
#           Windows     CMD: set "CSF_SOURCE=source" && prove --color -v tests/module_colors.t
#                       PS: $env:CSF_SOURCE = "source"; prove --color -v tests/module_colors.t
#   
#   
#   MODULES:
#       ConfigServer::Colors()
#           /usr/local/csf/lib/ConfigServer/Colors.pm
#   
#   
#   NOTES:
#       Colors is the one terminal color table used by CSF / LFD perl
#       code. Colors are only returned when the output is a terminal,
#       and are turned off when NO_COLOR is set.
#   
#       Tests that need a real terminal are skipped when none is
#       available ( eg: cron, CI ).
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
    RUNTIME_MODULE    => "ConfigServer/Colors.pm",
    RUNTIME_INSTALLED => "/usr/local/csf/lib/ConfigServer/Colors.pm",
    RUNTIME_PACKAGE   => "ConfigServer::Colors",
    RUNTIME_TEST      => "module_colors.t",
};

BEGIN
{
    $ENV{DEBUG} = TESTS_DEBUG_LEVEL
        if !$ENV{CSF_TEST_CHILD};
}

# #
#   Colors › Modules › List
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
    ConfigServer::Colors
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
#   Colors › Modules › Load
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
#   Colors › Core › Manually Load Modules
#   
#   These are commented out because I opted to change the loading 
#   order below, and load local copies first.
# #

# use ConfigServer::Colors ( );
# use ConfigServer::Config;

# #
#   Colors › Core › Colors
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
#   Colors › Core › Colors › On / Off
#   
#   Colored output is turned off when:
#       -   Env var NO_COLOR set
#       -   Output sent to a file or another cmd. No check when ran
#           by 'prove', since prove always captures output.
#       -   Old Windows terminal that can't show any colors
# #

our @WIN_CONSOLE;       # keep; if removed, perl closes the output

# #
#   Colors › Core › Colors › Windows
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
#   Colors › Helpers › Field › Note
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
#   Colors › Helpers › Field › Parse Value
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
#   Colors › Helpers › Field › Show Value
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
#   Colors › Helpers › Show Text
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
#   Colors › Helpers › Show Escapes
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
#   Colors › Helpers › Run Sub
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
#   Colors › Helpers › Terminal Handle
#   
#   Find handle that is the terminal for tests that need colors on.
#   prove will capture STDOUT, so we try STDERR and /dev/tty.
#   
#   @return     fh              glob|undef  Terminal handle; undef if none
# #

sub _tty_handle
{
    return \*STDERR
        if -t STDERR;

    if ( $^O ne 'MSWin32' and open( my $TTY, '>', '/dev/tty' ) )
    {
        return $TTY
            if -t $TTY;

        close( $TTY );
    }

    return;
}

# #
#   Colors › Core › Module List
#   
#   Print file being tested, and full list of all CSF modules and paths.
#   
#   File being tested are picked in order:
#       1.  RUNTIME_FILE_ENV        env var path (when set)
#       2.  %INC                    path perl loaded module from
#       3.  RUNTIME_INSTALLED       when testing installed instance
#       4.  ./src/RUNTIME_MODULE    when testing repo source
#   
#   @vars       $path_loaded        /tmp/csf/tests/../src/ConfigServer/Colors.pm
#               $path_full          /tmp/csf/src/ConfigServer/Colors.pm
#               $module             ConfigServer/Colors.pm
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
#   Colors › Module › API
#   
#   Make sure module has all the subs and constants we need for
#   tests.
# #

for my $sub_name (
    qw(
        enabled
        colors
    )
)
{
    my $sub_ref             = ConfigServer::Colors->can( $sub_name );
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
    my $const_ref           = ConfigServer::Colors->can( $constant_name );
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
#   Colors › Tests › Color Names
#   
#   Every color name used by csf must be in the table.
#   Missing name prints nothing and causes 'unitialized' warning in
#   calls.
#   
#   Also check for old color names that were renamed; (or colors I 
#   can't spell), they must NOT be in the table:
#       reset       =>  end
#       fucsia*     =>  fuchsia*
# #

my @names_expected = qw(
    end bold dim uline blink
    white greyl greym greyd
    redl redm redd
    purplel purplem purpled
    bluel bluem blued
    fuchsial fuchsiam fuchsiad
    orangel orangem oranged
    yellowl yellowm yellowd
    greenl greenm greend
    navy olive peach cyan
    bgEnd fgEnd
    bgVerbose bgDebug bgInfo bgOk bgWarn bgDanger bgError
    bgBlueDark bgYellowDark
);

my $colors_default = ConfigServer::Colors::colors( );
Test::More::is( ref( $colors_default ), 'HASH', "colors() returns a hashref" );

my @names_missing = grep { !exists( $colors_default->{$_} ) } @names_expected;
Test::More::is_deeply( \@names_missing, [ ], "every expected color name exists" );

note(
    _field_note( 'Expected', scalar( @names_expected ) . " names" ) . "\n" .
    _field_note( 'Actual', scalar( keys %{$colors_default} ) . " names" ) . "\n" .
    _field_note( 'Missing', @names_missing ? join( ', ', @names_missing ) : 'none' ) . "\n" .
    " \n\n"
);

# #
#   Apparently I can't spell 'fucsia', so this is needed.
#   'reset' was also re-named to 'end'.
# #

for my $name_old ( qw( reset fucsial fucsiam fucsiad ) )
{
    Test::More::ok( !exists( $colors_default->{$name_old} ), "old color name [ $name_old ] was removed" );
}

# #
#   Colors › Tests › NO_COLOR
#   
#   Env var NO_COLOR set to any non empty value turns colors off,
#   even if we do it in a terminal.
#   
#   @ref    https://no-color.org
#           https://github.com/Aetherinox/csf-firewall/issues/157
# #

{
    local $ENV{NO_COLOR} = '1';

    Test::More::is( ConfigServer::Colors::enabled( ), 0, "NO_COLOR=1 turns colors off ( STDOUT )" );
    Test::More::is( ConfigServer::Colors::enabled( \*STDERR ), 0, "NO_COLOR=1 turns colors off ( STDERR )" );

    my $colors_off  = ConfigServer::Colors::colors( );
    my @names_set   = grep { $colors_off->{$_} ne '' } keys %{$colors_off};

    Test::More::is_deeply( \@names_set, [ ], "NO_COLOR=1 makes every color an empty str" );
    Test::More::is(
        scalar( keys %{$colors_off} ),
        scalar( keys %{$colors_default} ),
        "NO_COLOR=1 keeps the same color names",
    );

    note(
        _field_note( 'NO_COLOR', $ENV{NO_COLOR} ) . "\n" .
        _field_note( 'bluel', _esc_show( $colors_off->{bluel} ) ) . "\n" .
        _field_note( 'Non-empty', @names_set ? join( ', ', sort @names_set ) : 'none' ) . "\n" .
        " \n\n"
    );
}

{
    local $ENV{NO_COLOR} = '';
    my $expect = -t STDERR ? 1 : 0;

    Test::More::is(
        ConfigServer::Colors::enabled( \*STDERR ),
        $expect,
        "NO_COLOR='' ( empty ) does not turn colors off",
    );
}

# #
#   Colors › Tests › Not Terminal
#   
#   Pipes and files should not be detected as a terminal; colors 
#   should be off.
#   
#   This functionality is for outputs such as cron mail and control
#   web panel (CWP)
#   
#   CWP's web interface shows a textfield which prints output that
#   comes from CSF itself. Prior to the Colors package; output would
#   also contain ansi colors codes; which is not what we want.
#   
#   The env var NO_COLOR allows us to strip colors from output before
#   being sent to the user.
# #

{
    local $ENV{NO_COLOR};
    delete $ENV{NO_COLOR};

    pipe( my $PIPE_R, my $PIPE_W ) or die "Unable to create pipe: $!";
    Test::More::is( ConfigServer::Colors::enabled( $PIPE_W ), 0, "pipe is not a terminal; colors off" );

    my $colors_pipe = ConfigServer::Colors::colors( $PIPE_W );
    my @names_set   = grep { $colors_pipe->{$_} ne '' } keys %{$colors_pipe};

    Test::More::is_deeply( \@names_set, [ ], "pipe makes every color an empty str" );

    close( $PIPE_R );
    close( $PIPE_W );

    open( my $FILE, '+>', undef ) or die "Unable to create temp file: $!";
    Test::More::is( ConfigServer::Colors::enabled( $FILE ), 0, "file is not a terminal; colors off" );
    close( $FILE );

    my $stdout_tty = -t STDOUT ? 1 : 0;
    Test::More::is( ConfigServer::Colors::enabled( ), $stdout_tty, "default handle is STDOUT" );

    note(
        _field_note( 'STDOUT tty', $stdout_tty ? 'Yes' : 'No' ) . "\n" .
        _field_note( 'enabled( )', ConfigServer::Colors::enabled( ) ) . "\n" .
        " \n\n"
    );
}

# #
#   Colors › Tests › Terminal
#   
#   In terminal, colors are on and all values have escape codes.
#   Skipped when no terminal is detected (cron/mail, cwp).
# #

SKIP:
{
    local $ENV{NO_COLOR};
    delete $ENV{NO_COLOR};

    my $tty = _tty_handle( );
    Test::More::skip( "no terminal available", 5 )
        if !$tty;

    Test::More::is( ConfigServer::Colors::enabled( $tty ), 1, "terminal turns colors on" );

    my $colors_on   = ConfigServer::Colors::colors( $tty );
    my @names_bad   = grep { $colors_on->{$_} !~ /\A\e\[[0-9;]+m\z/ } keys %{$colors_on};

    Test::More::is_deeply( \@names_bad, [ ], "every color is an escape code on a terminal" );
    Test::More::is( $colors_on->{end},      "\e[0m", "end is the reset code" );
    Test::More::is( $colors_on->{bluel},    "\e[38;5;39m", "bluel has the expected code" );
    Test::More::is( $colors_on->{bgInfo},   "\e[1;38;5;15;48;5;27m", "bgInfo has the expected code" );

    note(
        _field_note( 'end', _esc_show( $colors_on->{end} ) ) . "\n" .
        _field_note( 'bluel', _esc_show( $colors_on->{bluel} ) ) . "\n" .
        _field_note( 'bgInfo', _esc_show( $colors_on->{bgInfo} ) ) . "\n" .
        _field_note( 'Bad', @names_bad ? join( ', ', sort @names_bad ) : 'none' ) . "\n" .
        " \n\n"
    );
}

# #
#   Colors › Tests › Return a Copy
#   
#   Changing returned hash must NOT change the next call
# #

{
    my $first           = ConfigServer::Colors::colors( );
    $first->{bluel}     = 'changed';
    delete $first->{end};

    my $second          = ConfigServer::Colors::colors( );
    Test::More::isnt( $second->{bluel},         'changed', "changing a returned value does not change the table" );
    Test::More::ok( exists( $second->{end} ),   "deleting a returned name does not change the table" );
}

# #
#   Colors › Tests › No Warnings
#   
#   Colors subroutines enabled() and colors() run without warnings/
#   errors, even with the handle being undef
# #

{
    my ( $res, $err, $warn ) = _runsub( sub { ConfigServer::Colors::colors( undef ) } );
    Test::More::is( ref( $res ),    'HASH', "colors( undef ) returns a hashref" );
    Test::More::is( $err, '',       "colors( undef ) has no err" );
    Test::More::is( $warn, '',      "colors( undef ) has no warnings" );

    ( $res, $err, $warn ) = _runsub( sub { ConfigServer::Colors::enabled( undef ) } );
    Test::More::like( $res,         qr/\A[01]\z/, "enabled( undef ) returns 0 or 1" );
    Test::More::is( $warn, '',      "enabled( undef ) has no warnings" );
}

# #
#   Colors › Tests › No Dependencies
#   
#   Colors should NOT load other ConfigServer modules. Logger loads
#   DebugLocal, and both use Colors. 
#   
#   Avoid an endless loop. (Circular Module Dependencies)
# #

{
    my @modules_other = grep { $_ ne RUNTIME_MODULE() } @modules_csf;
    Test::More::is_deeply( \@modules_other, [ ], "Detect circular module dependencies; Colors loads no other ConfigServer modules" );

    note(
        _field_note( 'Loaded', join( ', ', @modules_csf ) ) . "\n" .
        " \n\n"
    );
}

# #
#   Colors › Tests › Callers Use Known Names
#   
#   Scan the entirety of CSF for $C{name}, make sure every name is
#   in the color table. 
#   
#   This ensures we catch typos, like when I can't spell 'fucsia'.
#   
#   Also detects names that were renamed (eg: reset => end).
#   
#   Only files that load ConfigServer::Colors are checked; files
#   with their own %C table (eg: these tests), are skipped.
# #

{
    my $base_dir    = $runtime eq "installed" ? "/usr/local/csf" : "$FindBin::Bin/../src";
    my $lib_dir     = $runtime eq "installed" ? "/usr/local/csf/lib" : "$FindBin::Bin/../src";
    my @files       = (
        glob( "$lib_dir/ConfigServer/*.pm" ),
        $runtime eq "installed"
            ? ( glob( "$base_dir/bin/*.pl" ), "/etc/cron.daily/csget" )
            : ( glob( "$base_dir/*.pl" ) ),
    );

    my %names_unknown;
    my $files_checked_i = 0;

    for my $file ( @files )
    {
        next
            if !-f $file;

        open( my $IN, '<', $file ) or next;
        my $text = do { local $/; <$IN> };
        close( $IN );

        next
            if $text !~ /ConfigServer::Colors::colors/;

        $files_checked_i++;

        while ( $text =~ /\$C\{\s*([A-Za-z0-9_]+)\s*\}/g )
        {
            my $name = $1;
            ( my $short = $file ) =~ s{\A.*/}{};

            $names_unknown{ "$short: $name" }++
                if !exists( $colors_default->{$name} );
        }
    }

    Test::More::ok( $files_checked_i > 0, "found CSF files that use ConfigServer::Colors" );
    Test::More::is_deeply( [ sort keys %names_unknown ], [ ], "every \$C{name} used in CSF exists in the table" );

    note(
        _field_note( 'Files', "$files_checked_i checked" ) . "\n" .
        _field_note( 'Unknown', %names_unknown ? join( "\n", sort keys %names_unknown ) : 'none' ) . "\n" .
        " \n\n"
    );
}

# #
#   Colors › Core › Summary (Output)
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
#   Colors › Core › Text Colors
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