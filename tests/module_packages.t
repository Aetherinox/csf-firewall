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
#   @updated            12.24.2026
#   @file               module_packages.t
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
#           ./tests/module_packages.t
#   
#       Run the USAGE commands below from the root of the git repo.
#   
#   
#   USAGE:
#       -   Load module directly:
#           sudo perl -I. ConfigServer/Packages.pm
#   
#       -   Check module for syntax errors:
#           sudo perl -I. -c ConfigServer/Packages.pm
#   
#       -   Run test suite:
#           Linux       sudo env CSF_SOURCE=source prove --color -v tests/module_packages.t
#                       sudo env CSF_SOURCE=installed prove --color -v tests/module_packages.t
#   
#           Windows     CMD: set "CSF_SOURCE=source" && prove --color -v tests/module_packages.t
#                       PS: $env:CSF_SOURCE = "source"; prove --color -v tests/module_packages.t
#   
#   
#   MODULES:
#       ConfigServer::Packages()
#           /usr/local/csf/lib/ConfigServer/Packages.pm
#   
#   
#   NOTES:
#       Programs such as apt and dnf are faked, so the results are the
#       same on every server. Nothing gets installed.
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
#           Eg: ConfigServer/Packages.pm
#               lfd.pl
#   
#   RUNTIME_INSTALLED
#       Path of the file being tested on an installed server.
#           Eg: /usr/local/csf/lib/ConfigServer/Packages.pm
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
    RUNTIME_MODULE      => "ConfigServer/Packages.pm",
    RUNTIME_INSTALLED   => "/usr/local/csf/lib/ConfigServer/Packages.pm",
    RUNTIME_PACKAGE     => "ConfigServer::Packages",
    RUNTIME_TEST        => "module_packages.t",
};

BEGIN
{
    $ENV{DEBUG} = TESTS_DEBUG_LEVEL
        if !$ENV{CSF_TEST_CHILD};
}

# #
#   Packages › Modules › List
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
    ConfigServer::Packages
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
#   Packages › Modules › Load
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
#   Packages › Core › Manually Load Modules
#   
#   These are commented out because I opted to change the loading 
#   order below, and load local copies first.
# #

# use ConfigServer::Logger ( );
# use ConfigServer::Config;

# #
#   Packages › Core › Colors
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
#   Packages › Core › Colors › On / Off
#   
#   Colored output is turned off when:
#       -   Env var NO_COLOR set
#       -   Output sent to a file or another cmd. No check when ran
#           by 'prove', since prove always captures output.
#       -   Old Windows terminal that can't show any colors
# #

our @WIN_CONSOLE;       # keep; if removed, perl closes the output

# #
#   Packages › Core › Colors › Windows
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
#   Packages › Helpers › Field › Note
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
#   Packages › Helpers › Field › Parse Value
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
#   Packages › Helpers › Field › Show Value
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
#   Packages › Helpers › Show Text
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
#   Packages › Helpers › Show Escapes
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
#   Packages › Helpers › Run Sub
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
#   Packages › Core › Module List
#   
#   Print file being tested, and full list of all CSF modules and paths.
#   
#   File being tested are picked in order:
#       1.  RUNTIME_FILE_ENV        env var path (when set)
#       2.  %INC                    path perl loaded module from
#       3.  RUNTIME_INSTALLED       when testing installed instance
#       4.  ./src/RUNTIME_MODULE    when testing repo source
#   
#   @vars       $path_loaded        /tmp/csf/tests/../src/ConfigServer/Packages.pm
#               $path_full          /tmp/csf/src/ConfigServer/Packages.pm
#               $module             ConfigServer/Packages.pm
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
#   Packages › Module › API
#   
#   Make sure module has all the subs and constants we need for
#   tests.
# #

for my $sub_name (
    qw(
        _which
        getcommand
        hasmodule
        hasbin
        checkpackage
    )
)
{
    my $sub_ref             = ConfigServer::Packages->can( $sub_name );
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
    my $const_ref           = ConfigServer::Packages->can( $constant_name );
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
#   Packages › Helpers › Fake / Simulate Programs
#   
#   Temp replace ConfigServer::Packages::_which() so that the
#   callback sees only the programs listed in $bins as installed.
#   
#   Full path must match exactly.
#   
#   App name without '/' matches the basename of a listed path.
#   
#   Original lookup restored after the callback.
#   
#   @usage      _with_bins( [ '/usr/bin/apt' ], sub { ... } );
#   
#   @params     bins            arrayref    Full paths of installed programs
#               cb              coderef     Code to run
#   @return                     mixed       Result of the code
# #

sub _with_bins
{
    my ( $bins, $cb ) = @_;

    no warnings 'redefine';
    local *ConfigServer::Packages::_which = sub
    {
        my ( $bin ) = @_;
        for my $path ( @{$bins} )
        {
            return $path
                if $path eq $bin or ( $bin !~ m{/} and $path =~ m{/\Q$bin\E\z} );
        }

        return undef;
    };

    return $cb->( );
}

# #
#   Packages › Helpers › Check Command
#   
#   Make sure getcommand() builds the right command to install a pkg.
#   
#   Simulates that the listed apps are installed so that the same test
#   can run on machines with different pkg managers.
#       Ex:     When apt is available, it should produce 'apt install curl'
#   
#   Call getcommand( ) twice to check both ways it can be used:
#       1.  my @list = getcommand( ... );   # Manager, pkg name, and cmd
#       2.  my $cmd  = getcommand( ... );   # Command only
#   
#   Check that each call returns expected results w/o errs or warnings.
#   
#   @usage      _check_cmd( [ '/usr/bin/apt' ], [ all => 'curl' ], [ 'apt', 'curl', 'apt install curl' ], 'apt' );
#   
#   @params     bins            arrayref    Paths to prog (treat as installed)
#               args            arrayref    Args passed to getcommand( )
#               expect          arrayref    Expected manager, pkg name, and cmd
#               name            str         Test name
#   @return     void
# #

sub _check_cmd
{
    my ( $bins, $args, $expect, $name ) = @_;

    local $Test::Builder::Level = $Test::Builder::Level + 1;        # show line of test, not this sub

    my ( $list, $list_err, $list_warn ) = _runsub( sub
    {
        return _with_bins( $bins, sub { return [ ConfigServer::Packages::getcommand( @{$args} ) ]; } );
    } );

    my ( $cmd, $err_cmd, $warn_cmd ) = _runsub( sub
    {
        return _with_bins( $bins, sub { return scalar( ConfigServer::Packages::getcommand( @{$args} ) ); } );
    } );

    Test::More::is_deeply( $list, $expect, "$name; list" );
    Test::More::is( $cmd, $expect->[ 2 ], "$name; cmd only" );
    Test::More::is( $list_err . $list_warn . $err_cmd . $warn_cmd, '', "$name; no errs or warnings" );
    Test::More::note(
        _field_note( 'Installed', join( ', ', @{$bins} ) ) . "\n" .
        _field_note( 'Command', _field_show( $cmd ) ) .
        " \n\n"
    );
}

# #
#   Packages › Helpers › Write File
#   
#   Create test file / replace its contents if already exists.
#   
#   @params     path            str         Path to test file
#               text            str         Text to write
#               mode            int|undef   (Optional) file perms
#   @return     void
# #

sub _write_file
{
    my ( $path, $text, $mode ) = @_;

    open( my $FH, '>', $path )
        or die "Cannot write $path: $!\n";

    print { $FH } $text;
    close( $FH );

    chmod( $mode, $path )
        if defined( $mode );
}

# #
#   Packages › Core › Temp Folder
#   
#   Delete when tests finish.
# #

my $tmp_dir = File::Temp::tempdir( 'csf-packages-XXXXXX', TMPDIR => 1, CLEANUP => 1 );

# #
#   Packages › Tests › Which
#   
#   Uses real files in temp folder. Skip on Windows, since Windows
#   doesn't use file perms to decide if a file can be ran.
# #

SKIP:
{
    Test::More::skip( "Windows does not have exec perms", 15 )
        if $^O eq 'MSWin32';

    my $dir_a = "$tmp_dir/a";
    my $dir_b = "$tmp_dir/b";

    mkdir( $dir_a );
    mkdir( $dir_b );
    mkdir( "$dir_a/csftest-dir", 0755 );

    _write_file( "$dir_a/csftest-both",     "#!/bin/sh\n",  0755 );
    _write_file( "$dir_b/csftest-both",     "#!/bin/sh\n",  0755 );
    _write_file( "$dir_b/csftest-b",        "#!/bin/sh\n",  0755 );
    _write_file( "$dir_a/csftest-noexec",   "text\n",       0644 );

    local $ENV{PATH} = "$dir_a:$dir_b";

    for my $case (
        [ 'csftest-b',                  "$dir_b/csftest-b",     'found in second folder' ],
        [ 'csftest-both',               "$dir_a/csftest-both",  'in both folders; first one is used' ],
        [ 'csftest-missing',            undef,                  'not found' ],
        [ 'csftest-noexec',             undef,                  'file without exec perms is not a program' ],
        [ 'csftest-dir',                undef,                  'folder is not a program' ],
        [ "$dir_b/csftest-b",           "$dir_b/csftest-b",     'full path found' ],
        [ "$dir_b/csftest-missing",     undef,                  'full path not found' ],
        [ "$dir_a/csftest-noexec",      undef,                  'full path without exec perms' ],
        [ "$dir_a/csftest-dir",         undef,                  'full path is a folder' ],
        [ '',                           undef,                  'empty name' ],
        [ undef,                        undef,                  'undef name' ],
    )
    {
        my ( $bin, $expect, $name ) = @{$case};
        Test::More::is( ConfigServer::Packages::hasbin( $bin ), $expect, "[Which] $name" );
    }

    # #
    #   PATH        a list of folders to search for programs:
    #                   eg:     /usr/bin:/bin
    #   
    #   A program should still be installed even if the list:
    #       -   uses ';' instead of ':'
    #       -   has extra ':' with no folder between them
    # #

    $ENV{PATH} = "$dir_a;$dir_b";
    Test::More::is( ConfigServer::Packages::hasbin( 'csftest-b' ), "$dir_b/csftest-b", "[Which] PATH separated with ';'" );

    $ENV{PATH} = "::$dir_b:";
    Test::More::is( ConfigServer::Packages::hasbin( 'csftest-b' ), "$dir_b/csftest-b", "[Which] PATH with empty entries" );

    # #
    #   Cron and web servers can run with no PATH; sys folders are
    #   used. Every server has sh
    # #

    $ENV{PATH} = '';
    Test::More::like( ConfigServer::Packages::hasbin( 'sh' ), qr{\A/.+/sh\z}, "[Which] empty PATH uses system folders" );

    delete( $ENV{PATH} );
    Test::More::like( ConfigServer::Packages::hasbin( 'sh' ), qr{\A/.+/sh\z}, "[Which] missing PATH uses system folders" );
}

# #
#   Packages › Tests › Package Managers
#   
#   Check that each pkg manager makes the right install cmd.
# #

for my $case (
    [ 'apt',        '/usr/bin/apt',         'apt install csfpkg1' ],
    [ 'dnf',        '/usr/bin/dnf',         'dnf install csfpkg1' ],
    [ 'yum',        '/usr/bin/yum',         'yum install csfpkg1' ],
    [ 'pacman',     '/usr/bin/pacman',      'pacman -S csfpkg1' ],
    [ 'apk',        '/sbin/apk',            'apk add csfpkg1' ],
    [ 'zypper',     '/usr/bin/zypper',      'zypper install csfpkg1' ],
    [ 'proteus',    '/usr/bin/proteus',     'proteus install csfpkg1' ],
    [ 'csfpkg',     '/usr/bin/csfpkg',      'csfpkg install csfpkg1' ],
)
{
    my ( $mgr, $path, $cmd ) = @{$case};

    _check_cmd( [ $path ],              [ all => 'csfpkg1' ],   [ $mgr, 'csfpkg1', $cmd ], "[Manager] $mgr with key 'all'" );
    _check_cmd( [ $path ],              [ $mgr => 'csfpkg1' ],  [ $mgr, 'csfpkg1', $cmd ], "[Manager] $mgr with its own key" );
    _check_cmd( [ "/opt/csf/$mgr" ],    [ all => 'csfpkg1' ],   [ $mgr, 'csfpkg1', $cmd ], "[Manager] $mgr in another folder of PATH" );
}

_check_cmd( [ '/usr/bin/apt-get' ],                     [ all => 'curl' ], [ 'apt', 'curl', 'apt-get install curl' ],   "[Manager] apt-get if apt is missing" );
_check_cmd( [ '/usr/bin/apt-get', '/usr/bin/apt' ],     [ all => 'curl' ], [ 'apt', 'curl', 'apt install curl' ],       "[Manager] apt is used before apt-get" );

# #
#   Packages › Tests › Perl Module Installers
#   
#   cpanm and cpan are only used to install perl modules. They can't
#   install things like openssl. They should also ignore 'all' since
#   they don't install normal pkgs.
# #

for my $mgr ( 'cpanm', 'cpan' )
{
    _check_cmd( [ "/usr/bin/$mgr" ],    [ $mgr => 'Net::SSLeay' ],  [ $mgr, 'Net::SSLeay', "$mgr Net::SSLeay" ],    "[Installer] $mgr with its own key" );
    _check_cmd( [ "/usr/bin/$mgr" ],    [ all => 'openssl' ],       [ 'Unknown', 'Unknown', 'Unknown' ],            "[Installer] $mgr is not used for key 'all'" );
}

# #
#   Packages › Tests › Order
#   
#   If server has more than one pkg manager, getcommand( ) should 
#   always pick the same one:
#       -   apt before any others
#       -   dnf before yum
#       -   cpanm before cpan
#       -   Sys pkg managers ( apt, dnf, ... ) before cpanm / cpan
#   
#   Pkg managers are listed in the wrong order, to test if the order
#   of the list doesn't matter
# #

my @bins_all = map { "/usr/bin/$_" } qw( cpan cpanm csfpkg proteus zypper apk pacman yum dnf apt );

_check_cmd( [ @bins_all ],                          [ all => 'curl' ],                          [ 'apt', 'curl', 'apt install curl' ],                  "[Order] apt is first" );
_check_cmd( [ '/usr/bin/yum', '/usr/bin/dnf' ],     [ all => 'curl' ],                          [ 'dnf', 'curl', 'dnf install curl' ],                  "[Order] dnf before yum" );
_check_cmd( [ '/usr/bin/cpan', '/usr/bin/cpanm' ],  [ cpan => 'A::B', cpanm => 'A::B' ],        [ 'cpanm', 'A::B', 'cpanm A::B' ],                      "[Order] cpanm before cpan" );
_check_cmd( [ '/usr/bin/apt', '/usr/bin/cpan' ],    [ cpan => 'A::B', apt => 'liba-b-perl' ],   [ 'apt', 'liba-b-perl', 'apt install liba-b-perl' ],    "[Order] system package before cpan" );

# #
#   Packages › Tests › No Match
#   
#   If getcommand( ) can't build an install cmd, it should return
#   'Unknown'. Happens when:
#       -   No pkg manager installed
#       -   No pkg name specified
#       -   Name is for a manager not installed
#   
#   Last Test:  apt and apk both installed, but only apk has the 
#               pkg name we asked for. It must skip apt, and use apk.
# #

my @unknown = ( 'Unknown', 'Unknown', 'Unknown' );

_check_cmd( [ ],                                [ all => 'curl' ],      [ @unknown ],                       "[No Match] no package manager installed" );
_check_cmd( [ @bins_all ],                      [ ],                    [ @unknown ],                       "[No Match] no args" );
_check_cmd( [ @bins_all ],                      [ all => '' ],          [ @unknown ],                       "[No Match] empty package name" );
_check_cmd( [ @bins_all ],                      [ all => undef ],       [ @unknown ],                       "[No Match] undef package name" );
_check_cmd( [ '/usr/bin/apt' ],                 [ dnf => 'curl' ],      [ @unknown ],                       "[No Match] name only for a manager that is not installed" );
_check_cmd( [ '/usr/bin/apt', '/usr/bin/apk' ], [ apk => 'curl' ],      [ 'apk', 'curl', 'apk add curl' ],  "[No Match] manager without a name is skipped" );

# #
#   Packages › Tests › Fallback
# #

_check_cmd( [ ],                                [ all => 'curl', fallback => 'make install' ],              [ 'fallback', '', 'make install' ],         "[Fallback] used if no manager installed" );
_check_cmd( [ '/usr/bin/apt' ],                 [ dnf => 'curl', fallback => 'make install' ],              [ 'fallback', '', 'make install' ],         "[Fallback] used if manager has no name" );
_check_cmd( [ '/usr/bin/apt' ],                 [ all => 'curl', fallback => 'make install' ],              [ 'apt', 'curl', 'apt install curl' ],      "[Fallback] not used if manager found" );
_check_cmd( [ ],                                [ all => 'curl', fallback => '' ],                          [ @unknown ],                               "[Fallback] empty fallback is ignored" );

# #
#   Packages › Tests › Custom
#   
#   Text used on every server. Hash is only used for the manager
#   that is installed on the server
# #

_check_cmd( [ '/usr/bin/apt' ],                 [ all => 'curl', custom => 'run this' ],                    [ 'custom', '', 'run this' ],                       "[Custom] text replaces everything" );
_check_cmd( [ ],                                [ custom => 'run this' ],                                   [ 'custom', '', 'run this' ],                       "[Custom] text works without a manager" );
_check_cmd( [ '/usr/bin/apt' ],                 [ all => 'curl', custom => '' ],                            [ 'apt', 'curl', 'apt install curl' ],              "[Custom] empty text is ignored" );
_check_cmd( [ '/usr/bin/dnf' ],                 [ custom => { dnf => 'dnf --enablerepo=crb install x' } ],  [ 'dnf', '', 'dnf --enablerepo=crb install x' ],    "[Custom] hash; command for this manager" );
_check_cmd( [ '/usr/bin/dnf' ],                 [ all => 'x', custom => { dnf => 'dnf -y install x' } ],    [ 'dnf', 'x', 'dnf -y install x' ],                 "[Custom] hash; package name is kept" );
_check_cmd( [ '/usr/bin/apt' ],                 [ all => 'x', custom => { dnf => 'dnf -y install x' } ],    [ 'apt', 'x', 'apt install x' ],                    "[Custom] hash; other manager uses the normal command" );
_check_cmd( [ '/usr/bin/apt' ],                 [ all => 'x', custom => { apt => '' } ],                    [ 'apt', 'x', 'apt install x' ],                    "[Custom] hash; empty command is ignored" );

# #
#   Packages › Tests › Prefer
#   
#   Usually, 'apt' is picked first, cpan last. The 'prefer' key 
#   changes which one is tried first.
#       Eg:     getcommand( apt => '...', cpan => '...', prefer => 'cpan' )
#   
#   Can also be a list. If the first one is not installed, next one
#   is tried:
#       prefer => [ 'cpan', 'cpanm' ]
#   
#   If none can be used; normal order used
# #

my @prefer_names = ( cpan => 'A::B', cpanm => 'A::B', apt => 'liba-b-perl', dnf => 'perl-A-B' );

_check_cmd( [ @bins_all ],                          [ @prefer_names, prefer => 'cpan' ],                [ 'cpan', 'A::B', 'cpan A::B' ],                        "[Prefer] text" );
_check_cmd( [ @bins_all ],                          [ @prefer_names, prefer => [ 'cpan', 'cpanm' ] ],   [ 'cpan', 'A::B', 'cpan A::B' ],                        "[Prefer] list; first one is used" );
_check_cmd( [ '/usr/bin/apt', '/usr/bin/cpanm' ],   [ @prefer_names, prefer => [ 'cpan', 'cpanm' ] ],   [ 'cpanm', 'A::B', 'cpanm A::B' ],                      "[Prefer] list; second one if first is missing" );
_check_cmd( [ '/usr/bin/dnf', '/usr/bin/apt' ],     [ @prefer_names, prefer => [ 'cpan', 'cpanm' ] ],   [ 'apt', 'liba-b-perl', 'apt install liba-b-perl' ],    "[Prefer] none installed; normal order" );
_check_cmd( [ @bins_all ],                          [ @prefer_names, prefer => 'csf-missing' ],         [ 'apt', 'liba-b-perl', 'apt install liba-b-perl' ],    "[Prefer] unknown name is ignored" );
_check_cmd( [ @bins_all ],                          [ @prefer_names, prefer => '' ],                    [ 'apt', 'liba-b-perl', 'apt install liba-b-perl' ],    "[Prefer] empty text is ignored" );
_check_cmd( [ @bins_all ],                          [ @prefer_names, prefer => [ ] ],                   [ 'apt', 'liba-b-perl', 'apt install liba-b-perl' ],    "[Prefer] empty list is ignored" );
_check_cmd( [ @bins_all ],                          [ apt => 'x', prefer => 'cpan' ],                   [ 'apt', 'x', 'apt install x' ],                        "[Prefer] preferred manager without a name is skipped" );

# #
#   Packages › Tests › Has Module
#   
#   Test if hasmodule() can tell which perl module is safe to load.
#   
#   Create perl modules in a tmp folder so test three cases::
#       1.  Module loads
#       2.  Module fails to load
#       3.  Loads with a warning
#   
#       CSFTestGood         Load successful
#       CSFTest::Sub        Load successful with a name that has ::
#       CSFTestDies         Stop with err while loading
#       CSFTestNeeds        Fail load because it needs a missing module
#       CSFTestWarns        Load successful, but throws warning
#   
#   Check if missing or invalid names return '0'. Errs and warnings
#   stay hidden, and a second check uses the saved result again
# #

{
    my $dir_lib = "$tmp_dir/lib";
    mkdir( $dir_lib );
    mkdir( "$dir_lib/CSFTest" );

    _write_file( "$dir_lib/CSFTestGood.pm",     "package CSFTestGood;\n1;\n" );
    _write_file( "$dir_lib/CSFTest/Sub.pm",     "package CSFTest::Sub;\n1;\n" );
    _write_file( "$dir_lib/CSFTestDies.pm",     "package CSFTestDies;\ndie 'broken';\n1;\n" );
    _write_file( "$dir_lib/CSFTestNeeds.pm",    "package CSFTestNeeds;\nuse CSFTestNotInstalled ( );\n1;\n" );
    _write_file( "$dir_lib/CSFTestWarns.pm",    "package CSFTestWarns;\nwarn 'text';\n1;\n" );

    local @INC = ( $dir_lib, @INC );

    # #
    #   Lfd includes its own die handler; a missing module should not
    #   call it.
    # #

    my $died = 0;
    local $SIG{__DIE__} = sub
    {
        $died++;
    };

    for my $case (
        [ 'CSFTestGood',            1,  'installed' ],
        [ 'CSFTest::Sub',           1,  'installed; name with ::' ],
        [ 'CSFTestNotInstalled',    0,  'not installed' ],
        [ 'CSFTestDies',            0,  'installed, but dies when loaded' ],
        [ 'CSFTestNeeds',           0,  'installed, but needs a missing module' ],
        [ 'CSFTestWarns',           1,  'installed; warnings are hidden' ],
        [ undef,                    0,  'undef name' ],
        [ '',                       0,  'empty name' ],
        [ 'CSFTestGood::',          0,  'name ends with ::' ],
        [ '::CSFTestGood',          0,  'name starts with ::' ],
        [ 'CSFTest/Sub',            0,  'name with slash' ],
        [ '../lib/CSFTestGood',     0,  'name with ../' ],
        [ 'CSFTestGood; die',       0,  'name with code' ],
        [ "CSFTestGood\n",          0,  'name with new line' ],
    )
    {
        my ( $module, $expect, $name )  = @{$case};
        my ( $res, $err, $warn )        = _runsub( sub { return ConfigServer::Packages::hasmodule( $module ); } );

        Test::More::is( $res, $expect, "[Module] $name" );
        Test::More::is( $err . $warn, '', "[Module] $name; no errs or warnings" );
    }

    Test::More::is( $died, 0, "[Module] die handler is not called" );

    # #
    #   Result saved. Module installed later isn't seen until CSF /
    #   LFD starts again.
    # #

    _write_file( "$dir_lib/CSFTestNotInstalled.pm", "package CSFTestNotInstalled;\n1;\n" );
    Test::More::is( ConfigServer::Packages::hasmodule( 'CSFTestNotInstalled' ), 0, "[Module] result is saved" );
}

# #
#   Packages › Tests › Check Package
#   
#   Installed:      ( 1, undef, name )          or  undef
#   Missing:        ( 0, install cmd, name )    or  install cmd
# #

for my $case (
    [ [ module => 'File::Temp' ],                                       [ 1, undef, 'File::Temp' ],                     'module installed' ],
    [ [ module => 'CSF::Missing', all => 'x' ],                         [ 0, 'apt install x', 'CSF::Missing' ],         'module missing' ],
    [ [ bin => 'curl' ],                                                [ 1, undef, 'curl' ],                           'program installed' ],
    [ [ bin => 'csf-missing', all => 'x' ],                             [ 0, 'apt install x', 'csf-missing' ],          'program missing' ],
    [ [ bin => 'curl', module => 'CSF::Missing', all => 'x' ],          [ 0, 'apt install x', 'CSF::Missing' ],         'module and program given; module is checked' ],
    [ [ bin => 'csf-missing', all => 'x', custom => 'run this' ],       [ 0, 'run this', 'csf-missing' ],               'custom is passed on' ],
    [ [ bin => 'csf-missing', dnf => 'x', fallback => 'make' ],         [ 0, 'make', 'csf-missing' ],                   'fallback is passed on' ],
    [ [ bin => 'csf-missing' ],                                         [ 0, 'Unknown', 'csf-missing' ],                'missing, and no package name given' ],
)
{
    my ( $args, $expect, $name ) = @{$case};
    my $bins = [ '/usr/bin/apt', '/usr/bin/curl' ];

    my ( $list, $list_err, $list_warn ) = _runsub( sub
    {
        return _with_bins( $bins, sub { return [ ConfigServer::Packages::checkpackage( @{$args} ) ]; } );
    } );

    my ( $cmd, $err_cmd, $warn_cmd ) = _runsub( sub
    {
        return _with_bins( $bins, sub { return scalar( ConfigServer::Packages::checkpackage( @{$args} ) ); } );
    } );

    Test::More::is_deeply( $list, $expect, "[Check] $name; list" );
    Test::More::is( $cmd, $expect->[ 1 ], "[Check] $name; cmd only" );
    Test::More::is( $list_err . $list_warn . $err_cmd . $warn_cmd, '', "[Check] $name; no errs or warnings" );
}

# #
#   Packages › Tests › CloudFlare
#   
#   Same names CloudFlare.pm uses to tell users how to install the
#   required perl module LWP::Protocol::https
# #

my @cf_args =
(
    module      => 'CSF::Missing',
    cpanm       => 'LWP::Protocol::https',
    cpan        => 'LWP::Protocol::https',
    apt         => 'liblwp-protocol-https-perl',
    dnf         => 'perl-LWP-Protocol-https',
    apk         => 'perl-lwp-protocol-https',
    fallback    => 'cpan LWP::Protocol::https',
    prefer      => [ 'cpanm', 'cpan' ],
);

for my $case (
    [ [ '/usr/bin/apt', '/usr/local/bin/cpanm' ],   'cpanm LWP::Protocol::https',               'Debian with cpanm' ],
    [ [ '/usr/bin/apt', '/usr/bin/cpan' ],          'cpan LWP::Protocol::https',                'Debian with cpan' ],
    [ [ '/usr/bin/apt' ],                           'apt install liblwp-protocol-https-perl',   'Debian without cpan' ],
    [ [ '/usr/bin/dnf', '/usr/bin/yum' ],           'dnf install perl-LWP-Protocol-https',      'AlmaLinux' ],
    [ [ '/sbin/apk' ],                              'apk add perl-lwp-protocol-https',          'Alpine' ],
    [ [ ],                                          'cpan LWP::Protocol::https',                'unknown server' ],
)
{
    my ( $bins, $expect, $name ) = @{$case};
    my $cmd = _with_bins( $bins, sub
    {
        return scalar( ConfigServer::Packages::checkpackage( @cf_args ) );
    } );

    Test::More::is( $cmd, $expect, "[CloudFlare] $name" );
}

# #
#   Packages › Core › Summary (Output)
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
#   Packages › Core › Text Colors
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