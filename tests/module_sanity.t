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
#   @file               module_sanity.t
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
#           ./tests/module_sanity.t
#   
#       Run the USAGE commands below from the root of the git repo.
#   
#   
#   USAGE:
#       -   Load module directly:
#           sudo perl -I. ConfigServer/Sanity.pm
#   
#       -   Check module for syntax errors:
#           sudo perl -I. -c ConfigServer/Sanity.pm
#   
#       -   Run test suite:
#           Linux       sudo env CSF_SOURCE=source prove --color -v tests/module_sanity.t
#                       sudo env CSF_SOURCE=installed prove --color -v tests/module_sanity.t
#   
#           Windows     CMD: set "CSF_SOURCE=source" && prove --color -v tests/module_sanity.t
#                       PS: $env:CSF_SOURCE = "source"; prove --color -v tests/module_sanity.t
#   
#   
#   MODULES:
#       ConfigServer::Sanity()
#           /usr/local/csf/lib/ConfigServer/Sanity.pm
#   
#   
#   NOTES:
#       Sanity.pm reads /etc/csf/csf.conf, and the hardcoded file
#       /usr/local/csf/lib/sanity.txt when it loads, so that it can't
#       be loaded on a dev machine.
#   
#       These tests read the source of Sanity.pm, and compile a copy
#       for each test. Real module only loaded at the end, when CSF
#       is installed.
#       
#       Override Sanity.pm file tested:
#           sudo env CSF_SANITY=/path/to/Sanity.pm prove --color -v tests/module_sanity.t
#   
#       Fix for CSF v16.05 or older:
#           sed -i \
#             -e '120{/^LF_SPI=0-1=1$/d}' \
#             -e 's/^CC6_LOOKUPS=0-1$/CC6_LOOKUPS=0-1=0/' \
#             -e 's/^\(LF_\(CXS\|QOS\|SUHOSIN\|SYMLINK\|WEBMIN\)=0-[0-9]*=0\)=0$/\1/' \
#             -e 's/^PT_USERKILL=0-1=0s$/PT_USERKILL=0-1=0/' \
#             src/sanity.txt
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
#       Perl package name used for fully qualified subroutine name
#   
#   RUNTIME_TEST
#       Perl file to run tests
#   
#   RUNTIME_DATA
#       sanity.txt path relative to the repo ./src dir
#   
#   RUNTIME_DATA_INSTALLED
#       sanity.txt path on installed server
#   
#   RUNTIME_CONF_INSTALLED
#       csf.conf path on installed server
# #

use constant
{
    TESTS_DEBUG_LEVEL       => 0,
    RUNTIME_ENV             => "CSF_SOURCE",
    RUNTIME_FILE_ENV        => "CSF_SANITY",
    RUNTIME_MODULE          => "ConfigServer/Sanity.pm",
    RUNTIME_INSTALLED       => "/usr/local/csf/lib/ConfigServer/Sanity.pm",
    RUNTIME_PACKAGE         => "ConfigServer::Sanity",
    RUNTIME_TEST            => "module_sanity.t",
    RUNTIME_DATA            => "sanity.txt",
    RUNTIME_DATA_INSTALLED  => "/usr/local/csf/lib/sanity.txt",
    RUNTIME_CONF_INSTALLED  => "/etc/csf/csf.conf",
};

BEGIN
{
    $ENV{DEBUG} = TESTS_DEBUG_LEVEL
        if !$ENV{CSF_TEST_CHILD};
}

# #
#   Sanity › Modules › List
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
    Carp
    Fcntl
    File::Basename
    File::Temp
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
#   Sanity › Modules › Load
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
#   Sanity › Core › Manually Load Modules
#   
#   These are commented out because I opted to change the loading 
#   order below, and load local copies first.
# #

# use ConfigServer::Logger ( );
# use ConfigServer::Config;

# #
#   Sanity › Core › Colors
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
#   Sanity › Core › Colors › On / Off
#   
#   Colored output is turned off when:
#       -   Env var NO_COLOR set
#       -   Output sent to a file or another cmd. No check when ran
#           by 'prove', since prove always captures output.
#       -   Old Windows terminal that can't show any colors
# #

our @WIN_CONSOLE;       # keep; if removed, perl closes the output

# #
#   Sanity › Core › Colors › Windows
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
#   Sanity › Helpers › Field › Note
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
#   Sanity › Helpers › Field › Parse Value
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
#   Sanity › Helpers › Field › Show Value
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
#   Sanity › Helpers › Show Text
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
#   Sanity › Helpers › Show Escapes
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
#   Sanity › Helpers › Run Sub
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
#   Sanity › Core › Module List
#   
#   Print file being tested, and full list of all CSF modules and paths.
#   
#   File being tested are picked in order:
#       1.  RUNTIME_FILE_ENV        env var path (when set)
#       2.  %INC                    path perl loaded module from
#       3.  RUNTIME_INSTALLED       when testing installed instance
#       4.  ./src/RUNTIME_MODULE    when testing repo source
#   
#   @vars       $path_loaded        /tmp/csf/tests/../src/ConfigServer/Sanity.pm
#               $path_full          /tmp/csf/src/ConfigServer/Sanity.pm
#               $module             ConfigServer/Sanity.pm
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
#   Sanity › Core › Paths
#   
#   Sanity.pm reads two files:
#       sanity.txt      allowed ranges and defaults for each setting
#       csf.conf        only checks ipset
#   
#   Use sanity.txt and csf.conf files that come from instance being 
#   tested.
#   
#   @vars       $data_path          /tmp/csf/src/sanity.txt
#               @conf_paths         /tmp/csf/src/csf.conf, /tmp/csf/src/csf.cwp.conf, ...
# #

my $data_path = $runtime eq "installed" ? RUNTIME_DATA_INSTALLED( ) : "$FindBin::Bin/../src/" . RUNTIME_DATA( );
my @conf_paths;

if ( $runtime eq "installed" )
{
    @conf_paths = ( RUNTIME_CONF_INSTALLED() );
}
else
{
    my $src_dir = "$FindBin::Bin/../src";
    if ( opendir( my $dh, $src_dir ) )
    {
        @conf_paths = map { "$src_dir/$_" } sort grep { /\Acsf(?:\.\w+)?\.conf\z/ } readdir( $dh );
        closedir( $dh );
    }
}

diag(
    "$C{fuchsial} [Sanity Data] " .
    "$C{bluem}$data_path$C{end}"
);

# #
#   Sanity › Helpers › Write File
#   
#   Write test file as raw bytes, ensures line ending like \r\n are
#   kept exactly as provided
#   
#   @params     path            str         File path
#               text            str         File contents
#   @return                     str         File path
# #

sub _write_file
{
    my ( $path, $text ) = @_;

    open( my $fh, '>', $path ) or die "Cannot write $path: $!";
    binmode( $fh );
    print {$fh} $text;
    close( $fh );

    return $path;
}

# #
#   Sanity › Core › Load Sanity.pm Code
#   
#   When Sanity.pm is loaded, it reads these files right away:
#       /etc/csf/csf.conf
#       /usr/local/csf/lib/sanity.txt
#   
#   This is a problem for the tests:
#       -   Servers without CSF doesn't have these files, which means
#           Sanity.pm can't be loaded.
#       -   It only reads them once, we can't test it with different
#           settings.
#   
#   So we load a copy of Sanity.pm's source code, and then swap:
#       package ConfigServer::Sanity        => for a new package per test
#       use lib '/usr/local/csf/lib'        => removed; keeps @INC on the tested instance
#       use ConfigServer::Config ( )        => removed; not needed
#       ConfigServer::Config->loadconfig( ) => for main::_fake_config( )
#       "/usr/local/csf/lib/sanity.txt"     => for $main::SANITY_FILE
#   
#   Each swap has to be found exactly 1 time. If Sanity.pm changes
#   and a swap is not found, tests stop so that we don't test the
#   wrong code
# #

Test::More::ok( -r $module_path, "Sanity file is readable [ $module_path_full ]" )
    or Test::More::BAIL_OUT( "Cannot read Sanity file [ $module_path ]; set " . RUNTIME_FILE_ENV() . "=/path/to/Sanity.pm" );

my $module_src = do
{
    open( my $fh, '<', $module_path ) or Test::More::BAIL_OUT( "Cannot open $module_path: $!" );
    local $/;
    <$fh>;
};

$module_src =~ s/\r\n?/\n/g;

# #
#   Do module swap
# #

for my $swap (
    [ 'package ConfigServer::Sanity',           qr/^package\s+ConfigServer::Sanity\s*;/m,               'package __SANITY_SANDBOX__;' ],
    [ "use lib '/usr/local/csf/lib'",           qr/^use\s+lib\s+'\/usr\/local\/csf\/lib'\s*;[ \t]*$/m,  '' ],
    [ 'use ConfigServer::Config',               qr/^use\s+ConfigServer::Config\b[^;]*;[ \t]*$/m,        '' ],
    [ 'ConfigServer::Config->loadconfig( )',    qr/ConfigServer::Config->loadconfig\(\s*\)/,            'main::_fake_config( )' ],
    [ '/usr/local/csf/lib/sanity.txt',          qr/"\/usr\/local\/csf\/lib\/sanity\.txt"/,              '$main::SANITY_FILE' ],
)
{
    my ( $label, $re, $with ) = @{ $swap };

    my $count = 0;
    $count++ while $module_src =~ /$re/g;

    Test::More::is( $count, 1, RUNTIME_MODULE() . " contains $label once" )
        or Test::More::BAIL_OUT( "Cannot swap [ $label ] in $module_path; found $count times" );

    $module_src =~ s/$re/$with/;
}

# #
#   Sanity › Core › Sandbox
#   
#   Load a separate copy of Sanity.pm for each test.
#   
#   @usage      my ( $pkg, $err ) = _sanity_load( $file, { LF_IPSET => 1 } );
#               my ( $insane, $range, $default ) = _sanity( $pkg, 'LF_DAEMON', 1 );
#   
#   @params     file            str         sanity.txt path
#               config          hashref     csf.conf settings
#   @return     pkg             str|undef   Package load result
#                                               str             Package name
#                                               undef           Package load failed
#               err             str         Package load error
#                                               str             Error message
#                                               ''              No error
# #

our $SANITY_FILE;
our %SANITY_CONFIG;

my $sandbox_i = 0;

sub _fake_config
{
    return bless( { %SANITY_CONFIG }, 'SanityTest::FakeConfig' );
}

sub SanityTest::FakeConfig::config
{
    my ( $self ) = @_;

    return %{ $self };
}

sub _sanity_load
{
    my ( $file, $config ) = @_;

    my $pkg = 'SanityTest::Sandbox' . ++$sandbox_i;
    ( my $src = $module_src ) =~ s/__SANITY_SANDBOX__/$pkg/;

    local $SANITY_FILE      = $file;
    local %SANITY_CONFIG    = %{ $config || { } };

    my $ok;
    my $err = '';

    {
        no warnings;
        local $@;
    
        $ok     = eval "$src; 1";
        $err    = $@;
    }

    return ( $ok ? $pkg : undef, $err );
}

sub _sanity
{
    my ( $pkg, @args ) = @_;

    my $sub = $pkg->can( 'sanity' );
    return $sub->( @args );
}

# #
#   Sanity › Helpers › Check
#   
#   Run sanity( ) on one setting / value and compare the 'insane' flag.
#   
#   @params     pkg             str         Sandbox package
#               ident           str         Setting name
#               value           str         Setting value
#               expect          int         Sanity check
#                                               1           insane
#                                               0           sane
#               label           str         Test name
#   @return                     bool        Test passed
# #

sub _check
{
    my ( $pkg, $ident, $value, $expect, $label ) = @_;

    my ( $insane, $range, $default ) = _sanity( $pkg, $ident, $value );

    my $ok = Test::More::is( $insane, $expect, $label );

    Test::More::note(
        _field_note( 'Setting', _field_show( $ident ) ) . "\n" .
        _field_note( 'Value', _field_show( $value ) ) . "\n" .
        _field_note(
            'Insane',
            "Expect:    $expect\nActual:    " . _field_show( $insane ),
        ) . "\n" .
        _field_note( 'Range', _field_show( $range ) ) . "\n" .
        _field_note( 'Default', _field_show( $default ) ) . "\n" .
        " \n\n"
    );

    return $ok;
}

# #
#   Sanity › Core › Test Files / Fixtures
#   
#   Create small copy of sanity.txt, only used by these tests.
#   
#   Each line has the setting name, the values it allows, and
#   its default:
#       NAME=ALLOWED=DEFAULT
#   
#   Allowed values:
#       0-1                     Any num from 0 - 1
#       0|60-1000               0, or any num from 60 - 1000
#       DROP|TARPIT|REJECT      One of these words
#   
#   2 lines have a mistake on purpose:
#       NODEF       Has no default
#       EXTRA       Has one '=' too many
# #

my $tmp_dir = File::Temp::tempdir( 'csf-sanity-XXXXXX', TMPDIR => 1, CLEANUP => 1 );

my $fixture_file = _write_file(
    "$tmp_dir/sanity.txt",
    join( '', map { "$_\n" } (
        'NUM=0-1=1',
        'RANGE=10-3600=60',
        'ZERO_OR=0|60-1000=0',
        'WORDS=DROP|TARPIT|REJECT=DROP',
        'NODEF=0-1',
        'EXTRA=0-10=0=0',
        'DENY_IP_LIMIT=10-1000=200',
    ) ),
);

my ( $pkg, $pkg_err ) = _sanity_load( $fixture_file, { } );

# #
#   Sanity › Helpers › New Copy
#   
#   Loads a new copy of Sanity.pm. Each test gets its own copy, so
#   one test can't affect the next test.
#   
#   The 'Calls' tests are diff; they use the same copy several times
#   on purpose in order to check that the result stays the same.
#   
#   @return                     str         Pkg name of the new copy
# #

sub _fresh
{
    my ( $fresh ) = _sanity_load( $fixture_file, { } );

    return $fresh;
}

Test::More::ok( defined( $pkg ), RUNTIME_MODULE() . " compiles with a test sanity file" )
    or Test::More::BAIL_OUT( "Sanity.pm failed to compile: $pkg_err" );

# #
#   Sanity › Module › API
#   
#   Make sure module has all the subs needed for the tests to run
# #

for my $sub_name (
    qw(
        sanity
    )
)
{
    my $sub_ref             = $pkg->can( $sub_name );
    my $sub_available       = defined( $sub_ref ) ? 'Yes' : 'No';
    my $sub_ref_type        = ref( $sub_ref ) ne '' ? ref( $sub_ref ) : 'None';

    Test::More::ok( $sub_ref, RUNTIME_PACKAGE() . " provides $sub_name()" );

    Test::More::note(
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
#   Sanity › Tests › Allowed Values
#   
#   Checks that sanity() knows which values are allowed.
#   
#   Each line is:
#       setting, val to test, expected result, test name
#   
#   Expected result:
#       0       Value allowed ( sane )
#       1       Value not allowed ( insane )
#   
#   The first and last num of a range are also allowed.
#       Eg: 10-3500 allows 10 and 3500, but not 9 or 3501
# #

for my $case (
    [ 'NUM',        '0',                    0,  'value at the low end of a range is sane' ],
    [ 'NUM',        '1',                    0,  'value at the high end of a range is sane' ],
    [ 'NUM',        '2',                    1,  'value above a range is insane' ],
    [ 'RANGE',      '9',                    1,  'value below a range is insane' ],
    [ 'RANGE',      '10',                   0,  'value at the low end of 10-3600 is sane' ],
    [ 'RANGE',      '60',                   0,  'value inside 10-3600 is sane' ],
    [ 'RANGE',      '3600',                 0,  'value at the high end of 10-3600 is sane' ],
    [ 'RANGE',      '3601',                 1,  'value above 10-3600 is insane' ],
    [ 'RANGE',      '-10',                  1,  'negative value is insane' ],
    [ 'RANGE',      '0010',                 0,  'leading zeros are read as a number ( 0010 = 10 )' ],
    [ 'RANGE',      '99999999999999999999', 1, 'very large number is insane' ],
    [ 'ZERO_OR',    '0',                    0,  'exact value in 0|60-1000 is sane' ],
    [ 'ZERO_OR',    '59',                   1,  'value between the exact value and the range is insane' ],
    [ 'ZERO_OR',    '60',                   0,  'low end of the range in 0|60-1000 is sane' ],
    [ 'ZERO_OR',    '1000',                 0,  'high end of the range in 0|60-1000 is sane' ],
    [ 'ZERO_OR',    '1001',                 1,  'value above 0|60-1000 is insane' ],
    [ 'WORDS',      'DROP',                 0,  'first word in a word list is sane' ],
    [ 'WORDS',      'TARPIT',               0,  'middle word in a word list is sane' ],
    [ 'WORDS',      'REJECT',               0,  'last word in a word list is sane' ],
    [ 'WORDS',      'drop',                 1,  'words are case sensitive' ],
    [ 'WORDS',      'DROPS',                1,  'word must match whole, not the start' ],
    [ 'WORDS',      'DROP|REJECT',          1,  'value holding the | separator is insane' ],
    [ 'WORDS',      '',                     1,  'empty value is insane for a word list' ],
)
{
    _check( _fresh( ), @{ $case } );
}

# #
#   Sanity › Tests › Whitespace
#   
#   All whitespace is removed from the setting name and val before
#   checking, including whitespace in the middle.
# #

for my $case (
    [ ' NUM ',      '1',            0,  'spaces around the setting name are ignored' ],
    [ "NUM\t",      '1',            0,  'tab after the setting name is ignored' ],
    [ 'NUM',        ' 1 ',          0,  'spaces around the value are ignored' ],
    [ 'NUM',        "\t1\r\n",      0,  'tab, \r and \n around the value are ignored' ],
    [ 'NUM',        ' 5 ',          1,  'insane value with spaces is still insane' ],
    [ 'RANGE',      '1 0',          0,  'spaces inside the value are removed ( "1 0" is read as 10 )' ],
    [ 'WORDS',      ' DROP ',       0,  'spaces around a word are ignored' ],
)
{
    _check( _fresh( ), @{ $case } );
}

my ( undef, $ws_range ) = _sanity( _fresh( ), ' NUM ', '1' );
Test::More::is( $ws_range, '0-1', 'setting name with spaces still finds the setting range' );

# #
#   Sanity › Tests › Unknown Settings
#   
#   Settings not in sanity.txt always flagged as sane, with no range
#   or default
# #

for my $case (
    [ 'NOT_A_SETTING',  'anything',     'unknown setting' ],
    [ 'num',            '5',            'lowercase setting name ( names are case sensitive )' ],
    [ '',               '5',            'empty setting name' ],
    [ 'NUM_',           '5',            'setting name that only starts with a real one' ],
)
{
    my ( $ident, $value, $label ) = @{ $case };
    my @res = _sanity( _fresh( ), $ident, $value );

    Test::More::is( scalar( @res ), 3, "$label returns 3 values" );
    Test::More::is( $res[ 0 ], 0, "$label is sane" );
    Test::More::is( $res[ 1 ], undef, "$label has no range" );
    Test::More::is( $res[ 2 ], undef, "$label has no default" );
}

my ( $undef_res, $undef_err, $undef_warn ) = _runsub( sub { [ _sanity( _fresh( ), undef, '5' ) ] } );
Test::More::is( $undef_err, '', 'undef setting name does not die' );
Test::More::is( ref( $undef_res ) eq 'ARRAY' ? $undef_res->[ 0 ] : 'died', 0, 'undef setting name is sane' );
Test::More::is( ref( $undef_res ) eq 'ARRAY' ? $undef_res->[ 1 ] : 'died', undef, 'undef setting name has no range' );

# #
#   Sanity › Tests › Return Values
#   
#   sanity() returns:
#       ( instance, range, default )
#   
#   The range uses ' or ' in place of '|', so that it can be shown
#   to the user.
# #

my @rv = _sanity( _fresh( ), 'ZERO_OR', '5000' );
Test::More::is( scalar( @rv ), 3, 'sanity( ) returns 3 values' );
Test::More::is( $rv[ 0 ], 1, 'insane value returns insane = 1' );
Test::More::is( $rv[ 1 ], '0 or 60-1000', 'range shows | as " or "' );
Test::More::is( $rv[ 2 ], '0', 'default is returned for an insane value' );

@rv = _sanity( _fresh( ), 'WORDS', 'TARPIT' );
Test::More::is( $rv[ 0 ], 0, 'sane value returns insane = 0' );
Test::More::is( $rv[ 1 ], 'DROP or TARPIT or REJECT', 'word list range shows every word with " or "' );
Test::More::is( $rv[ 2 ], 'DROP', 'word list default is returned' );

@rv = _sanity( _fresh( ), 'NUM', '1' );
Test::More::is( $rv[ 1 ], '0-1', 'range with no | is returned as is' );
Test::More::is( $rv[ 2 ], '1', 'default is returned for a sane value' );

@rv = _sanity( _fresh( ), 'NODEF', '1' );
Test::More::is( $rv[ 0 ], 0, 'setting with no default is still checked' );
Test::More::is( $rv[ 2 ], undef, 'setting with no default returns undef default' );

@rv = _sanity( _fresh( ), 'EXTRA', '5' );
Test::More::is( $rv[ 0 ], 0, 'line with an extra "=" is still checked' );
Test::More::is( $rv[ 2 ], '0=0', 'everything after the second "=" is the default' );

# #
#   Sanity › Tests › Numbers Only In Ranges
#   
#   Range only allows whole nums. Text, decimals, and empty vals must
#   not pass a range just because perl reads them as 0 or as a num.
#   number.
#   
#   Eg:         'abc'   Perl reads as 0 => passes 0-1
#               '1e2'   Perl reads as 100 => passes 10-3600
# #

for my $case (
    [ 'NUM',        '',             1,  'empty value is insane for a number range' ],
    [ 'NUM',        undef,          1,  'undef value is insane for a number range' ],
    [ 'NUM',        'abc',          1,  'text is insane for a number range' ],
    [ 'NUM',        '1abc',         1,  'number followed by text is insane' ],
    [ 'NUM',        '0.5',          1,  'decimal is insane' ],
    [ 'RANGE',      '60.0',         1,  'decimal ending in .0 is insane' ],
    [ 'RANGE',      '1e2',          1,  'exponent ( 1e2 ) is insane' ],
    [ 'RANGE',      '0x20',         1,  'hex ( 0x20 ) is insane' ],
    [ 'RANGE',      'inf',          1,  'inf is insane' ],
    [ 'ZERO_OR',    'off',          1,  'text is insane for 0|60-1000' ],
)
{
    _check( _fresh( ), @{ $case } );
}

# #
#   Sanity › Tests › Repeat Calls
#   
#   Checking the same setting more than once has to give the same
#   answer everytime. A check must not change the stored range.
# #

for my $case (
    [ 'WORDS',      'DROP',         0 ],
    [ 'WORDS',      'REJECT',       0 ],
    [ 'ZERO_OR',    '5',            1 ],
    [ 'ZERO_OR',    '60',           0 ],
)
{
    my ( $ident, $value, $expect ) = @{ $case };
    my @first   = _sanity( $pkg, $ident, $value );
    my @second  = _sanity( $pkg, $ident, $value );
    my @third   = _sanity( $pkg, $ident, $value );

    Test::More::is( $second[ 0 ], $expect, "$ident = $value: second check gives the same answer" );
    Test::More::is( $third[ 0 ], $expect, "$ident = $value: third check gives the same answer" );
    Test::More::is( $third[ 1 ], $first[ 1 ], "$ident = $value: range is the same after 3 checks" );

    Test::More::note(
        _field_note( 'Setting', $ident ) . "\n" .
        _field_note( 'Value', _field_show( $value ) ) . "\n" .
        _field_note(
            'Insane',
            "Expect:    $expect $expect $expect\n" .
            "Actual:    " . join( ' ', map { _field_show( $_->[ 0 ] ) } \@first, \@second, \@third ),
        ) . "\n" .
        _field_note( 'Range', join( "\n", map { _field_show( $_->[ 1 ] ) } \@first, \@second, \@third ) ) . "\n" .
        " \n\n"
    );
}

# #
#   Sanity › Tests › IPSET
#   
#   With IPSET enabled in /etc/csf/csf.conf, DENY_IP_LIMIT is not
#   checked
# #

my ( $pkg_ipset )   = _sanity_load( $fixture_file, { LF_IPSET => 1 } );
my ( $pkg_noipset ) = _sanity_load( $fixture_file, { LF_IPSET => 0 } );

Test::More::ok( defined( $pkg_ipset ), 'compiles with IPSET = 1' );
Test::More::ok( defined( $pkg_noipset ), 'compiles with IPSET = 0' );

@rv = _sanity( $pkg_ipset, 'DENY_IP_LIMIT', '99999' );

Test::More::is( $rv[ 0 ], 0, 'IPSET = 1: any DENY_IP_LIMIT is sane' );
Test::More::is( $rv[ 1 ], undef, 'IPSET = 1: DENY_IP_LIMIT has no range' );
Test::More::is( $rv[ 2 ], undef, 'IPSET = 1: DENY_IP_LIMIT has no default' );

_check( $pkg_ipset, 'NUM', '5', 1, 'IPSET = 1: other settings are still checked' );
_check( $pkg_noipset, 'DENY_IP_LIMIT', '5', 1, 'IPSET = 0: DENY_IP_LIMIT is checked' );
_check( ( _sanity_load( $fixture_file, { LF_IPSET => 0 } ) )[ 0 ], 'DENY_IP_LIMIT', '200', 0, 'IPSET = 0: DENY_IP_LIMIT in range is sane' );
_check( _fresh( ), 'DENY_IP_LIMIT', '5', 1, 'IPSET not set: DENY_IP_LIMIT is checked' );

# #
#   Sanity › Tests › Sanity File
#   
#   Missing, empty, crlf, blank lines and dupe setting files.
# #

my ( $pkg_missing, $err_missing ) = _sanity_load( "$tmp_dir/missing.txt", { } );
Test::More::is( $pkg_missing, undef, 'missing sanity file stops the module from loading' );
Test::More::like( $err_missing, qr/Cannot open \S*missing\.txt: /, 'missing sanity file error names the file' );

my ( $pkg_empty ) = _sanity_load( _write_file( "$tmp_dir/empty.txt", '' ), { } );
Test::More::ok( defined( $pkg_empty ), 'empty sanity file loads' );
_check( $pkg_empty, 'NUM', '5', 0, 'empty sanity file: every setting is sane' ) if defined( $pkg_empty );

my ( $pkg_crlf ) = _sanity_load( _write_file( "$tmp_dir/crlf.txt", "NUM=0-1=1\r\nWORDS=DROP|REJECT=DROP\r\nNODEF=0-1\r\nWORDLAST=DROP|REJECT\r\n" ), { } );
Test::More::ok( defined( $pkg_crlf ), 'sanity file with \r\n line endings loads' );

if ( defined( $pkg_crlf ) )
{
    @rv = _sanity( $pkg_crlf, 'NUM', '1' );
    Test::More::is( _field_show( $rv[ 2 ] ), "'1'", '\r\n file: default has no \r' );
    _check( $pkg_crlf, 'NUM', '1', 0, '\r\n file: value in range is sane' );
    _check( $pkg_crlf, 'NODEF', '1', 0, '\r\n file: range at the end of a line is sane' );
    _check( $pkg_crlf, 'WORDLAST', 'REJECT', 0, '\r\n file: word at the end of a line is sane' );
}

my ( $pkg_blank ) = _sanity_load(
    _write_file( "$tmp_dir/blank.txt", "\nNUM=0-1=1\n\n   \nRANGE=10-3600=60" ),
    { },
);

Test::More::ok( defined( $pkg_blank ), 'sanity file with blank lines and no last newline loads' );
if ( defined( $pkg_blank ) )
{
    _check( $pkg_blank, 'NUM', '5', 1, 'blank lines: setting after a blank line is checked' );
    _check( $pkg_blank, 'RANGE', '60', 0, 'no last newline: last line is checked' );

    @rv = _sanity( $pkg_blank, 'RANGE', '60' );
    Test::More::is( $rv[ 2 ], '60', 'no last newline: last default is read' );

    @rv = _sanity( $pkg_blank, '', '5' );
    Test::More::is( $rv[ 1 ], undef, 'blank lines do not add a setting' );
}

my ( $pkg_dupe ) = _sanity_load( _write_file( "$tmp_dir/dupe.txt", "NUM=0-1=1\nNUM=0-5=2\n" ), { } );

Test::More::ok( defined( $pkg_dupe ), 'sanity file with a setting listed twice loads' );

if ( defined( $pkg_dupe ) )
{
    _check( $pkg_dupe, 'NUM', '3', 0, 'setting listed twice: the last line is used' );
    @rv = _sanity( $pkg_dupe, 'NUM', '3' );
    Test::More::is( $rv[ 2 ], '2', 'setting listed twice: the last default is used' );
}

# #
#   Sanity › Tests › Shipped sanity.txt
#   
#   Check the sanity.txt that ships with CSF:
#       -   Each line is in the format NAME=CHECK=DEFAULT
#       -   Names are upper, letters, digits, and _
#       -   Each setting is listed once
#       -   Each range has a low and that is not above the high end
#       -   Each def passes its own check
# #

Test::More::ok( -r $data_path, "sanity.txt is readable [ $data_path ]" )
    or Test::More::BAIL_OUT( "Cannot read sanity.txt [ $data_path ]" );

my @data_lines = do
{
    open( my $fh, '<', $data_path ) or Test::More::BAIL_OUT( "Cannot open $data_path: $!" );
    my @lines = <$fh>;
    close( $fh );
    @lines;
};

my ( @bad_fields, @bad_names, @bad_ranges, @bad_defaults, %seen, @dupes );
my %data_def;
my $data_i = 0;
for my $i ( 0 .. $#data_lines )
{
    my $line    = $data_lines[ $i ];
    $line       =~ s/\r?\n\z//;

    next
        if $line !~ /\S/;

    $data_i++;

    my $line_no         = $i + 1;
    my @fields          = split( /=/, $line, -1 );
    my ( $name, $check, $default ) = split( /=/, $line, 3 );

    push( @bad_fields, "line $line_no: $line ( " . scalar( @fields ) . " fields )" )
        if @fields != 3;

    push( @bad_names, "line $line_no: $name" )
        if $name !~ /\A[A-Z0-9_]+\z/;

    push( @dupes, "line $line_no: $name" )
        if $seen{ $name }++;

    for my $item ( split( /\|/, defined( $check ) ? $check : '' ) )
    {
        next
            if $item !~ /-/;

        my ( $from, $to ) = $item =~ /\A(\d+)-(\d+)\z/;

        push( @bad_ranges, "line $line_no: $name range [ $item ]" )
            if !defined( $from ) or $from > $to;
    }

    $data_def{ $name } = [ $line_no, $default ];
}

my ( $pkg_data, $pkg_data_err ) = _sanity_load( $data_path, { } );

Test::More::ok( defined( $pkg_data ), 'Sanity.pm compiles with the shipped sanity.txt' )
    or Test::More::diag( $pkg_data_err );

if ( defined( $pkg_data ) )
{
    for my $name ( sort keys %data_def )
    {
        my ( $line_no, $default ) = @{ $data_def{ $name } };

        if ( !defined( $default ) )
        {
            push( @bad_defaults, "line $line_no: $name has no default" );
            next;
        }

        my ( $insane ) = _sanity( $pkg_data, $name, $default );

        push( @bad_defaults, "line $line_no: $name default [ $default ] fails its own check" )
            if $insane;
    }
}

for my $result (
    [ \@bad_fields,     'every line has 3 fields ( NAME=CHECK=DEFAULT )' ],
    [ \@bad_names,      'every setting name is uppercase letters, digits and _' ],
    [ \@dupes,          'every setting is listed once' ],
    [ \@bad_ranges,     'every range is whole numbers, low to high' ],
    [ \@bad_defaults,   'every default passes its own check' ],
)
{
    my ( $bad, $label ) = @{ $result };

    Test::More::ok( !@{ $bad }, "sanity.txt: $label" )
        or Test::More::diag( join( "\n", map { "    $_" } @{ $bad } ) );
}

Test::More::note(
    _field_note( 'File', $data_path ) . "\n" .
    _field_note( 'Settings', $data_i ) . "\n" .
    " \n\n"
);

# #
#   Sanity › Tests › Shipped csf.conf
#   
#   Every val in the /etc/csf/csf.conf file that ships with CSF must
#   pass sanity.txt, or CSF warns about it on every run / start
#   
#   When testing an installed instance, checks /etc/csf/csf.conf
# #

for my $conf_path ( @conf_paths )
{
    my $conf_name = File::Basename::basename( $conf_path );
    if ( !-r $conf_path )
    {
        Test::More::ok( 1, "$conf_name: skipped, not readable [ $conf_path ]" );
        next;
    }

    my %conf;

    {
        open( my $fh, '<', $conf_path ) or next;
        while ( my $line = <$fh> )
        {
            $conf{ $1 } = $2
                if $line =~ /^\s*([A-Z0-9_]+)\s*=\s*"([^"]*)"/;
        }

        close( $fh );
    }

    my ( $pkg_conf ) = _sanity_load( $data_path, { LF_IPSET => $conf{LF_IPSET} } );
    my $checked     = 0;
    my @bad;

    for my $key ( sort keys %conf )
    {
        next
            if !defined( $pkg_conf );

        my ( $insane, $range, $default ) = _sanity( $pkg_conf, $key, $conf{ $key } );

        $checked++
            if defined( $range );

        push( @bad, "$key = \"$conf{ $key }\" ( allowed: $range )" )
            if $insane;
    }

    Test::More::ok( defined( $pkg_conf ) && !@bad, "$conf_name: every setting passes sanity.txt" )
        or Test::More::diag( join( "\n", map { "    $_" } @bad ) );

    Test::More::note(
        _field_note( 'File', $conf_path ) . "\n" .
        _field_note( 'Checked', "$checked settings" ) . "\n" .
        " \n\n"
    );
}

# #
#   Sanity › Tests › Live Module
#   
#   Load real ConfigServer::Sanity when CSF is installed on this
#   server, and ran with a few checks on it.
#   
#   Needs /etc/csf/csf.conf and /usr/local/csf/lib sanity.txt so that
#   it is skipped on a dev machine, and when not ran with sudo.
# #

SKIP:
{
    my $live_tests = 4;

    Test::More::skip( 'csf is not installed, or not running as root ( needs ' . RUNTIME_CONF_INSTALLED() . ' and ' . RUNTIME_DATA_INSTALLED() . ' )', $live_tests )
        if !-r RUNTIME_CONF_INSTALLED() or !-r RUNTIME_DATA_INSTALLED();

    my ( $live_ok, $live_err ) = _runsub( sub { require ConfigServer::Sanity; 1 } );
    Test::More::ok( $live_ok, 'real ConfigServer::Sanity loads' )
        or Test::More::diag( $live_err );
    Test::More::skip( 'real ConfigServer::Sanity did not load', $live_tests - 1 )
        if !$live_ok;

    my @live = ConfigServer::Sanity::sanity( 'LF_DAEMON', '1' );
    Test::More::is( $live[ 0 ], 0, 'real module: LF_DAEMON = 1 is sane' );

    @live = ConfigServer::Sanity::sanity( 'LF_DAEMON', '5' );
    Test::More::is( $live[ 0 ], 1, 'real module: LF_DAEMON = 5 is insane' );

    @live = ConfigServer::Sanity::sanity( 'NOT_A_SETTING', 'x' );
    Test::More::is( $live[ 0 ], 0, 'real module: unknown setting is sane' );
}

# #
#   Sanity › Core › Summary (Output)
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
#   Sanity › Core › Text Colors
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