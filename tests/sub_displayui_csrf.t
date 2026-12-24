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
#   @file               sub_displayui_csrf.t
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
#           ./tests/sub_displayui_csrf.t
#
#       Run the USAGE commands below from the root of the git repo.
#
#
#   USAGE:
#       -   Check test for syntax errors:
#           sudo perl -I. -c tests/sub_displayui_csrf.t
#
#       -   Run test suite:
#           Linux       sudo env CSF_SOURCE=source prove --color -v tests/sub_displayui_csrf.t
#                       sudo env CSF_SOURCE=installed prove --color -v tests/sub_displayui_csrf.t
#
#           Windows     CMD: set "CSF_SOURCE=source" && prove --color -v tests/sub_displayui_csrf.t
#                       PS: $env:CSF_SOURCE = "source"; prove --color -v tests/sub_displayui_csrf.t
#
#
#   SUBS:
#       _csrf_enabled( )
#       _csrf_token_new( )
#       _csrf_tokens_read( )
#       _csrf_tokens( )
#       _csrf_token_get( )
#       _csrf_equal( )
#       _csrf_request_allowed( )
#       _csrf_init( )
#
#
#   NOTES:
#       DisplayUI.pm needs most other CSF modules to load. To limit
#       the size of the test, it copies %CSRF_ACTIONS_READONLY and
#       the CSRF subs from DisplayUI.pm, then loads them in this 
#       test file.
#   
#       Token file const CSRF_TOKEN_FILE and CSRF_TOKEN_TTL are 
#       swapped inside the copied subs:
#           CSRF_TOKEN_FILE     =>  $CSRF_TOKEN_FILE
#           CSRF_TOKEN_TTL      =>  $CSRF_TOKEN_TTL
#   
#       This ensures that the test can point the token file at a tmp
#       file.
#   
#       Token file holds up to two lines, the most recent / current
#       token is line 1:
#           <64 hex token> <unix time created>
#   
#       Tokens are replaced after CSRF_TOKEN_TTL secs; the prev token
#       is still accepted until the next change happens. This keeps 
#       users from being booted / locked out of pages.
#       
#       The real token file is only read by live tests, no changes
#       are made.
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
use Fcntl ( );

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
#   RUNTIME_TOKEN_FILE
#       Real csf web ui token file path.
#   
#   RUNTIME_TOKEN_REGEX
#       Valid token format; 64 lowercase hex chars.
# #

use constant
{
    TESTS_DEBUG_LEVEL   => 0,
    RUNTIME_ENV         => "CSF_SOURCE",
    RUNTIME_FILE_ENV    => "CSF_DISPLAYUI",
    RUNTIME_MODULE      => "ConfigServer/DisplayUI.pm",
    RUNTIME_INSTALLED   => "/usr/local/csf/lib/ConfigServer/DisplayUI.pm",
    RUNTIME_PACKAGE     => "main",
    RUNTIME_TEST        => "sub_displayui_csrf.t",
    RUNTIME_TOKEN_FILE  => "/var/lib/csf/ui.token",
    RUNTIME_TOKEN_REGEX => qr/\A[0-9a-f]{64}\z/,
};

BEGIN
{
    $ENV{DEBUG} = TESTS_DEBUG_LEVEL
        if !$ENV{CSF_TEST_CHILD};
}

# #
#   DisplayUI CSRF › Modules › List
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
    Fcntl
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
#   DisplayUI CSRF › Modules › Load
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
#   DisplayUI CSRF › Core › Colors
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
#   DisplayUI CSRF › Core › Colors › On / Off
#   
#   Colored output is turned off when:
#       -   Env var NO_COLOR set
#       -   Output sent to a file or another cmd. No check when ran
#           by 'prove', since prove always captures output.
#       -   Old Windows terminal that can't show any colors
# #

our @WIN_CONSOLE;       # keep; if removed, perl closes the output

# #
#   DisplayUI CSRF › Core › Colors › Windows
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
#   DisplayUI CSRF › Core › Stubs
#
#   Globals that copied DisplayUI subs expect to exist.
#
#   @vars       %config                     csf.conf settings; DisplayUI loads in main( )
#               %FORM                       Submitted form fields; DisplayUI sets in main( )
#               %CSRF_ACTIONS_READONLY      Read only actions; copied from DisplayUI
#               $CSRF_TOKEN_FILE            Token file path used by the copied subs
#               $CSRF_TOKEN_TTL             Token lifetime ( secs ); read from DisplayUI.pm
# #

our %config;
our %FORM;
our %CSRF_ACTIONS_READONLY;
our $CSRF_TOKEN_FILE = RUNTIME_TOKEN_FILE;
our $CSRF_TOKEN_TTL;

# #
#   DisplayUI CSRF › Helpers › Field › Note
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
#   DisplayUI CSRF › Helpers › Field › Parse Value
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
#   DisplayUI CSRF › Helpers › Field › Show Value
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
#   DisplayUI CSRF › Helpers › Show Text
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
#   DisplayUI CSRF › Helpers › Show Escapes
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
#   DisplayUI CSRF › Helpers › Run Sub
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
#   DisplayUI CSRF › Helpers › Capture Output
#   
#   Run callback; get everything it prints to STDOUT.
#   
#   @params     cb              coderef     Test callback
#   @return     out             str         Printed output
#               err             str         Exception text
#               warn            str         Warning text
# #

sub _capture
{
    my ( $cb ) = @_;

    my $out = '';
    open( my $fh, '>', \$out ) or die "Cannot capture output: $!";

    my $fh_old = select( $fh );
    my ( undef, $err, $warn ) = _runsub( $cb );
    select( $fh_old );
    close( $fh );

    return ( $out, $err, $warn );
}

# #
#   DisplayUI CSRF › Helpers › Write Token
#   
#   Write temp token file, point $CSRF_TOKEN_FILE at it.
#   Pass undef to delete file.
#   
#   @params     content         scalar      File content or undef
# #

my $tmpdir = File::Temp::tempdir( CLEANUP => 1 );

sub _write_token_file
{
    my ( $content ) = @_;

    $CSRF_TOKEN_FILE = "$tmpdir/ui.token";
    unlink $CSRF_TOKEN_FILE;

    return
        if !defined( $content );

    open( my $fh, '>', $CSRF_TOKEN_FILE ) or die "Cannot write $CSRF_TOKEN_FILE: $!";
    print $fh $content;
    close( $fh );

    return;
}

# #
#   DisplayUI CSRF › Helpers › Request Allowed
#   
#   Set %FORM, run _csrf_request_allowed(), print notes, check that
#   it didn't die / warn, and returned the expected status.
#   
#   @params     name            str         Test name
#               form            hashref     Form fields for %FORM
#               expect          int         1 allowed, 0 blocked
#   @return     res             int         Result from sub
# #

sub _check_request
{
    my ( $name, $form, $expect ) = @_;

    %FORM = %{ $form };

    my ( $res, $err, $warn ) = _runsub( sub { _csrf_request_allowed( ) } );

    # #
    #   Never print a real token in the notes
    # #

    my $token_label = !defined( $FORM{csf_token} ) ? 'none'
                    : $FORM{csf_token} eq ''        ? 'empty'
                    : ( -r $CSRF_TOKEN_FILE and $FORM{csf_token} eq _csrf_token_get( ) ) ? 'valid'
                    : 'invalid';

    note(
        _field_note( 'UI_CSRF', defined( $config{UI_CSRF} ) ? $config{UI_CSRF} : 'not set' ) . "\n" .
        _field_note( 'Action', defined( $FORM{action} ) ? $FORM{action} : 'undef' ) . "\n" .
        ( defined( $FORM{fix} ) ? _field_note( 'Fix', $FORM{fix} ) . "\n" : '' ) .
        _field_note( 'Token', $token_label ) . "\n" .
        _field_note( 'Expect', $expect ? 'allowed (1)' : 'blocked (0)' ) . "\n" .
        _field_note( 'Result', defined( $res ) ? ( $res ? 'allowed (1)' : 'blocked (0)' ) : 'undef' ) . "\n" .
        ( $err  ? _field_note( 'Error', $err ) . "\n" : '' ) .
        ( $warn ? _field_note( 'Warning', $warn ) . "\n" : '' ) .
        " \n\n"
    );

    Test::More::is( $err, '', "[$name] _csrf_request_allowed( ) did not throw any errors (die)" );
    Test::More::is( $warn, '', "[$name] _csrf_request_allowed( ) did not throw any warnings" );
    Test::More::is( $res, $expect, "[$name] " . ( $expect ? "request is allowed" : "request is blocked" ) );

    return $res;
}

# #
#   DisplayUI CSRF › Core › Module List
#   
#   Print file being tested, and full list of all CSF modules and paths.
#   
#   File being tested are picked in order:
#       1.  RUNTIME_FILE_ENV        env var path (when set)
#       2.  %INC                    path perl loaded module from
#       3.  RUNTIME_INSTALLED       when testing installed instance
#       4.  ./src/RUNTIME_MODULE    when testing repo source
#   
#   @vars       $path_loaded        /tmp/csf/tests/../src/ConfigServer/DisplayUICSRF.pm
#               $path_full          /tmp/csf/src/ConfigServer/DisplayUICSRF.pm
#               $module             ConfigServer/DisplayUICSRF.pm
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
#   DisplayUI CSRF › Core › Load DisplayUI.pm CSRF Code
#   
#   Copy %CSRF_ACTIONS_READONLY, and all the needed subs from
#   DisplayUI.pm, swap the CSRF_TOKEN_FILE / CSRF_TOKEN_TTL consts
#   for $CSRF_TOKEN_FILE / $CSRF_TOKEN_TTL.
#   
#   Then compile
# #

Test::More::ok( -r $module_path, "DisplayUI file is readable [ $module_path_full ]" )
    or BAIL_OUT( "Cannot read DisplayUI file [ $module_path ]; set " . RUNTIME_FILE_ENV() . "=/path/to/DisplayUI.pm" );

my $module_src = do
{
    open( my $fh, '<', $module_path ) or BAIL_OUT( "Cannot open $module_path: $!" );
    local $/;
    <$fh>;
};

$module_src =~ s/\r\n?/\n/g;

# #
#   Read only actions list
#   
#   Declared with 'my' in DisplayUI.pm; then changed to 'our' here
#   so that copied subs can see it.
# #

my ( $ro_src ) = $module_src =~ /^(my %CSRF_ACTIONS_READONLY\b.*?^\);)/ms;

Test::More::ok( defined( $ro_src ), RUNTIME_MODULE() . " contains %CSRF_ACTIONS_READONLY" )
    or BAIL_OUT( "%CSRF_ACTIONS_READONLY not found in $module_path" );

$ro_src =~ s/\Amy %CSRF_ACTIONS_READONLY/%CSRF_ACTIONS_READONLY/;

my $ro_ok = eval "$ro_src; 1";
Test::More::ok( $ro_ok, "%CSRF_ACTIONS_READONLY compiles" )
    or BAIL_OUT( "%CSRF_ACTIONS_READONLY failed to compile: $@" );

# #
#   Token Lifetime
#   
#   Read CSRF_TOKEN_TOOL from DisplayUI.pm, so that the copied subs
#   use the same val as production.
# #

my ( $ttl_src ) = $module_src =~ /^\s*CSRF_TOKEN_TTL\s*=>\s*(\d+)/m;

Test::More::ok( defined( $ttl_src ), RUNTIME_MODULE() . " declares CSRF_TOKEN_TTL" )
    or BAIL_OUT( "Constant CSRF_TOKEN_TTL not found in $module_path" );

$CSRF_TOKEN_TTL = $ttl_src;

# #
#   CSRF Subs
#   
#   A sub ends at the first line that is '}' and followed by a 
#   blank line with comment, then the next sub, or EOF. 
#   
#   This skips '})();' line inside _csrf_init() within js heredoc
# #

for my $sub_name (
    qw(
        _csrf_enabled
        _csrf_token_new
        _csrf_tokens_read
        _csrf_tokens
        _csrf_token_get
        _csrf_equal
        _csrf_request_allowed
        _csrf_init
    )
)
{
    my ( $sub_src ) = $module_src =~ /^(sub \Q$sub_name\E\b.*?^\}[ \t]*\n)(?=\s*(?:#|sub\b|1;|\z))/ms;

    Test::More::ok( defined( $sub_src ), RUNTIME_MODULE() . " contains sub $sub_name( )" )
        or BAIL_OUT( "sub $sub_name( ) not found in $module_path" );

    # #
    #   Point every use of the token file/lifetime at the test vars.
    #   The subs that read / write the token file MUST use the const,
    #   or the tests would mess with the real /var/lib/csf/ui.token
    # #

    my $count_file  = ( $sub_src =~ s{\bCSRF_TOKEN_FILE\b}{\$main::CSRF_TOKEN_FILE}g );
    my $count_ttl   = ( $sub_src =~ s{\bCSRF_TOKEN_TTL\b}{\$main::CSRF_TOKEN_TTL}g );

    if ( $sub_name eq '_csrf_tokens_read' or $sub_name eq '_csrf_tokens' )
    {
        Test::More::ok( $count_file, "token file path in $sub_name( ) can be redirected for tests" )
            or BAIL_OUT( "Token file constant CSRF_TOKEN_FILE not found in $sub_name( )" );
    }

    if ( $sub_name eq '_csrf_tokens' )
    {
        Test::More::ok( $count_ttl, "token lifetime in $sub_name( ) can be redirected for tests" )
            or BAIL_OUT( "Token lifetime constant CSRF_TOKEN_TTL not found in $sub_name( )" );
    }

    my $sub_ok = eval "$sub_src; 1";
    Test::More::ok( $sub_ok, "sub $sub_name( ) compiles" )
        or BAIL_OUT( "sub $sub_name( ) failed to compile: $@" );
}

# #
#   DisplayUI CSRF - CSRF Integration
#   
#   See DisplayUI and make sure it:
#       - Check the request before running action
#       - Block invalid requests without showing the CSRF token
#       - Add CSRF js to full pages but no ajax responses
#       - Generate token using /dev/urandom
# #

Test::More::like(
    $module_src,
    qr{my\s+\$csrf_req_allow\s*=\s*&?_csrf_request_allowed\(\s*\)\s*;},
    "main( ) gets request status from sub _csrf_request_allowed( )",
);

my $pos_check       = index( $module_src, 'if ( !$csrf_req_allow )' );
my $pos_action      = index( $module_src, 'elsif ( $FORM{action} eq "manualcheck" )' );

Test::More::ok( $pos_check > 0, "main( ) has a blocked branch for 'if ( !\$csrf_req_allow )'" );
Test::More::ok( $pos_action > 0 && $pos_check < $pos_action, "blocked branch comes before the first action runs" );

my ( $blocked_src ) = $module_src =~ /(if\s*\(\s*!\$csrf_req_allow\s*\)\s*\{.*?\n\s*\}\n)/s;
$blocked_src        = '' if !defined( $blocked_src );

Test::More::like( $blocked_src, qr{Request blocked}, "blocked branch shows the 'Request blocked' message" );
Test::More::unlike( $blocked_src, qr{(?:\.\s*\$FORM\{csf_token\}|"[^"\n]*\$FORM\{csf_token\})}, "blocked message never prints the sent token" );
Test::More::unlike( $blocked_src, qr{_csrf_token_get}, "blocked message never prints the real token" );

Test::More::like(
    $module_src,
    qr{
        (?:
            unless\s*\(\s*\$FORM\{action\}\s*eq\s*"tailcmd"[^\n]*logtailcmd[^\n]*loggrepcmd[^\n]*\)
          | if\s*\(\s*\$FORM\{action\}\s*ne\s*"tailcmd"[^\n]*logtailcmd[^\n]*loggrepcmd[^\n]*\)
        )\s*
        \{\s*
        (?:\#[^\n]*\n\s*)*
        &?_csrf_init\(\s*\)\s*;
    }x,
    "footer adds the csrf js with _csrf_init( ); ajax fragments are skipped",
);

Test::More::like( $module_src, qr{/dev/urandom}, "token is generated from /dev/urandom" );

# #
#   DisplayUI CSRF › Module › API
#   
#   Make sure module has all subs and consts we need for tests
# #

for my $sub_name (
    qw(
        _csrf_enabled
        _csrf_token_new
        _csrf_tokens_read
        _csrf_tokens
        _csrf_token_get
        _csrf_equal
        _csrf_request_allowed
        _csrf_init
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
        CSRF_TOKEN_FILE
        CSRF_TOKEN_TTL
        CSRF_DEBUG
    )
)
{
    my $const_found = $module_src =~ /^\s*\Q$constant_name\E\s*=>/m ? 'Yes' : 'No';

    ok( $const_found eq 'Yes', RUNTIME_MODULE() . " declares constant $constant_name" );

    note(
        _field_note( 'Module', RUNTIME_MODULE() ) . "\n" .
        _field_note( 'Constant', $constant_name ) . "\n" .
        _field_note(
            'Available',
            "Expect:    Yes\nActual:    $const_found",
        ) . "\n" .
        " \n\n"
    );
}

# #
#   DisplayUI CSRF › Tests › Enabled Setting
#   
#   UI_CSRF in csf.conf; missing / empty means disabled.
# #

my @enabled_cases =
(
    [ 'not set',    undef,  1 ],
    [ 'empty',      '',     1 ],
    [ '1',          '1',    1 ],
    [ '0',          '0',    0 ],
    [ '2',          '2',    1 ],
);

for my $item ( @enabled_cases )
{
    my ( $name, $value, $expect ) = @$item;

    %config = ( );
    $config{UI_CSRF} = $value
        if defined( $value );

    Test::More::is( _csrf_enabled( ), $expect, "[UI_CSRF $name] _csrf_enabled( ) returns $expect" );
}

%config = ( UI_CSRF => '1' );

# #
#   DisplayUI CSRF › Tests › Token Create
#
#   Missing token file creates a new 64 hex token, saved root only.
# #

_write_token_file( undef );

my ( $token, $token_err, $token_warn ) = _runsub( sub { _csrf_token_get( ) } );

Test::More::is( $token_err, '',                                     "_csrf_token_get( ) did not throw any errors (die) when token file is missing" );
Test::More::is( $token_warn, '',                                    "_csrf_token_get( ) did not throw any warnings when token file is missing" );
Test::More::like( $token, RUNTIME_TOKEN_REGEX,                      "new token is 64 lowercase hex chars" );
Test::More::ok( -e $CSRF_TOKEN_FILE,                                "token file is created" );
Test::More::is( ( stat( $CSRF_TOKEN_FILE ) )[ 2 ] & 07777, 0600,    "token file permissions are 0600 (root only)" );
Test::More::ok( !-e "$CSRF_TOKEN_FILE.$$",                          "temp token file is removed after rename" );

my $token_saved = do
{
    open( my $fh, '<', $CSRF_TOKEN_FILE ) or die "Cannot read $CSRF_TOKEN_FILE: $!";
    local $/;
    <$fh>;
};

Test::More::like( $token_saved, qr/\A\Q$token\E \d+\n\z/, "token file contains the token, its create time and a newline" );

my ( $token_time ) = $token_saved =~ / (\d+)\n\z/;
Test::More::ok( defined( $token_time ) && abs( time - $token_time ) < 60, "token create time is the current time" );

Test::More::ok( -e "$CSRF_TOKEN_FILE.lock", "token lock file is created" );
Test::More::is( ( stat( "$CSRF_TOKEN_FILE.lock" ) )[2] & 07777, 0600, "token lock file permissions are 0600 (root only)" );

# #
#   DisplayUI CSRF › Tests › Token Reuse
#   
#   Existing valid token returned unchanged
# #

Test::More::is( _csrf_token_get( ), $token, "existing token is reused on the next page load" );

# #
#   DisplayUI CSRF › Tests › Token Rotate
#   
#   Deleting the token file creates a different (new) token
# #

_write_token_file( undef );
my $token_new = _csrf_token_get( );

Test::More::like( $token_new, RUNTIME_TOKEN_REGEX, "rotated token is 64 lowercase hex chars" );
Test::More::isnt( $token_new, $token, "deleting the token file creates a different token" );

# #
#   DisplayUI CSRF › Tests › Bad Token Files
#   
#   Replace bad token with new one if:
#       -   Token file is empty
#       -   Token too short
#       -   Token has uppercase
#       -   Token is junk
# #

my @bad_tokens =
(
    [ 'empty file',         "" ],
    [ 'whitespace only',    "   \n" ],
    [ 'too short',          ( 'a' x 63 ) . "\n" ],
    [ 'too long',           ( 'a' x 65 ) . "\n" ],
    [ 'uppercase hex',      ( 'A' x 64 ) . "\n" ],
    [ 'junk chars',         "not-a-token<script>\n" ],
);

for my $item ( @bad_tokens )
{
    my ( $name, $content ) = @$item;

    my $bad_text    = $content;
    $bad_text       =~ s/\s+\z//;

    _write_token_file( $content );
    my $token_fixed = _csrf_token_get( );

    Test::More::like( $token_fixed, RUNTIME_TOKEN_REGEX, "[$name] bad token file is replaced with a valid token" );
    Test::More::isnt( $token_fixed, $bad_text, "[$name] bad token is not used" );
}

# #
#   DisplayUI CSRF › Tests › Token Lifetime / Rotation
#   
#   Token replaced after CSRF_TOKEN_TTL secs.
#   
#   Prev token is kept as 2nd line, still accepted, so pages that
#   are already open keep working.
#   
#   Drop older tokens
# #

{
    my $tok_a       = 'a' x 64;
    my $tok_b       = 'b' x 64;
    my $tok_c       = 'c' x 64;
    my $now         = time;
    my $expired     = $now - $CSRF_TOKEN_TTL - 1;
    my $read_lines  = sub
    {
        open( my $fh, '<', $CSRF_TOKEN_FILE ) or return ( );
        my @lines = <$fh>;
        close( $fh );
        chomp @lines;
        return @lines;
    };

    note(
        _field_note( 'TTL', "$CSRF_TOKEN_TTL secs" ) . "\n" .
        " \n\n"
    );

    # #
    #   Fresh token re-used, file not changed
    # #

    _write_token_file( "$tok_a $now\n" );

    Test::More::is( _csrf_token_get( ), $tok_a, "[fresh] token younger than CSRF_TOKEN_TTL is reused" );
    Test::More::is_deeply( [ $read_lines->( ) ], [ "$tok_a $now" ], "[fresh] token file is not changed" );

    # #
    #   Expired token is replaced; old one kept as prev
    # #

    _write_token_file( "$tok_a $expired\n" );

    my $tok_new     = _csrf_token_get( );
    my @lines       = $read_lines->( );

    Test::More::like( $tok_new, RUNTIME_TOKEN_REGEX, "[expired] new token is 64 lowercase hex chars" );
    Test::More::isnt( $tok_new, $tok_a, "[expired] token older than CSRF_TOKEN_TTL is replaced" );
    Test::More::is( scalar( @lines ), 2, "[expired] token file has the new and previous token" );
    Test::More::like( $lines[ 0 ], qr/\A\Q$tok_new\E \d+\z/, "[expired] new token is the first line" );
    Test::More::is( $lines[ 1 ], "$tok_a $expired", "[expired] previous token is the second line" );

    _check_request( "expired: previous token", { action => 'saveconf', csf_token => $tok_a }, 1 );
    _check_request( "expired: new token", { action => 'saveconf', csf_token => $tok_new }, 1 );

    # #
    #   Old token file format (token only, no time); treated as 
    #   expired, replaced, and kept as prev
    # #

    _write_token_file( "$tok_a\n" );

    $tok_new    = _csrf_token_get( );
    @lines      = $read_lines->( );

    Test::More::isnt( $tok_new,     $tok_a,         "[old format] token without a create time is replaced" );
    Test::More::is( $lines[ 1 ],    "$tok_a 0",     "[old format] old token is kept as previous" );

    _check_request( "old format: previous token", { action => 'saveconf', csf_token => $tok_a }, 1 );

    # #
    #   Token from two changes ago should be dropped
    # #

    _write_token_file( "$tok_a $expired\n$tok_b $expired\n" );

    $tok_new    = _csrf_token_get( );
    @lines      = $read_lines->( );

    Test::More::is( scalar( @lines ), 2, "[two changes ago] token file keeps only two tokens" );
    Test::More::is( $lines[ 1 ], "$tok_a $expired", "[two changes ago] last current token is now previous" );

    _check_request( "two changes ago: previous token", { action => 'saveconf', csf_token => $tok_a }, 1 );
    _check_request( "two changes ago: dropped token", { action => 'saveconf', csf_token => $tok_b }, 0 );

    # #
    #   Only first two lines of token file are used
    # #

    _write_token_file( "$tok_a $now\n$tok_b $now\n$tok_c $now\n" );

    my @tokens = _csrf_tokens( );

    Test::More::is( scalar( @tokens ), 2, "[three lines] only two tokens are read" );

    _check_request( "three lines: first token", { action => 'saveconf', csf_token => $tok_a }, 1 );
    _check_request( "three lines: second token", { action => 'saveconf', csf_token => $tok_b }, 1 );
    _check_request( "three lines: third token", { action => 'saveconf', csf_token => $tok_c }, 0 );
}

# #
#   DisplayUI CSRF › Tests › Compare
#
#   _csrf_equal() only matches exact same str
# #

my @equal_cases =
(
    [ 'same str',           'a' x 64,   'a' x 64,           1 ],
    [ 'last char differs',  'a' x 64,   ( 'a' x 63 ) . 'b', 0 ],
    [ 'first char differs', 'a' x 64,   'b' . ( 'a' x 63 ), 0 ],
    [ 'different length',   'a' x 64,   'a' x 63,           0 ],
    [ 'both empty',         '',         '',                 1 ],
    [ 'first undef',        undef,      'a' x 64,           0 ],
    [ 'second undef',       'a' x 64,   undef,              0 ],
);

for my $item ( @equal_cases )
{
    my ( $name, $x, $y, $expect )   = @$item;
    my ( $res, $err, $warn )        = _runsub( sub { _csrf_equal( $x, $y ) } );

    Test::More::is( $res, $expect, "[$name] _csrf_equal( ) returns $expect" );
    Test::More::is( $warn, '', "[$name] _csrf_equal( ) did not throw any warnings" );
}

# #
#   DisplayUI CSRF › Tests › Requests
#   
#   Valid token used for request tests below
# #

_write_token_file( undef );
my $token_valid = _csrf_token_get( );

# #
#   DisplayUI CSRF › Tests › Read Only Actions
#   
#   Every action in %CSRF_ACTIONS_READONLY should load w/o a token
# #

for my $act ( sort keys %CSRF_ACTIONS_READONLY )
{
    _check_request( "read only: " . ( $act eq '' ? 'home' : $act ), { action => $act }, 1 );
}

_check_request( "read only: undef action (home)", { }, 1 );

# #
#   DisplayUI CSRF › Tests › Write Actions
#   
#   Actions that modify the server / settings, requires a valid token.
# #

my @actions_write = qw(
    qallow          qdeny           qignore         kill            killallow
    tempdeny        temprm          temprmd         temprma         temptoperm
    saveconf        saveallow       savedeny        saveredirect    savesmtpauth
    savereseller    savedirwatch    savedyndns      saveblocklists  savesyslogusers
    savelogfiles    savetemplates   saveignorefiles saverblcheckedit savecloudflareedit
    serverchecksave rblchecksave    sipsave         profileapply    profilebackup
    profilerestore  fixspi          fixkill         fixsmtp         fixalerts
    fixpasvftp      fixnuclear      denyf           upgrade         enable
    disable         start           stop            restart         restartq
    restartboth     lfdstart        lfdstop         lfdrestart      remapf
    csftest         callow          cdeny           cignore         cirm
    crm             carm            ctempdeny       cconfig         crestart
    cping           cgrep           cfadd           cfremove        cftempdeny
);

for my $act ( @actions_write )
{
    Test::More::ok( !$CSRF_ACTIONS_READONLY{ $act }, "[$act] is not listed as a read only action" );
    _check_request( "$act: no token", { action => $act }, 0 );
    _check_request( "$act: valid token", { action => $act, csf_token => $token_valid }, 1 );
}

# #
#   DisplayUI CSRF › Tests › Bad Tokens
#   
#   Only exact token should be accepted
# #

my @bad_sent =
(
    [ 'empty token',        '' ],
    [ 'wrong token',        'a' x 64 ],
    [ 'uppercase token',    uc( $token_valid ) ],
    [ 'token + extra',      $token_valid . 'a' ],
    [ 'token cut short',    substr( $token_valid, 0, 63 ) ],
    [ 'token with space',   " $token_valid" ],
    [ 'token with newline', "$token_valid\n" ],
);

for my $item ( @bad_sent )
{
    my ( $name, $sent ) = @$item;
    _check_request( "saveconf: $name", { action => 'saveconf', csf_token => $sent }, 0 );
}

# #
#   DisplayUI CSRF › Tests › Unknown Action
#   
#   Actions that does not exist should require a valid token as well.
# #

_check_request( "unknown action: no token", { action => 'doesnotexist' }, 0 );

# #
#   DisplayUI CSRF › Tests › Server Check Fix
#   
#   'servercheck' has two different types of page action:
#       -   View only
#       -   Fix mode
#   
#   User should be able to view the servercheck page without a token,
#   but in fix mode, we require a valid token since you can shut off
#   services.
# #

_check_request( "servercheck: report only", { action => 'servercheck' }, 1 );
_check_request( "servercheck: empty fix", { action => 'servercheck', fix => '' }, 1 );
_check_request( "servercheck: fix, no token", { action => 'servercheck', fix => 'services_disable' }, 0 );
_check_request( "servercheck: fix, wrong token", { action => 'servercheck', fix => 'services_disable', csf_token => 'a' x 64 }, 0 );
_check_request( "servercheck: fix, valid token", { action => 'servercheck', fix => 'services_disable', csf_token => $token_valid }, 1 );

# #
#   DisplayUI CSRF › Tests › CSRF Disabled
#   
#   Check that UI_CSRF = "0" allows request without valid token.
#   Check that missing UI_CSRF setting does not kill / disable
#   protection
# #

%config = ( UI_CSRF => '0' );

_check_request( "UI_CSRF 0: saveconf, no token", { action => 'saveconf' }, 1 );
_check_request( "UI_CSRF 0: fixnuclear, wrong token", { action => 'fixnuclear', csf_token => 'a' x 64 }, 1 );

%config = ( );

_check_request( "UI_CSRF not set: saveconf, no token", { action => 'saveconf' }, 0 );

%config = ( UI_CSRF => '1' );

# #
#   DisplayUI CSRF › Tests › JS Output
#   
#   _csrf_init() prints token script when enabled, nothing when
#   disabled
# #

my ( $js, $js_err, $js_warn ) = _capture( sub { _csrf_init( ) } );

note(
    _field_note( 'UI_CSRF', $config{UI_CSRF} ) . "\n" .
    _field_note( 'Length', length( $js ) ) . "\n" .
    ( $js_err  ? _field_note( 'Error', $js_err ) . "\n" : '' ) .
    ( $js_warn ? _field_note( 'Warning', $js_warn ) . "\n" : '' ) .
    " \n\n"
);

Test::More::is( $js_err, '', "_csrf_init( ) did not throw any errors (die)" );
Test::More::is( $js_warn, '', "_csrf_init( ) did not throw any warnings" );
Test::More::like( $js, qr{\A<script>}, "_csrf_init( ) prints a <script> block" );
Test::More::like( $js, qr{</script>\s*\z}, "_csrf_init( ) closes the </script> block" );
Test::More::like( $js, qr{var csf_token\s*=\s*'\Q$token_valid\E';}, "script contains the current token" );

my @js_tokens = $js =~ /\b([0-9a-f]{64})\b/g;
Test::More::is( scalar( grep { $_ ne $token_valid } @js_tokens ), 0, "script contains no other 64 char tokens" );

Test::More::like( $js, qr{csf_local\(\s*f\.getAttribute\(\s*'action'\s*\)}, "forms are only stamped if they submit back to the same site" );
Test::More::like( $js, qr{querySelectorAll\(\s*'a\[href\*="action="\]'\s*\)}, "links with action= are stamped" );
Test::More::like( $js, qr{querySelectorAll\(\s*'\[data-href\*="action="\]'\s*\)}, "data-href buttons with action= are stamped" );
Test::More::like( $js, qr{ajaxPrefilter}, "jquery ajax requests are stamped" );
Test::More::like( $js, qr/var csf_readonly\s*=\s*\{[^}]*'logtailcmd':1/, "script lists the read only actions" );
Test::More::like(
    $js,
    qr{csf_readonly\[\s*decodeURIComponent\(}s,
    "links to read only actions are not stamped ( token stays out of urls )",
);
Test::More::like(
    $js,
    qr{\[\?&\]fix=}s,
    "read only links with fix= are still stamped",
);
Test::More::like( $js, qr{meta\.content\s*=\s*'same-origin'}, "referrer policy is set to same-origin" );
Test::More::like( $js, qr{\.origin\s*===\s*window\.location\.origin}, "same site check compares the full origin (scheme, domain, port)" );

%config = ( UI_CSRF => '0' );

( $js, $js_err, $js_warn ) = _capture( sub { _csrf_init( ) } );
Test::More::is( $js_err, '', "[UI_CSRF 0] _csrf_init( ) did not throw any errors (die)" );
Test::More::is( $js, '', "[UI_CSRF 0] _csrf_init( ) prints nothing" );

%config = ( UI_CSRF => '1' );

# #
#   DisplayUI CSRF - Live Token File
#   
#   If the real token file is readable, check:
#       -   Token and line formats
#       -   Token file has no more than two tokens
#       -   File perms are 0600
#       -   Token file must be owned by root
#   
#   Read the file without changing / printing the token itself
# #

SKIP:
{
    my $live_tests = 5;

    Test::More::skip( "live tests need a csf web ui token and root; cannot read " . RUNTIME_TOKEN_FILE, $live_tests )
        if !-r RUNTIME_TOKEN_FILE;

    diag( "$C{fuchsial} [Live] $C{yellowm}Checking real token file $C{bluem}" . RUNTIME_TOKEN_FILE . "$C{end}" );

    my $live_token = do
    {
        open( my $fh, '<', RUNTIME_TOKEN_FILE ) or die "Cannot read " . RUNTIME_TOKEN_FILE . ": $!";
        local $/;
        <$fh>;
    };

    $live_token = ''
        if !defined( $live_token );

    my @live_lines      = split( /\n/, $live_token );
    my ( $live_tok )    = defined( $live_lines[ 0 ] ) ? split( / /, $live_lines[ 0 ] ) : ( '' );
    $live_tok           = '' if !defined( $live_tok );
    my @live_stat       = stat( RUNTIME_TOKEN_FILE );

    Test::More::ok( $live_tok =~ RUNTIME_TOKEN_REGEX, "real token is 64 lowercase hex chars" );
    Test::More::ok( scalar( @live_lines ) <= 2, "real token file has at most two tokens" );
    Test::More::is(
        scalar( grep { !/\A[0-9a-f]{64}(?: \d+)?\z/ } @live_lines ),
        0,
        "every line in the real token file is '<token> <time>'",
    );
    Test::More::is( $live_stat[2] & 07777, 0600, "real token file permissions are 0600" );
    Test::More::is( $live_stat[4], 0, "real token file is owned by root" );
}

# #
#   DisplayUI CSRF › Core › Summary (Output)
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
#   DisplayUI CSRF › Core › Text Colors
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
