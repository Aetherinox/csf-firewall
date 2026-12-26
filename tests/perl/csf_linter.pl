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
#   @updated            12.25.2026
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
#   ABOUT
#       The CSF Perl linter checks selected Perl files for errors and
#       helps keep the code consistent. It reports calls to missing
#       subroutines, calls to imported subroutines that omit the
#       package name, and modules that are loaded but never used.
#   
#       It checks for:
#           -   Subs called without their fully qualified name
#                   Incorrect:      open3( x, y );
#                   Correct:        IPC::Open3::open3( x, y );
#           -   Subs that do not exist
#           -   Code that requires a specific version of Perl
#                   JSON::PP only comes with Perl 5.14 and newer
#           -   Code style; missing ( ), quotes that are not needed,
#               and missing 'use strict'.
#           -   Loaded modules that are never used.
#   
#       Also runs before each release on github. If it finds broken
#       code, the release is stopped.
#   
#   
#   CHECKS:
#       The following are a list of flags that will be output when this linter
#       is ran on a module / file. Some will cause a failure, others may not:
#   
#       MISSING     Calls sub that does not exist. CSF crashes when reached     ( fail )
#                       ConfigServer::Logger::logfiel( )    typo in the name
#   
#       FQN         Calls sub from another module without full name.            ( fail )
#                       bad:        open3( ... );
#                       ok:         IPC::Open3::open3( ... );
#   
#       USE         Module loaded without ( ) at the end.                       ( fail )
#                   Allows module to add its own subs to the file.
#                       bad:        use Fcntl;
#                       bad:        use Fcntl qw( :flock );
#                       ok:         use Fcntl ( );
#   
#       ISA         Module inherits subs from other module; not allowed         ( fail )
#                   3 possibilities:
#                       our @ISA = qw( Exporter );
#                       use base 'Exporter';
#                       use parent 'Exporter';
#                   Remove the line. If module exports subs, use:
#                       use Exporter qw( import );
#   
#       EXPORT      Module adds its subs to every file that loads it, even      ( fail )
#                   if that file didn't request them.
#                       bad:        our @EXPORT = qw( logfile );
#                       ok:         our @EXPORT_OK = qw( logfile );
#   
#       AMPCALL     Sub called with using '&' in front.                         ( fail )
#                   Old method; not needed.
#                       bad:        &logfile( "text" );
#                       bad:        &logfile;
#                       ok:         logfile( "text" );
#   
#       COMPAT      Code requires specific minimum version of Perl.             ( fail )
#                       JSON::PP            comes with Perl 5.14
#                       $x // 'default'     needs Perl 5.10
#                       fc( $x )            needs Perl 5.16
#                   Oldest version set with env var CHECKSUBS_PERL.
#   
#       PARENS      Perl's own subs called without ( )                          ( fail )
#                       bad:        close $fh;
#                       ok:         close( $fh );
#   
#       QUOTES      Quotes around hash key; doesn't need them                   ( fail )
#                       bad:        $SIG{'ALRM'}
#                       ok:         $SIG{ALRM}
#   
#       OPEN        File opened old way                                         ( fail )
#                       bad:        open( FH, "<$file" );
#                       ok:         open( my $fh, '<', $file );
#   
#       SHELL       Command written as one text, with a variable in it.         ( fail )
#                   If the variable contains ; or | it can run another
#                   command as root.
#                       bad:        system( "rm -f $file" );
#                       bad:        my @out = `ls $folder`;
#                       ok:         system( 'rm', '-f', $file );
#   
#       NETWORK     Code could contact another server. Stops someone from       ( fail )
#                   secretly adding code that sends or downloads data.
#                       -   Domain or IP that is not in @net_hosts
#                       -   New network call that is not in %net_calls
#                       -   Hidden code, such as decode_base64( )
#                   If you added it yourself, add it to that list.
#   
#       DUPE        Sub appears twice in one file                               ( fail )
#                       sub logfile { ... }     never used
#                       sub logfile { ... }     Perl uses the last one
#   
#       STRICT      File missing 'use strict;'                                  ( fail )
#   
#       SKIPPED     Module not installed on server, calls to its subs           ( ignore )
#                   can't be checked. Never causes a failure.
#   
#       UNUSED      Module loaded, but file never uses it. Never fails.         ( ignore )
#                       use Socket ( );         remove this line
#   
#   EXIT CODES:
#       This linter returns the following exit codes:
#   
#       0           Passed; SKIPPED and UNUSED              (no fail)
#       1           Returned tag that causes failure        (always fail)
#       2+          File not found/does not compile.
#                   If several checked, this also returns 1
#   
#   
#   ENV VARS:
#   
#       CHECKSUBS_FAIL:
#           Env var which picks the checks to run. Only these are shown,
#           and only these cause a failure. Files that pass are not listed.
#               Default:    show everything; fail on all checks marked
#                           "fail" above
#               Eg:         sudo env CSF_SOURCE=source CHECKSUBS_FAIL="MISSING USE" perl tests/perl/csf_linter.pl
#   
#   
#       CHECKSUBS_PERL:
#           Oldest Perl that CSF must run on.
#           COMPAT reports everything that needs a newer one.
#               Default:    5.8
#               Eg:         sudo env CSF_SOURCE=source CHECKSUBS_PERL=5.10.1 perl tests/perl/csf_linter.pl
#   
#           To add a module, func or code to look for, see:
#               CSF Linter › Perl Versions
#   
#   
#   INSTALL:
#       Save this file in the git repo:
#           ./tests/perl/csf_linter.pl
#
#       Run the USAGE commands below from the root of the git repo.
#   
#   
#   USAGE:
#       -   Single Module:
#               Linux       CMD:    sudo env CSF_SOURCE=source perl tests/perl/csf_linter.pl DisplayUI
#                                   sudo env CSF_SOURCE=installed perl tests/perl/csf_linter.pl DisplayUI
#   
#               Windows     CMD:    set "CSF_SOURCE=source" && perl tests/perl/csf_linter.pl DisplayUI
#                           PS:     $env:CSF_SOURCE = "source"; perl tests/perl/csf_linter.pl DisplayUI
#   
#               Windows     Debug:
#                               set "CSF_SOURCE=source" && set "CHECKSUBS_DEBUG=1" && perl tests/perl/csf_linter.pl RBLCheck 2> trace.txt
#   
#                           Run All Modules:
#                               set "CSF_SOURCE=source" && perl tests/perl/csf_linter.pl
#   
#       -   Github Workflow
#               sudo env CSF_SOURCE=source CHECKSUBS_PERL=5.10.1 CHECKSUBS_FAIL="MISSING EXPORT STRICT COMPAT DUPE NETWORK" perl tests/perl/csf_linter.pl ConfigServer src/csf.pl src/lfd.pl src/csget.pl
#   
#       -   Multiple Modules:
#               sudo env CSF_SOURCE=source perl tests/perl/csf_linter.pl DisplayUI Sanitize URLGet
#   
#       -   Every module in ConfigServer/:
#               sudo env CSF_SOURCE=source perl tests/perl/csf_linter.pl
#   
#       -   File / folder by path:
#               sudo env CSF_SOURCE=installed perl tests/perl/csf_linter.pl /usr/local/cpanel/whostmgr/docroot/cgi/configserver/csf/DisplayUI.pm
#   
#   
#   FILE NAMES:
#       Each name provided is looked up in this specific order.
#       First one found is used:
#           DisplayUI                       As specified (if it exists)
#           <lib>/DisplayUI                 <lib> = folder picked by 'CSF_SOURCE'
#           <lib>/ConfigServer/DisplayUI
#   
#   
#   CSF_SOURCE:
#       This script allows you to target a specific set of CSF files.
#       Either the local source files from the cloned Github repo, OR
#       your installed copy of CSF:
#       
#           source, src, local      ./src from the git repo (default)
#           installed, install      /usr/local/csf/lib
#   
#   
#   NOTES:
#       '.pm' added to a specified file (if missing)
#       A folder scans every .pm file inside it.
# #

# #
#   Declare › Package
# #

package CSFLinter;

# #
#   Declare › Use
# #

use strict;
use warnings;
use B ( );
use Cwd ( );
use File::Find ( );
use File::Spec ( );
use FindBin ( );

# #
#   Print in order (with STDERR)
# #

$| = 1;

# #
#   CSF Linter › Debug
#   
#   CHECKSUBS_DEBUG=1 prints each step and src line to STDERR. This
#   means a hang or silent exit shows exactly where an issue happened.
#   
#   The END block reports when the script stops, before the summary
#   is printed.
# #

my $DEBUG       = $ENV{CHECKSUBS_DEBUG} ? 1 : 0;
my $is_finished = 0;

sub dbg
{
    print STDERR "[debug] @_\n"
        if $DEBUG;
}

my $has_died = 0;

# #
#   Show msg if the linter stops before it has finished.
#   
#   Not shown if it stops because of an err, since perl already 
#   prints that err.
#   
#   Errors in eval { } don't stop the linter, and don't count.
#       $^S     1   = inside eval { }
#               0   = outside eval { }
# #

$SIG{__DIE__} = sub
{
    $has_died = 1
        if defined( $^S ) && !$^S;
};

END
{
    print STDERR "\nCSF Linter stopped before printing its summary (exit code $?)."
        . ( $DEBUG ? "\n" : " Run again with CHECKSUBS_DEBUG=1 to see the last step.\n" )
        if !$is_finished && !$has_died;

    # #
    #   Never pass if a checked file made the linter quit early
    # #

    $? = 2
        if !$is_finished && $? == 0;
}

# #
#   CSF Linter › Declare › Constants
#   
#   RUNTIME_ENV
#       Env var used to select which CSF files are checked
#   
#   RUNTIME_CHILD_ENV
#       Set when this script runs itself once per file
#   
#   RUNTIME_DIR_SOURCE
#       Repo src folder name searched for (see Runtime › Module Folder)
#   
#   RUNTIME_DIR_INSTALLED
#       Installed CSF modules folder
# #

use constant
{
    RUNTIME_ENV             => "CSF_SOURCE",
    RUNTIME_CHILD_ENV       => "CSF_CHECK_CHILD",
    RUNTIME_DIR_SOURCE      => "src",
    RUNTIME_DIR_INSTALLED   => "/usr/local/csf/lib",
};

# #
#   CSF Linter › Perl Versions
#   
#   A list of things that need a newer version of perl.
#   
#   %perl_mods
#       List of modules that come with perk, and that version of perl
#       it was added. Older perl versions might not have this item.
#       Not reported it:
#           -   csf has its own copy in ./src (eg: HTTP::Tiny)
#           -   Item loaded within eval { }
#   
#   %funcs_perl
#       Funcs added to modules later.
#       Not reported if:
#           -   Called inside eval { }
#           -   File checks for it first:
#                   Eg: if ( defined( &Socket::inet_pton ) )
#   
#   @perl_syntax
#       Code that an older version of perl can't read.
#       Always report:
#           [ regex, version, name ]
#   
#   @note       Certain perl modules can be a pain in the royal arse
#               to track down. 'CoreList' makes this alot easier.
#               Here are a few commands I used to track all of this:
#                   corelist Socket             # First perl release to ship with Socket
#                   corelist -a Socket          # Socket version shipped with each perl release
#                   corelist '/.*/'             # First release for every module in the db
#                   corelist -v 5.12.0          # All modules bundled with perl 5.12.0
#   
#   @note       Only even vers are listed (5.10, 5.12, ...)
#                   Even ver num:       Public release      ( 5.14 )
#                   Odd ver num:        Test release        ( 5.13.9 => use 5.14 )
#   
#               if corelist shows v5.9.3 for module 'mro':
#                   we use 5.10
#   
#   @ref        https://metacpan.org/pod/Module::CoreList
#               https://perldoc.perl.org/perldelta
# #

my %perl_mods =
(
    'feature'                   => '5.10',
    'mro'                       => '5.10',
    'autodie'                   => '5.10.1',
    'parent'                    => '5.10.1',
    'experimental'              => '5.20',
    'builtin'                   => '5.36',
    'Archive::Extract'          => '5.10',
    'Archive::Tar'              => '5.10',
    'Compress::Raw::Zlib'       => '5.10',
    'Digest::SHA'               => '5.10',
    'File::Fetch'               => '5.10',
    'IO::Compress::Gzip'        => '5.10',
    'IO::Uncompress::Gunzip'    => '5.10',
    'IO::Zlib'                  => '5.10',
    'IPC::Cmd'                  => '5.10',
    'Module::Load'              => '5.10',
    'Module::Loaded'            => '5.10',
    'Params::Check'             => '5.10',
    'Pod::Simple'               => '5.10',
    'Time::Piece'               => '5.10',
    'Time::Seconds'             => '5.10',
    'Compress::Raw::Bzip2'      => '5.10.1',
    'CPAN::Meta'                => '5.14',
    'HTTP::Tiny'                => '5.14',
    'JSON::PP'                  => '5.14',
    'Module::Metadata'          => '5.14',
    'Perl::OSType'              => '5.14',
    'IO::Socket::IP'            => '5.20',
    'Sub::Util'                 => '5.22',
);

# #
#   CSF Linter › Versions › Functions
#   
#   Modules are easy to keep track of using Corelist.
#   Functions are another story.
#   
#   Some of the functions can be figured out using these doc pages:
#       https://perldoc.perl.org/5.10.1/List::Util
#   
#   Some may not, and in this instance, we guess. Or we can install
#   multiple versions and use perlfunc:
#       https://perldoc.perl.org/perlfunc
#   
#   Common versions:
#       5.12.0, 5.14.0, 5.16.0
# #

my %funcs_perl =
(
    'Socket::inet_ntop'         => '5.12',
    'Socket::inet_pton'         => '5.12',
    'Socket::getaddrinfo'       => '5.14',
    'Socket::getnameinfo'       => '5.14',
    'CORE::fc'                  => '5.16',
    'List::Util::sum0'          => '5.18',
    'List::Util::all'           => '5.20',
    'List::Util::any'           => '5.20',
    'List::Util::none'          => '5.20',
    'List::Util::notall'        => '5.20',
    'List::Util::pairs'         => '5.20',
    'List::Util::pairkeys'      => '5.20',
    'List::Util::pairvalues'    => '5.20',
    'List::Util::pairmap'       => '5.20',
    'List::Util::pairgrep'      => '5.20',
    'List::Util::product'       => '5.20',
    'List::Util::uniq'          => '5.26',
    'List::Util::uniqnum'       => '5.26',
);

# #
#   CSF Linter › Versions › Syntax
#   
#   This section defines different ways of writing perl code that
#   only work in newer versions of Perl.
#   
#   Older versions will halt with an error, or run the code different
#   
#   Each entry/line has 3 parts:
#       regex       Find the code
#       version     First version of Perl that supported it
#       name        What CSF linter prints when it finds a hit
#   
#   Eg: [ qr/\b__SUB__\b/,  '5.16',     '__SUB__' ],
#   
#       Code has __SUB__, and CHECKSUBS_PERL is set older than 5.16,
#       linter would print:
#           __SUB__     needs Perl 5.16
#   
#   To find the correct version of this, we refer back to perldoc notes:
#       https://perldoc.perl.org/perl5160delta
#   
#   DO NOT rename 'named capture', 'package' or '<<~'. CSF linter uses
#   those names to decide which part of the line to be searched.
#   
#   Some of these are special cases, I had to put them elsewhere, like:
#       //  //=     5.10
#       s///r       5.14
# #

my @perl_syntax =
(
    [ qr/\(\?<[A-Za-z_]\w*>/,                               '5.10',     'named capture (?<name> )' ],
    [ qr/\$\+\{/,                                           '5.10',     '$+{name}' ],
    [ qr/[\w)\]}]\s*~~\s*[\w\$\@%(\[\\]/,                   '5.10',     '~~' ],
    [ qr/^\s*package\s+[\w:]+\s+v?\d[\d._]*\s*;/,           '5.12',     'package Name 1.0;' ],
    [ qr/\b(?:keys|values|each)\b\s*\(?\s*\@/,              '5.12',     'keys / values / each on an array' ],
    [ qr/^\s*package\s+[\w:]+(?:\s+v?\d[\d._]*)?\s*\{/,     '5.14',     'package Name { }' ],
    [ qr/(?<![\w:\$\@%&>])fc\s*\(\s*[\$"']/,                '5.16',     'fc( )' ],
    [ qr/\b__SUB__\b/,                                      '5.16',     '__SUB__' ],
    [ qr/\bsub\b\s*\w*\s*\(\s*[\$\@%][A-Za-z]/,             '5.20',     'sub name( $var ) signature' ],
    [ qr/->\s*(?:[\$\@%&]\*|\$#\*)/,                        '5.24',     '->@*' ],
    [ qr/<<~\s*["']?[A-Za-z_]/,                             '5.26',     '<<~' ],
    [ qr/[\w)\]}]\s+isa\s+[A-Z\$]/,                         '5.32',     'isa' ],
    [ qr/\bcatch\s*\(\s*\$/,                                '5.34',     'try / catch' ],
    [ qr/\bbuiltin::\w/,                                    '5.36',     'builtin::' ],
);

# #
#   CSF Linter › Perl Versions › Number
#   
#   Turns a version into a num, so that it can be compared
#   
#   @usage      _perl_num( '5.10.1' )       =>  10.001
#               _perl_num( 'v5.36' )        =>  36
#               _perl_num( '5.006002' )     =>  6.002
#   
#   @params     ver             str         Perl ver
#   @return     number          num|undef   Perl ver result (scalar)
#                                               num             Ver num for comparison
#                                               undef           Missing / unsupported ver
# #

sub _perl_num
{
    my ( $ver ) = @_;

    return
        if !defined( $ver );

    $ver =~ s/_//g;
    return $1 + ( defined( $2 ) ? $2 : 0 ) / 1000
        if $ver =~ /\Av?5\.(\d{1,2})(?:\.(\d+))?\z/;

    return $1 + ( defined( $2 ) ? $2 : 0 ) / 1000
        if $ver =~ /\A5\.(\d{3})(\d{3})?\z/;

    return;
}

# #
#   Set oldest perl ver that checked code must support.
#   
#   Use env var CHECKSUBS_PERL if it was specified with a value.
#   Otherwise, use Perl 5.8
#   Stop if ver is an unsupported format.
# #

my $perl_oldest = ( defined( $ENV{CHECKSUBS_PERL} ) and $ENV{CHECKSUBS_PERL} ne '' ) ? $ENV{CHECKSUBS_PERL} : '5.8';
die "CHECKSUBS_PERL: not a Perl version [ $perl_oldest ]; ex: 5.10.1\n"
    if !defined( _perl_num( $perl_oldest ) );

# #
#   CSF Linter › Perl Versions › Too New
#   
#   @params     ver             str         Perl ver something needs
#   @return                     bool        If newer than CHECKSUBS_PERL value
#                                               1               Too new; report it
#                                               0               Can be used
# #

sub _perl_too_new
{
    my ( $ver ) = @_;

    my $num = _perl_num( $ver );
    return ( defined( $num ) and $num > _perl_num( $perl_oldest ) ) ? 1 : 0;
}

# #
#   CSF Linter › Core › Colors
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
#   CSF Linter › Core › Colors › On / Off
#   
#   Colored output is turned off when:
#       -   Env var NO_COLOR set
#       -   Output sent to a file or another cmd. No check when ran
#           by 'prove', since prove always captures output.
#       -   Old Windows terminal that can't show any colors
# #

our @WIN_CONSOLE;       # keep; if removed, perl closes the output

# #
#   CSF Linter › Core › Colors › Windows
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

            my $mode = $console->Mode( );
            next
                if !$mode;

            # #
            #   0x0004 = ENABLE_VIRTUAL_TERMINAL_PROCESSING
            # #

            $console->Mode( $mode | 0x0004 );
            $mode = $console->Mode( );

            return 1
                if $mode and $mode & 0x0004;
        }

        return 0;
    };

    return $enabled ? 1 : 0;
}

if ( ( defined( $ENV{NO_COLOR} ) and $ENV{NO_COLOR} ne '' ) or ( !$ENV{HARNESS_ACTIVE} and !-t STDOUT ) or ( $^O eq 'MSWin32' and !_win_ansi( ) ) )
{
    $C{$_} = '' for keys( %C );
}

# #
#   CSF Linter › Runtime › Module Folder
#   
#   Picks either './src' or '/usr/local/csf/lib'; add it to the front
#   of @INC, so that the checked module loads its CSF modules from
#   anywhere.
# #

my $module_dir;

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
        die "Invalid " . RUNTIME_ENV() . " runtime [ $runtime ]; use source or installed\n";
    }

    $ENV{ +RUNTIME_ENV() } = $runtime;

    if ( $runtime eq "installed" )
    {
        $module_dir = RUNTIME_DIR_INSTALLED;
    }
    else
    {
        # #
        #   Find ./src; first folder that has 'src/ConfigServer' wins:
        #       1.  Folder a user runs the script from (repo root)
        #       2.  Folder the script is in (and then each folder above it)
        #   
        #   Script works from anywhere inside the repo, or outside
        #   of it if ran from repo root.
        # #

        my @dirs    = ( Cwd::getcwd( ) );
        my $dir     = Cwd::abs_path( $FindBin::Bin );

        while ( defined( $dir ) )
        {
            push @dirs, $dir;

            my $up = Cwd::abs_path( "$dir/.." );
            last
                if !defined( $up ) or $up eq $dir;

            $dir    = $up;
        }

        for my $d ( @dirs )
        {
            next
                if !-d "$d/" . RUNTIME_DIR_SOURCE . "/ConfigServer";

            $module_dir = Cwd::abs_path( "$d/" . RUNTIME_DIR_SOURCE );
            last;
        }

        die "Cannot find " . RUNTIME_DIR_SOURCE . "/ConfigServer; run this from the root of the csf git repo, or use " . RUNTIME_ENV() . "=installed\n"
            if !$module_dir;
    }

    die "\"ConfigServer\" module directory does not exist [ $module_dir ]\n"
        if !-d "$module_dir/ConfigServer";

    unshift @INC, $module_dir;

    # #
    #   Source mode:    only testhe modules in ./src
    #   
    #   Most CSF modules have the line at the top:
    #       use lib '/usr/local/csf/lib';
    #   
    #   This makes perl load the installed modules instead. 
    #   This ensures we ignore that line.
    # #

    if ( $runtime eq "source" )
    {
        require lib;
        my $lib_import = \&lib::import;

        no warnings 'redefine';
        *lib::import = sub
        {
            my $class = shift;
            $lib_import->( $class, grep { $_ ne RUNTIME_DIR_INSTALLED } @_ );
        };
    }
}

# #
#   CSF Linter › Network › Allowed Domains
#   
#   Domains that CSF code can contain. Anything else is reported.
#   Subdomains are allowed too.
#   
#   Add a path if only part of a website is allowed:
#       github.com/aetherinox/      ok:     github.com/Aetherinox/csf-firewall
#                                   bad:    github.com/someone-else
# #

my @net_hosts =
(
    # #
    #   CSF
    # #

    'configserver.dev',
    '$config{DOWNLOADSERVER}',
    'github.com/aetherinox/',
    'buymeacoffee.com/aetherinox',

    # #
    #   Downloads and lookups
    # #

    'api.abuseipdb.com/api/v2/',
    'api.cloudflare.com',
    'db-ip.com',
    'download.geonames.org',
    'download.maxmind.com',
    'ipdeny.com',
    'iptoasn.com',
    'www.spamhaus.org/drop/',
    'www.stopforumspam.com/downloads/',
    'www.google.com/recaptcha/',

    # #
    #   Links, fonts and images on web pages
    # #

    'abusix.com',
    'cyberciti.biz',
    'dash.cloudflare.com',
    'docs.cloudlinux.com',
    'en.wikipedia.org',
    'fonts.googleapis.com',
    'fonts.gstatic.com',
    'getbootstrap.com',
    'getharvest.com',
    'github.com/h5bp/html5-boilerplate/',
    'github.com/harvesthq/chosen',
    'github.com/torvalds/linux/',
    'github.com/twbs/bootstrap/',
    'help.directadmin.com',
    'jquery.org',
    'maxcdn.bootstrapcdn.com/bootstrap/',
    'metacpan.org',
    'perldoc.perl.org',
    'php.watch',
    'use.fontawesome.com',
    'web.archive.org/web/20150219013520/http://docs.cloudlinux.com/',
    'web.archive.org/web/20150321082524/https://docs.cloudlinux.com/',
    'web.archive.org/web/20161118235806/http://docs.cloudlinux.com/',
    'web.archive.org/web/20181118223944/http://docs.cloudlinux.com/',
    'www.configserver.com',
    'www.dynamicdrive.com',
    'www.gnu.org/licenses',
    'www.php.net/manual/',
    'www.w3.org/2000/svg',
    'www.w3.org/graphics/svg/',

    # #
    #   Examples shown to users
    # #

    'domain.com',
    'example.com',
    'yourdomain.com',

    # #
    #   ips used in tests
    # #

    '1.1.1.1',
    '8.8.8.8',
    '2001:4860:4860::8888',
    '2606:4700:4700::1111',

    # #
    #   Look like domains, but are not
    # #

    'module.info',
    'window.top',
);

# #
#   CSF Linter › Network › Allowed Calls
#   
#   How many times each file uses something that can contact other
#   servers, or hide code. Num must match exactly.
#   
#   If you add / remove one, check that it is safe, then change the
#   num here.
# #

my %net_calls =
(
    'ConfigServer/AbuseIP.pm' =>
    {
        '$config{HOST}'             => 1,
    },

    'ConfigServer/AbuseIPDB.pm' =>
    {
        'HTTP::Tiny'                => 2,
    },

    'ConfigServer/Aegis.pm' =>
    {
        'require $var'              => 1,
    },

    'ConfigServer/CheckIP.pm' =>
    {
        'pack( "H*" )'              => 2,
    },

    'ConfigServer/CloudFlare.pm' =>
    {
        'LWP'                       => 1,
        'LWP::Protocol::https'      => 3,
        'LWP::UserAgent'            => 8,
        'post'                      => 4,
    },

    'ConfigServer/Config.pm' =>
    {
        'IO::Socket::SSL'           => 1,
    },

    'ConfigServer/DisplayUI.pm' =>
    {
        'LWP'                       => 1,
        'urlget'                    => 1,
    },

    'ConfigServer/GetIPs.pm' =>
    {
        '$config{HOST}'             => 1,
        'Socket6'                   => 1,
        'gethostbyname'             => 1,
    },

    'ConfigServer/License.pm' =>
    {
        'curl'                      => 1,
        'https://$var'              => 1,
        'post'                      => 1,
        'urlget'                    => 1,
    },

    'ConfigServer/LookUpIP.pm' =>
    {
        '$config{HOST}'             => 1,
        'Socket6'                   => 1,
        'gethostbyaddr'             => 2,
        'inet_aton'                 => 1,
        'urlget'                    => 1,
    },

    'ConfigServer/Messenger.pm' =>
    {
        'IO::Socket::INET'          => 2,
        'IO::Socket::INET6'         => 2,
        'IO::Socket::SSL'           => 5,
        'urlget'                    => 1,
    },

    'ConfigServer/Packages.pm' =>
    {
        'require $var'              => 1,
    },

    'ConfigServer/RBLLookup.pm' =>
    {
        '$config{HOST}'             => 2,
    },

    'ConfigServer/Sendmail.pm' =>
    {
        '$config{SENDMAIL}'         => 1,
        'Net::SMTP'                 => 2,
    },

    'ConfigServer/ServerCheck.pm' =>
    {
        'gethostbyname'             => 1,
        'urlget'                    => 1,
    },

    'ConfigServer/URLGet.pm' =>
    {
        '$config{CURL}'             => 3,
        '$config{WGET}'             => 2,
        'HTTP::Request'             => 2,
        'HTTP::Tiny'                => 4,
        'IO::Socket::SSL'           => 1,
        'LWP::UserAgent'            => 3,
        'Net::SSLeay'               => 1,
    },

    'csf.pl' =>
    {
        'IO::Socket::INET'          => 2,
        'curl'                      => 1,
        'urlget'                    => 3,
        'wget'                      => 1,
    },

    'lfd.pl' =>
    {
        'DBI'                       => 2,
        'IO::Socket::INET'          => 3,
        'IO::Socket::SSL'           => 5,
        'LWP'                       => 2,
        'connect'                   => 1,
        'gethostbyaddr'             => 1,
        'gethostbyname'             => 2,
        'inet_aton'                 => 1,
        'urlget'                    => 20,
    },

    'csget.pl' =>
    {
        'curl'                      => 10,
        'wget'                      => 5,
    },

    'Crypt/CBC.pm' =>
    {
        'eval( $var )'              => 1,
        'pack( "H*" )'              => 1,
        'require $var'              => 1,
    },

    'HTTP/Tiny.pm' =>
    {
        'HTTP::Tiny'                => 1,
        'HTTP::Tiny::Handle'        => 2,
        'IO::Socket'                => 1,
        'IO::Socket::INET'          => 2,
        'IO::Socket::IP'            => 3,
        'IO::Socket::SSL'           => 8,
        'Net::SSLeay'               => 2,
        'connect'                   => 3,
        'host'                      => 2,
    },

    'Net/CIDR/Lite.pm' =>
    {
        'pack( "H*" )'              => 1,
    },

    'Net/IP.pm' =>
    {
        'pack( "H*" )'              => 1,
    },

    'csf.c' =>
    {
        'exec'                      => 2,
    },

    'csfajaxtail.js' =>
    {
        'XMLHttpRequest'            => 4,
    },

    'cwp/ajax_csfframe.php' =>
    {
        'exec'                      => 1,
    },

    'cyberpanel/configservercsf/views.py' =>
    {
        'subprocess'                => 1,
    },

    'global.sh' =>
    {
        'eval'                      => 1,
        'perl'                      => 3,
    },

    'messenger/index.php' =>
    {
        'include $file'             => 2,
    },

    'messenger/index.recaptcha.php' =>
    {
        'curl_exec'                 => 1,
        'curl_init'                 => 1,
    },

    'os.pl' =>
    {
        'Net::SMTP'                 => 1,
        'eval( $var )'              => 1,
    },

    'perf.sh' =>
    {
        'perl'                      => 1,
    },

    'version/version.pm' =>
    {
        'eval( $var )'              => 2,
    },

    'version/version/vpp.pm' =>
    {
        'eval( $var )'              => 1,
    },

    'vestacp/frame.php' =>
    {
        'exec'                      => 1,
        'include $file'             => 1,
    },

    'vestacp/index.php' =>
    {
        'include $file'             => 5,
    },

    'webmin/csf/index.cgi' =>
    {
        'do $file'                  => 1,
    },

    '*/jquery.min.js' =>
    {
        'XMLHttpRequest'            => 2,
    },
);

# #
#   CSF Linter › Network › What To Find
#   
#   Each line has 3 parts:
#       name        Name used in %net_calls; undef = use the text found
#       regex       Finds the call
#       in_text     If text in quotes is searched as well
#                       1       Yes
#                       0       No, only code
# #

my $net_modules     = qr/(?:IO::Socket|IO::Async|LWP|WWW|Mojo|AnyEvent|DBI|Socket6|Net::(?!CIDR\b|IP\b)\w+|HTTP::(?!Date\b|Headers\b|Status\b)\w+)(?:::\w+)*/;
my $net_programs    = 'curl|wget|nc|ncat|netcat|telnet|ssh|scp|sftp|rsync|ftp|tftp|socat|dig|host|nslookup|lynx|w3m|aria2c|python3?';

my @net_find =
(
    [ undef,            qr/(?<![\w\$\@%{:>-])(?:(?:Socket|CORE)::)?(socket|connect|gethostbyname|gethostbyaddr|getaddrinfo|getnameinfo|inet_aton)\b(?=\s*(?:\(|\$|[A-Z]))/,     0 ],
    [ undef,            qr/->\s*(urlget|post|connect)\b/,                                                       0 ],
    [ undef,            qr/(?<![\w:])($net_modules)(?=\s*->)/,                                                  1 ],
    [ undef,            qr/\b(?:use|require|new)\s+($net_modules)(?![\w:])/,                                    1 ],
    [ undef,            qr/["']($net_modules)["']/,                                                             1 ],
    [ undef,            qr/(?:\/s?bin\/|["'`]|[;|&]\s*)($net_programs)(?=["'`\s])/,                             1 ],
    [ undef,            qr/(\$config\{(?:CURL|WGET|HOST|SENDMAIL)\})(?="?\s*,|\s+(?!and\b|or\b)[-\w\$])/,       1 ],
    [ undef,            qr/(\/dev\/(?:tcp|udp))\b/,                                                             1 ],
    [ 'https://$var',   qr/(?:https?|ftp):\/\/(?:["']\s*\.|\$(?!config\{DOWNLOADSERVER\}))/i,                   1 ],
    [ 'decode_base64',  qr/\b(?:decode_base64|from_base64|b64decode)\b|\bpack\s*\(?\s*["']u/,                   1 ],
    [ 'pack( "H*" )',   qr/(?<!un)pack\s*\(?\s*["'][Hh]/,                                                       1 ],
    [ 'eval( $var )',   qr/\beval\s*\(?\s*(?:\$|"[^"]*(?<!\\)[\$\@])/,                                          1 ],
    [ 'require $var',   qr/\brequire\s*\(?\s*\$/,                                                               1 ],
    [ 'do $file',       qr/(?<![\w"'{=>-])do\s*\(?\s*["'\$\/]/,                                                 1 ],
);

# #
#   CSF Linter › Network › Other Languages
#   
#   Same as above, for files that aren't perl. Works with any lang,
#   searches also shell, php, js, etc.
#   
#   Each line has 3 parts:
#       files       File types to search
#       name        Name used in %net_calls; undef = use the text found
#       regex       Finds the call
# #

my @net_find_other =
(
    [ qr/^(?:sh|php|py|html)$/,                 undef,              qr/(?:^|[\s;|&(){}`"'\/=])($net_programs|perl|openssl|base64|xxd|mailx?|sendmail)(?=\s+[-\w"'\$\/<|])/ ],
    [ qr/^sh$/,                                 'eval',             qr/(?:^|[\s;|&(){}`])eval\s/ ],
    [ qr/./,                                    undef,              qr/(\/dev\/(?:tcp|udp))\b/ ],
    [ qr/^php$/,                                undef,              qr/(?<![\w>:\$])(curl_(?:multi_)?(?:init|exec)|file_get_contents|fsockopen|pfsockopen|stream_socket_\w+|stream_context_create|socket_\w+|gethostbyname|dns_get_record|get_headers|copy|mail|exec|shell_exec|system|passthru|proc_open|popen|base64_decode|gzinflate|gzuncompress|str_rot13|convert_uudecode|hex2bin|eval|assert|create_function|call_user_func(?:_array)?)\s*\(/i ],
    [ qr/^php$/,                                'include $file',    qr/\b(?:include|require)(?:_once)?\s*\(?\s*\$/i ],
    [ qr/^(?:js|php|html|raw|tpl|tmpl|svg)$/,   undef,              qr/(?<![\w\$])(XMLHttpRequest|WebSocket|EventSource|RTCPeerConnection|sendBeacon|importScripts)\b/ ],
    [ qr/^(?:js|php|html|raw|tpl|tmpl|svg)$/,   undef,              qr/(?<![\w\$.])(fetch|atob|eval|unescape)\s*\(/ ],
    [ qr/^(?:js|php|html|raw|tpl|tmpl|svg)$/,   'new Function',     qr/\bnew\s+Function\b/ ],
    [ qr/^(?:js|php|html|raw|tpl|tmpl|svg)$/,   undef,              qr/(?:\$|jQuery)\s*\.\s*(ajax|get|post|getJSON|getScript)\s*\(/ ],
    [ qr/^py$/,                                 undef,              qr/\b(requests|urllib\w*|httplib|http\.client|aiohttp|socket|ftplib|smtplib|paramiko|subprocess|os\.system|os\.popen|base64|__import__|exec|eval|compile)\b/ ],
);

# #
#   Text files that are never ran, or lists that are diff on every
#   server
# #

my $net_skip = qr/\.(?:txt|text|map|log|md|rbls|\w*allow|\w*ignore)\z|(?:\A|\/)LICENSE[^\/]*\z/i;

# #
#   CSF Linter › Network › Is Allowed
#   
#   If a domain or ip is in @net_hosts
#   
#   @params     url             str         Domain or ip, with / without a path
#   @return                     bool        If it's allowed
#                                               1           Allowed
#                                               0           Not allowed; report it
# #

sub _net_allowed
{
    my ( $url ) = @_;

    my ( $host, $path ) = $url =~ m{\A([^/?#]*)(.*)\z}s;

    # #
    #   Local / private / example ips; can't be reached from outside
    # #

    return 1
        if $host =~ /\A(?:0|10|127|22[4-9]|2[3-5]\d)(?:\.\d{1,3}){3}\z/
        or $host =~ /\A(?:169\.254|192\.168|172\.(?:1[6-9]|2\d|3[01])|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7]))(?:\.\d{1,3}){2}\z/
        or $host =~ /\A(?:192\.0\.[02]|192\.88\.99|198\.51\.100|203\.0\.113)\.\d{1,3}\z/
        or $host =~ /\A2001:0?db8:/i;

    for my $allowed ( @net_hosts )
    {
        my ( $allowed_host, $allowed_path ) = $allowed =~ m{\A([^/]*)(.*)\z}s;
        if ( $allowed_path ne '' )
        {
            return 1
                if lc( $host ) eq $allowed_host and index( lc( $path ), $allowed_path ) == 0 and $path !~ /\.\./;

            next;
        }

        return 1
            if ".$host" =~ /\.\Q$allowed_host\E\z/i;
    }

    return 0;
}

# #
#   CSF Linter › Network › Check
#   
#   Finds domains, ips, network calls; see NETWORK at the top.
#   Only reads files, never runs them.
#   
#   @params     file            str         Full path of the file
#   @return     found           array       What was found; each one is a list
#                                               0           Line num
#                                               1           Text that was found
#                                               2           What to do
# #

sub _net_check
{
    my ( $file ) = @_;

    my @found;

    # #
    #   Domains w/o https:// in front are only found if they end with one of
    #   these. Without a list 'csf.conf' would look like a domain.
    # #

    my $tlds = 'com|net|org|io|dev|info|biz|xyz|top|ru|su|cn|site|online|club|app|cloud|me|cc|tv|tk|ml|ga|cf|gq|pw|ws|co|uk|de|fr|nl|eu|us|ca|br|jp|kr|it|es|se|no|ch|at|be|cz|ro|ua|ir|tr|vn|link|live|shop|store|space|fun|icu|onion|to|ly|gg|ai|pro|tech|host|website|page|one';

    open( my $net_fh, '<', $file ) or die "$file: $!\n";
    my @net_lines = <$net_fh>;
    close( $net_fh );

    # #
    #   Name used in %net_calls, path inside of ./src
    #       ConfigServer/Logger.pm, csf.pl, messenger/index.php
    # #

    ( my $file_name     = $file ) =~ s{\\}{/}g;
    ( my $src_folder    = $module_dir ) =~ s{\\}{/}g;

    $file_name          =~ s{\A\Q$src_folder\E/}{} or $file_name =~ s{\A.*/}{};

    my ( $file_type )   = $file_name =~ /\.(\w+)\z/;
    $file_type          = defined( $file_type ) ? lc( $file_type ) : '';
    my $is_perl         = $file_type =~ /\A(?:pm|pl|cgi|t)\z/ ? 1 : 0;

    # #
    #   Any other type is searched for calls in all languages
    # #

    my $is_known        = $file_type =~ /\A(?:sh|php|js|html|raw|tpl|tmpl|svg|py|css|conf|ini|xml|service|logrotate)\z/ ? 1 : 0;

    my ( %calls_found, %name_found );
    my $in_pod_n        = 0;

    for my $i ( 0 .. $#net_lines )
    {
        my $line        = $net_lines[ $i ];
        my $linenum     = $i + 1;

        if ( $is_perl and ( $in_pod_n or $line =~ /^=[a-z]/ ) )
        {
            $in_pod_n   = $line =~ /^=cut/ ? 0 : 1;
            next;
        }

        # #
        #   Skip comments but not CSS
        #       #menu { background: url( ... ) }
        # #

        next
            if $file_type !~ /\A(?:css|js|html|svg|raw)\z/ and $line =~ /^\s*#(?![\w-]+[^{]*\{)/;

        next
            if $file_type =~ /\A(?:js|php)\z/ and $line =~ /^\s*\/\//;

        # #
        #   Domains and ips; each one is reported once per line
        # #

        ( my $text = $line ) =~ s{\\/}{/}g;
        my %hosts;

        while ( $text =~ m{(?:https?|ftps?|sftp|wss?|tcp|udp|ssh)://([^\s"'<>`)\\]+)}ig )
        {
            my $url = $1;
            $url =~ s{\A[^/?#]*\@}{};           # https://name@domain.dev
            $url =~ s{\A\*\.}{};                # https://*.domain.dev
            $url =~ s{\A([^\{\}]*)\}.*}{$1};    # ${blue}https://domain.dev${end}
            $url =~ s{\A([^/?#:\[]+):\d+}{$1};  # https://domain.dev:8080
            $url =~ s{[;,.]+\z}{};

            next
                if $url !~ /\A(?:\w|\$config\{DOWNLOADSERVER\}|\[[0-9A-Fa-f:]+\])/;

            my ( $host ) = $url =~ m{\A([^/?#]*)};
            $hosts{$host} = $url
                if !defined( $hosts{$host} ) or !_net_allowed( $url );
        }

        # #
        #   js and css have names that look like domains
        #       Eg:     e.top
        #               td.intro
        #   
        #   Only count if they are in quotes
        # #

        my $only_quoted = $file_type =~ /\A(?:js|css|svg)\z/ ? 1 : 0;

        while ( $text =~ /(?<![\w.\$-])((?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+(?:$tlds))(?![\w(-]|\.\w)/ig )
        {
            my $host = $1;
            next
                if $only_quoted and substr( $text, 0, $-[ 1 ] ) !~ /["'`](?:\/\/)?\z/;

            $hosts{$host} = $host
                if !defined( $hosts{$host} );
        }

        while ( $text =~ /(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})(?![\w.])/g )
        {
            my $ip      = $1;
            my @parts   = split( /\./, $ip );

            next
                if grep { $_ > 255 } @parts or ( $only_quoted and substr( $text, 0, $-[ 1 ] ) !~ /["'`]\z/ );

            $hosts{$ip} = $ip
                if !defined( $hosts{$ip} );
        }

        while ( $text =~ /["'\[]([23][0-9a-f]{3}(?::[0-9a-f]{0,4}){2,7})["'\]]/ig )
        {
            $hosts{$1} = $1
                if !defined( $hosts{$1} ) and !defined( $hosts{"[$1]"} );
        }

        for my $host ( sort keys %hosts )
        {
            my $shown = length( $hosts{$host} ) > 60 ? substr( $hosts{$host}, 0, 57 ) . '...' : $hosts{$host};
            push( @found, [ $linenum, $shown, "not an allowed domain or IP; if it's needed, add it to \@net_hosts" ] )
                if !_net_allowed( $hosts{$host} );
        }

        # #
        #   Other languages
        # #

        if ( !$is_perl )
        {
            for my $find ( @net_find_other )
            {
                my ( $files_type, $name, $regex ) = @{$find};
                next
                    if $is_known and $file_type !~ $files_type;

                while ( $line =~ /$regex/g )
                {
                    my $call = defined( $name ) ? $name : $1;
                    push( @{ $calls_found{$call} }, $linenum );
                }
            }

            next;
        }

        # #
        #   Perl; hide text in quotes, but keep len
        # #

        ( my $code_only = $line )   =~ s/("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')/"\x01" x length( $1 )/ge;
        $code_only                  =~ s/(?:^|\s)#.*//s;
        my $with_text               = substr( $line, 0, length( $code_only ) );

        for my $find ( @net_find )
        {
            my ( $name, $regex, $in_text ) = @{$find};
            my $searched = $in_text ? $with_text : $code_only;

            while ( $searched =~ /$regex/g )
            {
                my $call = defined( $name ) ? $name : $1;
                push( @{ $calls_found{$call} }, $linenum );
            }
        }
    }

    # #
    #   '*/jquery.min.js' in %net_calls is for the file in any folder
    # #

    ( my $file_any      = $file_name ) =~ s{\A.*/}{*/};
    my $allowed_set     = $net_calls{$file_name} || $net_calls{$file_any};
    my %allowed         = $allowed_set ? %{$allowed_set} : ( );
    $name_found{$_}     = 1
        for keys %calls_found, keys %allowed;

    for my $call ( sort keys %name_found )
    {
        my @on_lines    = $calls_found{$call} ? @{ $calls_found{$call} } : ( );
        my $allowed_i   = $allowed{$call} ? $allowed{$call} : 0;

        next
            if @on_lines == $allowed_i;

        if ( !$allowed_i )
        {
            push( @found, [ $_, $call, "can contact a server or hide code; if it's needed, add it to %net_calls" ] )
                for @on_lines;

            next;
        }

        push( @found, [ @on_lines ? $on_lines[ -1 ] : 1, $call, scalar( @on_lines ) . " found, $allowed_i allowed"
            . ( @on_lines ? " ( lines " . join( ', ', @on_lines ) . " )" : '' )
            . "; check them, then change the number in %net_calls" ] );
    }

    return @found;
}

# #
#   CSF Linter › Network › Other Files
#   
#   Finds the rest of the files that come with csf, (eg: install.sh),
#   php, js, csf.conf. New files are auto checked.
#   
#   @params     files           array       Files that are checked already
#   @return     files_other     array       Full path of each other file
# #

sub _net_other_files
{
    my ( @files ) = @_;

    my %is_checked = map { $_ => 1 } @files;
    my @files_other;

    File::Find::find(
    {
        no_chdir    => 1,
        wanted      => sub
        {
            my $path = $File::Find::name;
            return
                if !-f $path or $path =~ $net_skip or -z $path or -B $path;

            push( @files_other, $path )
                if !$is_checked{ Cwd::abs_path( $path ) };
        },
    }, $module_dir );

    return sort( @files_other );
}

# #
#   CSF Linter › Runtime › Find Files
#   
#   Turn each arg into one or more .pm file paths
#   
#   Not specifying any args means that every module is in:
#       <lib>/ConfigServer.
#
#   @params     arg             str         Name, file or folder
#   @return     files           array       Full .pm paths
# #

sub find_files
{
    my ( $arg ) = @_;

    # #
    #   All the places where the file/folder could be (with or w/o .pm
    #   on the end):
    #       Logger  =>  Logger, Logger.pm, src/Logger, src/Logger.pm, ...
    # #

    my @paths_search = map { ( $_, ( /\.pm\z/ ? ( ) : "$_.pm" ) ) } ( $arg, "$module_dir/$arg", "$module_dir/ConfigServer/$arg" );

    # #
    #   File has priority over folders
    #   
    #   In case insensitive os (win), 'Messenger' also matches the
    #   folder 'src/messenger', which would hide the pkg:
    #       ConfigServer/Messenger.pm
    # #

    for my $path ( @paths_search )
    {
        return ( Cwd::abs_path( $path ) )
            if -f $path;
    }

    for my $path ( @paths_search )
    {
        next
            if !-d $path;

        opendir( my $dh, $path )
            or die "Cannot open folder [ $path ]: $!\n";

        my @files_pm = sort map
        {
            Cwd::abs_path( "$path/$_" )
        } grep { /\.pm\z/ && -f "$path/$_" } readdir( $dh );
    
        closedir( $dh );

        return @files_pm
            if @files_pm;
    }

    die "Cannot find [ $arg ] as given, in $module_dir, or in $module_dir/ConfigServer\n";
}

# #
#   CSF Linter › Runtime › Fail On
#   
#   Checks that could make the script exit with code 1.
#       See CHECKSUBS_FAIL env var
#   
#   Stop on unknown name, ensures typos (which I'm famous for), can't
#   turn the check off.
# #

my @fail_names  = qw( MISSING FQN USE ISA EXPORT AMPCALL COMPAT PARENS QUOTES OPEN SHELL NETWORK DUPE STRICT );
my %fail_on     = map { $_ => 1 } @fail_names;
my $is_filter   = 0;

if ( defined( $ENV{CHECKSUBS_FAIL} ) and $ENV{CHECKSUBS_FAIL} =~ /\S/ )
{
    my @fail_env = grep { $_ ne '' } split( /[\s,]+/, uc( $ENV{CHECKSUBS_FAIL} ) );
    for my $name ( @fail_env )
    {
        die "CHECKSUBS_FAIL: unknown check [ $name ]; use: @fail_names\n"
            if !$fail_on{$name};
    }

    %fail_on    = map { $_ => 1 } @fail_env;
    $is_filter  = 1;
}

# #
#   CSF Linter › Runtime › Hide Passed Files
#   
#   With CHECKSUBS_FAIL and several files, only show files that have
#   an error. Text for each file is kept here until the first error.
#   
#   $is_quiet       1       files that pass are hidden
#                   0       all files are shown
#   $held_text              text not shown yet
# #

my $is_quiet    = $is_filter && $ENV{ +RUNTIME_CHILD_ENV() } ? 1 : 0;
my $held_text   = $is_quiet ? "\n" . ( '-' x 80 ) . "\n" : '';

my @args        = @ARGV ? @ARGV : ( "ConfigServer" );
my @files       = map { find_files( $_ ) } @args;

die "No .pm files found in [ @args ]\n"
    if !@files;

# #
#   CSF Linter › Runtime › Network First
#   
#   Linter has to load each file, which runs some of the code. Check
#   for network calls before that, so that bad / nefarious code
#   never gets ran.
# #

if ( !$ENV{ +RUNTIME_CHILD_ENV() } )
{
    my @files_net = $fail_on{NETWORK} ? @files : ( );
    push( @files_net, _net_other_files( @files ) )
        if $fail_on{NETWORK} and @files > 1 and $ENV{ +RUNTIME_ENV() } eq "source";

    my $has_network = 0;
    for my $path ( @files_net )
    {
        my @found = _net_check( $path );
        next
            if !@found;

        print "\nChecking:    $path\n\n";
        printf( "%sNETWORK %s %sline %-5d%s %s%s%s %s=>%s %s\n", $C{redm}, $C{end}, $C{greyd}, $_->[ 0 ], $C{end}, $C{white}, $_->[ 1 ], $C{end}, $C{greym}, $C{end}, $_->[ 2 ] )
            for @found;

        $has_network = 1;
    }

    print "\nNetwork:     " . scalar( @files_net ) . " files checked\n"
        if @files_net > 1;

    if ( $has_network and $fail_on{NETWORK} )
    {
        print "\nStopped. None of the files were loaded, so this code did not run.\n";

        $is_finished = 1;
        exit( 1 );
    }
}

# #
#   CSF Linter › Runtime › Several Files
#   
#   When checking multiple modules, start separate perl proc for
#   each one.
#   
#   Prevent code loaded by one module from making a missing func/sub
#   in another module appear like it exists
# #

if ( @files > 1 and !$ENV{ +RUNTIME_CHILD_ENV() } )
{
    local $ENV{ +RUNTIME_CHILD_ENV() } = 1;

    my @files_failed;
    for my $file ( @files )
    {
        print "\n", '-' x 80, "\n"
            if !$is_filter;

        my $exit_status = system( $^X, "$FindBin::Bin/$FindBin::Script", $file );
        push @files_failed, $file
            if $exit_status != 0;
    }

    printf "\n%d of %d modules passed\n", @files - @files_failed, scalar( @files );
    print "Failed:\n" . join( '', map { "    $_\n" } @files_failed )
        if @files_failed;

    $is_finished = 1;
    exit( @files_failed ? 1 : 0 );
}

# #
#   Linter can't check itself. Loads the file its checking. It would
#   mix up its own subs with the ones in the file
# #

my $file = $files[ 0 ];
die "Can't check [ $FindBin::Script ]; the linter can't run on itself. Pick another file, for example:\n"
    . "    perl $FindBin::Script ConfigServer\n"
    if $file eq Cwd::abs_path( "$FindBin::Bin/$FindBin::Script" );

_show( "Runtime:    $ENV{ +RUNTIME_ENV() } [ $module_dir ]\n" );
_show( "Checking:   $file\n\n" );

# #
#   CSF Linter › Runtime › Safe loadconfig
#   
#   Allow linter to run on devices without csf installed.
#   
#   CSF modules need / read csf.conf when it loads, and stops with
#   an error if the file is missing.
#   
#   Create / use an empty config instead. If csf.conf can be read,
#   nothing changes.
# #

my $config_err;

{
    # #
    #   Skip when checking Config.pm; it must be checked unchanged
    # #

    my $config_pm = Cwd::abs_path( "$module_dir/ConfigServer/Config.pm" );
    if ( defined( $config_pm ) and $config_pm ne $file )
    {
        local $SIG{__WARN__} = sub { };

        if ( eval { require ConfigServer::Config; 1 } and defined( &ConfigServer::Config::loadconfig ) )
        {
            my $real = \&ConfigServer::Config::loadconfig;

            no warnings 'redefine';
            *ConfigServer::Config::loadconfig = sub
            {
                my @args    = @_;
                my $self    = eval
                {
                    local $SIG{__WARN__} = sub { };
                    $real->( @args );
                };

                return $self
                    if $self;

                if ( !defined( $config_err ) )
                {
                    ( $config_err = $@ || 'unknown error' ) =~ s/\s+\z//;
                }

                return bless { }, ( ref( $args[ 0 ] ) || $args[ 0 ] || 'ConfigServer::Config' );
            };
        }
    }
}

# #
#   CSF Linter › Runtime › Safe require
#   
#   Allow linter to load modules that need files from a real CSF
#   server.
#   
#   Ex:     Sanity.pm stops with err if 'sanity.txt' missing,
#           and so does every module that loads Sanity.pm.
#   
#   Save err to show later, allow linter to continue.
#   
#   It will still stop if a module is missing, or has a syntax err.
# #

my ( @dep_notes, %dep_seen );

{
    no warnings 'once';

    *CORE::GLOBAL::require = sub
    {
        my ( $name ) = @_;

        # #
        #   Load the file as part of the module that asked for it.
        #   Without this, subs from files with no 'package' line 
        #   such as regex.custom.pm, would end up in the linter.
        # #

        my $pkg = caller;
        my $ret;
        my $ok;

        if ( $name =~ m{\A/} and $pkg =~ /\A\w+(?:::\w+)*\z/ )
        {
            $ok = eval "package $pkg; \$ret = CORE::require( \$name ); 1;";
        }
        else
        {
            $ok = eval
            {
                $ret = CORE::require( $name );
                1;
            };
        }

        return $ret
            if $ok;

        my $err = $@;

        die $err
            if ref( $name )
            or $name !~ /\.p[ml]\z/
            or $err =~ /\ACan't locate |compilation errors|compilation aborted|Attempt to reload/i;

        my $path;
        if ( -f $name and $name =~ m{\A(?:/|[A-Za-z]:[\\/])} )
        {
            $path = $name;
        }
        else
        {
            for my $dir ( grep { !ref } @INC )
            {
                next
                    if !-f "$dir/$name";

                $path = "$dir/$name";
                last;
            }
        }

        die $err
            if !defined( $path );

        delete $INC{$name};                                         # perl leaves readonly undef
        $INC{$name} = $path;

        ( my $short = $err ) =~ s/\s*Compilation failed in require.*//s;
        push @dep_notes, [ $name, $short ]
            if !$dep_seen{$name}++;

        return 1;
    };
}

# #
#   Load module itself so its own 'use' or 'require' lines can run
# #

my $is_script = $file !~ /\.pm\z/i;

{
    local $SIG{__WARN__} = sub { };
    my $ok;

    if ( $is_script )
    {
        # #
        #   Load scripts like csf.pl, lfd.pl, without running them.
        #   
        #   Without this, scripts w/o the guard below would start
        #   doing real things on a server, as root:
        #       "return 1 if caller;"
        #   
        #   "use" lines and BEGIN blocks still run.
        #   END/INIT blocks are renamed so they also never run
        # #

        open( my $sfh, '<', $file ) or die "$file: $!\n";
        my $src = do { local $/; <$sfh> };
        close( $sfh );

        $src =~ s/^__(?:END|DATA)__\b.*//ms;
        $src =~ s/^(\s*)(END|INIT)(\s*\{)/${1}sub CHECKSUBS_$2$3/mg;

        ( my $shown = $file ) =~ tr{\\}{/};

        $ok = eval "no strict; no warnings;\npackage main;\nsub CHECKSUBS_SCRIPT_BODY {\n#line 1 \"$shown\"\n$src\n;}\n1;\n";

        # #
        #   Body never runs; these would be compile errs
        # #

        die "Could not compile $file:\n$@"
            if !$ok;
    }
    else
    {
        $ok = eval
        {
            require $file;
            1;
        };
    }

    # #
    #   Broken code; stop
    #   Anything else lika missing 'csf.conf': show warning, continue
    # #

    if ( !$ok )
    {
        my $err = $@;

        die "Could not compile $file:\n$err"
            if $err =~ /compilation errors|compilation aborted/i
            or $err =~ /^(?:syntax error|Global symbol |Missing right |Unmatched right |Unrecognized character |Can't find string terminator |Can't modify |Can't redeclare |Not enough arguments |Too many arguments |Illegal declaration |Search pattern not |Substitution (?:pattern|replacement) not |Transliteration (?:pattern|replacement) not |Bareword "[^"]*" not allowed )/m;

        ( my $short = $err ) =~ s/\s*Compilation failed in require.*//s;
        _show( "$C{orangem}WARNING$C{end}  module compiled, but its top-level code died; continuing\n" );
        _show( "         $C{greym}$short$C{end}\n\n" );
    }

    if ( defined( $config_err ) )
    {
        ( my $short = $config_err ) =~ s/\s+at \S+ line \d+\.?\z//;
        _show( "$C{orangem}NOTE$C{end}     loadconfig( ) failed, so modules got an empty config to let them load\n" );
        _show( "         $C{greym}$short$C{end}\n\n" );
    }

    for my $note ( @dep_notes )
    {
        my ( $name, $short ) = @$note;
        _show( "$C{orangem}NOTE$C{end}     dependency $name compiled, but its top-level code died; its subs are still checked\n" );
        _show( "         $C{greym}$short$C{end}\n\n" );
    }
}

open( my $fh, '<', $file ) or die "$file: $!\n";
my @lines = <$fh>;
close( $fh );

# #
#   Skip everything after '__END__' or '__DATA__'; Perl doesn't run it.
#   
#   Lines emptied, not deleted, line num should stay correct
# #

for my $i ( 0 .. $#lines )
{
    next
        if $lines[ $i ] !~ /^__(?:END|DATA)__\b/;

    $lines[ $_ ] = "\n" for $i .. $#lines;
    last;
}

# #
#   Ignore text in heredocs (html/js), so it doesn't accidentally
#   get confused with perl code.
#   
#   Replace with blank lines to keep the correct num of lines in
#   test results.
# #

{
    my $i = 0;

    while ( $i <= $#lines )
    {
        my $l = $lines[ $i ];
        $i++;

        next
            if $l =~ /^\s*#/;

        # #
        #   Find blocks (heredocs) starting on this line:
        #       print <<EOF;
        #           blah
        #       EOF
        #   
        #   One line can start numerous:
        #       print <<A, <<B;
        #   
        #   Not a text block:
        #       1 << BITS
        # #

        my @tags;
        while ( $l =~ /(?<!<)<<(~?)(?:\s*"([^"]+)"|\s*'([^']+)'|([A-Za-z_]\w*))/g )
        {
            my ( $indent, $tag )    = ( $1, defined( $2 ) ? $2 : defined( $3 ) ? $3 : $4 );
            my $before              = substr( $l, 0, $-[ 0 ] );

            next
                if $before =~ /[\w)\]}]\s*\z/ and $before !~ /\b(?:print|return|and|or|not|if|unless|push|die|warn)\s*\z/ and $before !~ /\bprint\s+(?:\{[^}]*\}|\$?\w+)\s*\z/;

            push( @tags, [ $tag, $indent ] );
        }

        # #
        #   Empty each text block; ensures text not checked as code.
        #   
        #   If the end / EOF can't be found, it's not a text block,
        #   leave the lines alone.
        # #

        for my $case ( @tags )
        {
            my ( $tag, $indent )    = @{$case};
            my $end_re              = $indent ? qr/^\s*\Q$tag\E\r?$/ : qr/^\Q$tag\E\r?$/;
            my $end;

            for my $j ( $i .. $#lines )
            {
                next
                    if $lines[ $j ] !~ $end_re;

                $end = $j;
                last;
            }

            last
                if !defined( $end );

            $lines[ $_ ]    = "\n" for $i .. $end;
            $i              = $end + 1;
        }
    }
}

# #
#   CSF Linter › Code Only
#   
#   Return line with only code remaining. Without this, text like
#   'run name()' would look like a call to name().
#   
#   @usage      _code_only( 'logfile( "run name( )" );  # note' )
#                   =>  logfile(  );
#   
#   @params     line            str             Line from file
#   @return     code            str             Same line, only code
# #

sub _code_only
{
    my ( $code ) = @_;

    # #
    #   Quoted text
    #       regex101    CSF Linter - Remove Single and Double Quoted Strings
    #                   https://regex101.com/r/FEXdcw/
    #                   "(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'
    #   
    #       before:     logfile( "run name( )" );
    #       after:      logfile(  );
    # #

    $code =~ s/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'//g;

    # #
    #   q( ), qq( ), qw( ), qr( )
    #       regex101    CSF Linter - Remove perl q, qq, qw, qr Exp
    #                   https://regex101.com/r/Wmukr9/
    #                   \bq[qwr]?\s*(?:\((?:\\.|[^()\\]|\((?:\\.|[^()\\])*\))*\)|\{(?:\\.|[^{}\\]|\{(?:\\.|[^{}\\])*\})*\}|\[(?:\\.|[^\[\]\\]|\[(?:\\.|[^\[\]\\])*\])*\]|\/(?:\\.|[^\/\\])*\/)
    #   
    #       before:     my @list = qw( open close );
    #       after:      my @list = ;
    # #

    $code =~ s{\bq[qwr]?\s*(?:\((?:\\.|[^()\\]|\((?:\\.|[^()\\])*\))*\)|\{(?:\\.|[^{}\\]|\{(?:\\.|[^{}\\])*\})*\}|\[(?:\\.|[^\[\]\\]|\[(?:\\.|[^\[\]\\])*\])*\]|/(?:\\.|[^/\\])*/)}{}g;

    # #
    #   Replace text in var
    #       regex101    CSF Linter - Remove s, tr, and y After =~ or !~
    #                   https://regex101.com/r/ePauWh/
    #                   [=!]~\s*(?:s|tr|y)\s*\/(?:\\.|[^\/\\])*\/(?:\\.|[^\/\\])*\/
    #   
    #       before:     $line =~ s/open( )/close( )/;
    #       after:      $line ;
    # #

    $code =~ s{[=!]~\s*(?:s|tr|y)\s*/(?:\\.|[^/\\])*/(?:\\.|[^/\\])*/}{}g;

    # #
    #   Search in a var
    #       regex101    CSF Linter - Remove Regex Matches After =~ or !~
    #                   https://regex101.com/r/ahkEoS/
    #                   [=!]~\s*(?:m|qr)?\s*\/(?:\\.|[^\/\\])*\/
    #   
    #       before:     if ( $line =~ /open( )/ )
    #       after:      if ( $line  )
    # #

    $code =~ s{[=!]~\s*(?:m|qr)?\s*/(?:\\.|[^/\\])*/}{}g;

    # #
    #   Replace text, no var
    #       regex101    CSF Linter - Remove Standalone s, tr, and y Expressions
    #                   https://regex101.com/r/JxfEGz/
    #                   (^|[;\{(,]|\b(?:and|or|not|if|unless|while|until|for|foreach|map|grep)\b)(\s*)(?:s|tr|y)\s*\/(?:\\.|[^\/\\])*\/(?:\\.|[^\/\\])*\/[a-z]*
    #   
    #       before:     s/open( )/close( )/ for @list;
    #       after:      for @list;
    # #

    $code =~ s~(^|[;\{(,]|\b(?:and|or|not|if|unless|while|until|for|foreach|map|grep)\b)(\s*)(?:s|tr|y)\s*/(?:\\.|[^/\\])*/(?:\\.|[^/\\])*/[a-z]*~$1$2~g;

    # #
    #   Empty regex in split
    #       regex101    CSF Linter - Remove the Empty Regex in split()
    #                   https://regex101.com/r/6xB2NK/
    #                   \bsplit(\s*\(?\s*)\/\/[a-z]*
    #   
    #       before:     split( //, $line );
    #       after:      split( , $line );
    # #

    $code =~ s~\bsplit(\s*\(?\s*)//[a-z]*~split$1~g;

    # #
    #   Search, no var
    #       regex101    CSF Linter - Remove Standalone /pattern/ Matches
    #                   https://regex101.com/r/qUylVT/
    #                   (^|[(!,;\{]|&&|\|\||\b(?:if|unless|and|or|not|grep|split|return))(\s*)\/(?:\\.|[^\/\\])+\/[a-z]*
    #   
    #       before:     if ( /open( )/ )
    #       after:      if (  )
    # #

    $code =~ s{(^|[(!,;\{]|&&|\|\||\b(?:if|unless|and|or|not|grep|split|return))(\s*)/(?:\\.|[^/\\])+/[a-z]*}{$1$2}g;

    # #
    #   Comment at end
    #       regex101    CSF Linter - Remove Full-Line and Trailing Comments
    #                   https://regex101.com/r/h7nigV/
    #                   (?:^|\s)#.*$
    #   
    #       before:     close( $fh );    # then open( )
    #       after:      close( $fh );
    # #

    $code =~ s/(?:^|\s)#.*$//s;

    # #
    #   Module names
    #       regex101    CSF Linter - Remove Module and Package Keywords and Names
    #                   https://regex101.com/r/UyOggf
    #                   (?<!->)\b(?:use|no|require|package|import)\s+[A-Za-z_][\w:]*
    #   
    #       before:     require ConfigServer::Logger;
    #       after:      ;
    # #

    $code =~ s/(?<!->)\b(?:use|no|require|package|import)\s+[A-Za-z_][\w:]*//g;

    return $code;
}

# #
#   CSF Linter › Multiline Text
#   
#   Empty any text that continues onto the next line, so it's not
#   checked as code.
# #

{
    my $in_pod  = 0;
    my $i       = 0;

    while ( $i <= $#lines )
    {
        my $l = $lines[ $i ];

        if ( $in_pod or $l =~ /^=[a-z]/ )
        {
            $in_pod = $l =~ /^=cut/ ? 0 : 1;
            $i++;

            next;
        }

        if ( $l =~ /^\s*#/ )
        {
            $i++;

            next;
        }

        # #
        #   regex101    CSF Linter - Find Start of Multiline Text
        #               https://regex101.com/r/3B0Rj6
        #               (?:^|[=(,.{\[]|=>|\b(?:return|print|eval|die|warn|croak|carp|confess|and|or|x)\b)\s*(['"])[^'"\n]*$
        # #

        my $code = _code_only( $l );
        if ( $code =~ /(?:^|[=(,.{\[]|=>|\b(?:return|print|eval|die|warn|croak|carp|confess|and|or|x)\b)\s*(['"])(?:[^'"]|(?<=[A-Za-z])'(?=[A-Za-z]))*\z/ )
        {
            my ( $q, $start )   = ( $1, $-[ 1 ] );
            my $close_re        = $q eq '"' ? qr/^(?:\\.|[^\\"])*"/ : qr/^(?:\\.|[^\\'])*'/;
            my $last            = $i + 300 < $#lines ? $i + 300 : $#lines;

            my $close;
            for my $j ( $i + 1 .. $last )
            {
                next
                    if $lines[ $j ] !~ $close_re;

                $close = $j;

                last;
            }

            if ( defined( $close ) )
            {
                $lines[ $i ]        = substr( $code, 0, $start ) . "\n";
                $lines[ $_ ]        = "\n" for $i + 1 .. $close - 1;
                $lines[ $close ]    =~ s/$close_re//;

                $i = $close;        # rest of closing line might have code

                next;
            }
        }

        $i++;
    }
}

# #
#   Remember which pkgs are loaded, and which calls were already
#   checked. Track num of passed/missed/skipped/imported calls
# #

my ( %loaded, %checked, %skip_seen );
my ( $missing_i, $skipped_i, $ok_i, $imported_i, $unused_i ) = ( 0, 0, 0, 0, 0 );
my %rule_i = map { $_ => 0 } qw( USE ISA EXPORT AMPCALL COMPAT PARENS QUOTES OPEN SHELL NETWORK DUPE STRICT );

# #
#   CSF Linter › Parens
#   
#   Perls own subs that must be called with ():
#       bad:    close $fh;
#       ok:     close( $fh );
#   
#   To check other subs, add name to the list below.
#   
#   The following are ok without (), don't need to add them:
#       print printf return die warn exit push shift pop delete keys
#       values each map grep sort reverse eval local undef require
# #

my %parens_func = map { $_ => 1 } qw(
    open        close       sysopen     sysread     syswrite    binmode
    flock       seek        truncate    fileno      select
    opendir     closedir    readdir     mkdir       rmdir       chdir
    unlink      rename      link        symlink     readlink    utime
    stat        lstat       chmod       chown       umask
    system      exec        waitpid     kill        alarm       sleep
    chomp       chop        split       join        sprintf     substr
    index       rindex      length      lc          uc          lcfirst
    ucfirst     quotemeta   defined     exists      ref         scalar
    bless       pack        unpack      hex         oct         int
    ord         chr         rand        localtime   gmtime
);

# #
#   Check if perl pkg already loaded; if it can be loaded now, or
#   already has functions that are callable.
#   
#   Save result so that the same pkg does not need to be checked again.
#   
#   @params     pkg             str             Perl pkg name
#   @return     available       int             Pkg status
#                                                   0           Not available
#                                                   1           Available
# #

sub can_load
{
    my ( $pkg ) = @_;

    return $loaded{$pkg}
        if exists( $loaded{$pkg} );

    # #
    #   Check if pkg available:
    #       -   Module file was already loaded
    #       -   Module file can be loaded now
    #       -   Already has defined funcs
    #   
    #   A pkg name by itself is not enough. Perl can create an empty
    #   pkg entry when its name appears in a func call.
    # #

    ( my $path = $pkg ) =~ s{::}{/}g;
    $path               .= '.pm';

    my $has = $INC{$path} ? 1 : 0;
    $has  ||= eval
    {
        # #
        #   Some modules print their own load errs
        #       eg: Sys::Syslog (on Windows)
        #   
        #   Keep them out of the report.
        # #

        local $SIG{__WARN__} = sub { };
        open( local *STDERR, '>', File::Spec->devnull( ) );

        require $path;
        1;
    } ? 1 : 0;

    if ( !$has )
    {
        no strict 'refs';

        my $stash   = \%{ $pkg . '::' };
        $has        = ( grep { defined( &{ "${pkg}::$_" } ) } keys %$stash ) ? 1 : 0;
    }

    return $loaded{$pkg} = $has;
}

# #
#   Runtime › Show
#   
#   Print text about the file being checked, such as its name.
#   If passed files are hidden, keep the text until the first err.
#   
#   @params     text            str             Text to print
#   @return     void
# #

sub _show
{
    my ( $text ) = @_;

    if ( $is_quiet )
    {
        $held_text .= $text;
        return;
    }

    print $text;

    return;
}

# #
#   Runtime › Report
#   
#   Print a result that explains:
#       -   What is wrong
#       -   What the line of code should be, instead of what it is
#   
#   Prints nothing if CHECKSUBS_FAIL is set, and the check is not in it.
#   
#       Eg: FQN line 15587 open3( ) => IPC::Open3::open3( )
#   
#   @params     status          str             Test res
#               linenum          int             Src line num
#               what            str             Func, const, or method found
#               fix             str|undef       (Optional) What it should be
#   @return     void
# #

my %REPORT_CLR =
(
    MISSING     => 'redm',
    SKIPPED     => 'bluem',
    FQN         => 'orangem',
    UNUSED      => 'purplel',
    USE         => 'yellowm',
    ISA         => 'redl',
    EXPORT      => 'yellowm',
    AMPCALL     => 'fuchsial',
    COMPAT      => 'redl',
    PARENS      => 'yellowm',
    QUOTES      => 'yellowm',
    OPEN        => 'yellowm',
    SHELL       => 'redm',
    NETWORK     => 'redm',
    DUPE        => 'redm',
    STRICT      => 'redl',
);

sub report
{
    my ( $status, $linenum, $what, $fix ) = @_;

    return
        if $is_filter and !$fail_on{$status};

    print $held_text;
    $held_text = '';

    my $clr = $C{ $REPORT_CLR{$status} || 'white' };
    printf "%s%-8s%s %sline %-5d%s %s%s%s%s\n",
        $clr,           $status, $C{end},
        $C{greyd},      $linenum, $C{end},
        $C{white},      $what, $C{end},
        ( defined( $fix ) ? " $C{greym}=>$C{end} $fix" : '' );
}

# #
#   Runtime › Check Source
#   
#   Read each perl src line, find fqn, const, class methods.
#   
#   Ignore comments, pod docs, and statements to load modules.
#   
#   Report calls that exist, missing, can't be checked due to the
#   pkg being unavailable.
# #

dbg( "pass 1: qualified calls, " . scalar( @lines ) . " lines" );

my $in_pod = 0;
for my $i ( 0 .. $#lines )
{
    my $line    = $lines[ $i ];
    my $linenum  = $i + 1;

    if ( $DEBUG and $line =~ /\S/ )
    {
        ( my $shown = $line ) =~ s/\s+\z//;
        dbg( sprintf( "p1 line %-5d %s", $linenum, substr( $shown, 0, 70 ) ) );
    }

    # #
    #   Skip perl pod blocks + comment lines
    # #

    $in_pod = 1
        if $line =~ /^=[a-z]/;

    if ( $in_pod )
    {
        $in_pod = 0
            if $line =~ /^=cut/;

        next;
    }

    next
        if $line =~ /^\s*#/;

    next
        if $line =~ /^\s*(use|no|require)\s/;       # module names (not calls)

    # #
    #   Pkg::name( ) / &Pkg::name / Pkg::CONSTANT / Pkg->method
    # #

    my $code = _code_only( $line );

    while ( $code =~ /(?<![\$\@\%\w:])(&?)((?:[A-Za-z_]\w*::)+)([A-Za-z_]\w*)\b(\s*\(|\s*->\s*(\w+))?/g )
    {
        my ( $amp, $prefix, $name, $after, $method ) = ( $1, $2, $3, $4, $5 );

        $after = ''
            if !defined( $after );

        my ( $pkg, $sub, $kind );
        if ( defined( $method ) )
        {
  
            # #
            #   Pkg::Name->method class = Pkg::Name
            # #

            ( $pkg, $sub, $kind ) = ( $prefix . $name, $method, 'method' );
        }
        elsif ( $amp || $after =~ /\(/ || $name =~ /^[A-Z][A-Z0-9_]+$/ )
        {
            ( $pkg = $prefix )  =~ s/::$//;
            ( $sub, $kind )     = ( $name, $amp || $after =~ /\(/ ? 'function' : 'constant' );
        }
        else
        {
            # #
            #   Bare pkg name (eg: 'require ConfigServer::CloudFlare;')
            # #

            next;
        }

        my $what = $kind eq 'method' ? "$pkg->$sub" : "${pkg}::$sub" . ( $kind eq 'function' ? '( )' : '' );
        next
            if $checked{ "$what:$linenum" }++;

        dbg( "   check $what" );

        # #
        #   CORE::name / CORE::GLOBAL::name perl builtins
        # #

        if ( $pkg =~ /\ACORE(?:::GLOBAL)?\z/ )
        {
            if ( _is_builtin( $sub ) )
            {
                $ok_i++;
            }
            else
            {
                report( 'MISSING', $linenum, $what, "not a perl builtin" );
                $missing_i++;
            }

            next;
        }

        # #
        #   Pkg not available; print first use only, count the rest
        # #

        if ( !can_load( $pkg ) )
        {
            $skipped_i++;

            report( 'SKIPPED', $linenum, $what, "not checked; $pkg is not installed here" )
                if !$skip_seen{$pkg}++;

            next;
        }

        no strict 'refs';
        my $exists = $kind eq 'method' ? $pkg->can( $sub ) : defined( &{ "${pkg}::$sub" } );
        if ( $exists )
        {
            $ok_i++;
        }
        elsif ( $kind ne 'method' and defined( &{ "${pkg}::AUTOLOAD" } ) )
        {
            report( 'SKIPPED', $linenum, $what, "not checked; not on $^O, or created on first call" );
            $skipped_i++;
        }
        else
        {
            report( 'MISSING', $linenum, $what, "does not exist in $pkg" );
            $missing_i++;
        }
    }
}

for my $pkg ( sort grep { $skip_seen{$_} > 1 } keys %skip_seen )
{
    next
        if $is_filter;

    printf "%s%-8s%s %s+%d more uses of %s, not shown%s\n",
        $C{ $REPORT_CLR{SKIPPED} }, 'SKIPPED', $C{end},
        $C{greym}, $skip_seen{$pkg} - 1, $pkg, $C{end};
}

# #
#   Find pkg name declared by module being checked.
#   Save the first pkg name found, then stop searching.
#   
#   Eg:     package ConfigServer::DisplayUI;
#           $self_pkg = 'ConfigServer::DisplayUI'
# #

my $self_pkg;
for ( @lines )
{
    if ( /^\s*package\s+([\w:]+)\s*;/ )
    {
        $self_pkg = $1;
        last;
    }
}

# #
#   No package line (eg: lfd.pl, csf.pl): code is in package main
# #

$self_pkg = 'main'
    if !defined( $self_pkg );

# #
#   Subs that this file declares itself, and modules it uses
#   (to name where import came from)
# #

my %own_sub = map { /^\s*sub\s+(\w+)/ ? ( $1 => 1 ) : ( ) } @lines;

# #
#   Find const created in module being checked.
#   
#   Perl consts stored as funcs. Add their names to the list of funcs
#   associated with the module. Prevents valid consts from being
#   reported as missing.
#   
#   Supports both formats:
#       use constant NAME => ...;
#       use constant { NAME => ..., NAME2 => ... };
# #

{
    my $src = join( '', @lines );
    while ( $src =~ /^\s*use\s+constant\s+(?:\{(.*?)\}|([A-Za-z_]\w*))/msg )
    {
        my ( $block, $single ) = ( $1, $2 );
        $own_sub{$single} = 1
            if defined( $single );

        next
            if !defined( $block );

        $own_sub{$1} = 1
            while $block =~ /^\s*([A-Za-z_]\w*)\s*=>/mg;
    }
}

my @used = grep
{
    !/^(?:strict|warnings|lib|utf8|vars|constant|Exporter|B)$/
}
map
{
    /^\s*use\s+([A-Z][\w:]*)/ ? $1 : ( )
} @lines;

# #
#   Runtime › Imported Function Src
#   
#   Find out where short func or const name came from.
#   
#   Return nothing if it belongs to the module being checked. Return
#   pkg name when it came from a loaded module. Return the str
#   'another module' when exact pkg can't be identified.
#   
#   @params     name            str             Func or const name
#   @return     origin          str|undef       Func src
#                                                   Pkg name            Src found
#                                                   'another module'    Exact src unknown
#                                                   undef               Defined by checked module
# #

sub origin
{
    my ( $name ) = @_;

    # #
    #   1.  A module this file uses, that the name was imported from
    # #

    my @src = _import_sources( $name, grep { $_ ne $self_pkg } @used );
    return $src[ 0 ]
        if @src;

    # #
    #   2.  A real sub compiled in another pkg (eg: loaded by require,
    #       then imported); perl knows its home pkg
    # #

    no strict 'refs';

    if ( !_is_const( \&{ "${self_pkg}::$name" } ) )
    {
        my $home = _sub_home( $self_pkg, $name );
        return $home
            if defined( $home ) and $home ne $self_pkg;
    }

    # #
    #   3.  Defined by this module ( sub name, or use constant )
    # #

    return;
}

# #
#   CSF Linter › Runtime › Import Sources
#   
#   Finds what module a short name came from, so linter can show
#   the full name to use:
#       open3( )  =>  IPC::Open3::open3( )
#   
#   @usage      _import_sources( 'open3', 'Fcntl', 'IPC::Open3' )
#                   =>  IPC::Open3
#   
#   @params     name            str             Short name to look up
#               mods            array           Modules it could be from
#   @return     sources         array           Where it came from
#                                                   1 module        Found it
#                                                   2 or more       Could be any of these
#                                                   empty           Not from these modules
# #

sub _import_sources
{
    my ( $name, @mods ) = @_;

    no strict 'refs';

    return
        if !defined( &{ "${self_pkg}::$name" } );

    if ( !_is_const( \&{ "${self_pkg}::$name" } ) )
    {
        my $home = _sub_home( $self_pkg, $name );
        return
            if !defined( $home ) or $home eq $self_pkg;

        my @hit     = grep { $home eq $_ or index( $home, "${_}::" ) == 0 } @mods;
        @hit        = grep { _exports( $_, $name ) } @mods if !@hit;

        return @hit;
    }

    my @same        = grep { _same_sub( $self_pkg, $_, $name ) } @mods;
    my @export      = grep { _exports( $_, $name ) } @same;

    return @export ? @export : @same;
}

# #
#   Runtime › Exports
#   
#   @params     mod             str             Module name
#               name            str             Sub / const name
#   @return     listed          int             Export list check
#                                               1               Listed in @EXPORT or @EXPORT_OK
#                                               0               Absent from both lists
# #

my %EXPORTS;

sub _exports
{
    my ( $mod, $name ) = @_;

    no strict 'refs';

    $EXPORTS{$mod} ||= { map { ( my $n = $_ ) =~ s/^&//; ( $n => 1 ) } @{ "${mod}::EXPORT" }, @{ "${mod}::EXPORT_OK" } };

    return $EXPORTS{$mod}{$name} ? 1 : 0;
}

# #
#   Runtime › Is Constant
#   
#   @params     cv              coderef         Sub to test
#   @return     const           int             Const check
#                                               1               Perl marks sub as const
#                                               0               Flag is absent or could not be read
# #

sub _is_const
{
    my ( $cv ) = @_;

    my $flags = eval
    {
        B::svref_2object( $cv )->CvFLAGS;
    };

    return defined( $flags ) && ( $flags & B::CVf_CONST( ) ) ? 1 : 0;
}

# #
#   CSF Linter › Runtime › Sub Home
#   
#   Find what module a sub was written in. If module borrowed open3()
#   from IPC::Open3, this will return IPC::Open3.
#       
#   Only used for subs. It can give the wrong module for consts like:
#       LOCK_EX
#   
#   @usage      _sub_home( 'ConfigServer::RegexMain', 'open3' )
#                   =>  IPC::Open3
#   
#   @params     pkg             str             Module that uses the sub
#               name            str             Name of the sub
#   @return     home            str|undef       Where the sub was written
#                                                   str             Module name
#                                                   undef           Can't tell
# #

sub _sub_home
{
    my ( $pkg, $name ) = @_;

    no strict 'refs';

    my $home = eval
    {
        my $gv = B::svref_2object( \&{ "${pkg}::$name" } )->GV;
        $gv->isa( 'B::SPECIAL' ) ? undef : $gv->STASH->NAME;
    };

    return
        if !defined( $home ) or $home eq '__ANON__';

    return $home;
}

# #
#   Runtime › Same Sub
#   
#   True when pkg1::name and pkg2::name are the same sub, or are
#   both consts, with the same value (eg: Test::LOCK_SH vs Fcntl::LOCK_SH)
#
#   @params     pkg1            str             1st pkg
#               pkg2            str             2nd pkg
#               name            str             Sub / const name
#   @return     same            int             Sub comparison res
#                                               1               Same sub or consts with equal values
#                                               0               Sub missing or the two don't match
# #

sub _same_sub
{
    my ( $pkg1, $pkg2, $name ) = @_;

    no strict 'refs';

    return 0
        if !defined( &{ "${pkg1}::$name" } ) or !defined( &{ "${pkg2}::$name" } );

    my ( $cv1, $cv2 ) = ( \&{ "${pkg1}::$name" }, \&{ "${pkg2}::$name" } );

    return 1
        if $cv1 == $cv2;

    return 0
        if !_is_const( $cv1 ) or !_is_const( $cv2 );

    my @v1 = eval { $cv1->( ) };
    my @v2 = eval { $cv2->( ) };
    return 0
        if @v1 != @v2;

    for my $i ( 0 .. $#v1 )
    {
        my ( $x, $y ) = ( $v1[ $i ], $v2[ $i ] );
        return 0
            if defined( $x ) != defined( $y ) or ( defined( $x ) and "$x" ne "$y" );
    }

    return 1;
}

# #
#   Runtime › Imported Note
#   
#   What an imported short name should be replaced with.
#   
#   @params     name            str             Func or const name
#               from            str             Origin pkg, or 'another module'
#   @return     fix             str             Full name (eg: IPC::Open3::open3( ))
# #

sub imported_note
{
    my ( $name, $from ) = @_;

    return "full package name (module unknown)"
        if $from eq 'another module';

    return "${from}::$name( )";
}

# #
#   CSF Linter › Runtime › Late Imports
#   
#   Find out which module provides a short name such as openlog().
#   If the src loads Sys::Syslog through eval, this helper can 
#   find the module so the linter can suggest Sys::Syslog::openlog( ).
#   
#   Scan the src once for imports written like:
#       eval( 'use Sys::Syslog;' );
#       require File::Find; import File::Find;
#       File::Basename->import;
#   
#   For each module that loads, save the name it exports by def from
#   its @EXPORT list. Look up the requested name in those results.
#   
#   @usage      _runtime_import( 'openlog' )
#                   =>  Sys::Syslog
#   
#   @params     name            str             Short sub / const name to look up
#   @return     module          str|undef       Lookup result
#                                                   str         Module that exports the name
#                                                   undef       No match or source file unavailable
# #

my %RUNTIME_EXPORT;
my $runtime_scanned_i = 0;

sub _runtime_import
{
    my ( $name ) = @_;

    if ( !$runtime_scanned_i++ )
    {
        open( my $rfh, '<', $file ) or return;
        my $raw = do { local $/; <$rfh> };
        close( $rfh );

        $raw =~ s/^__(?:END|DATA)__\b.*//ms;

        my @mods;
        push @mods, $1 while $raw =~ /\beval\s*\(?\s*(?:q[q]?\s*[({\[\/]|['"])\s*use\s+([A-Z][\w:]*)/g;
        push @mods, $1 while $raw =~ /^[^#\n]*\bimport\s+([A-Z][\w:]*)/mg;
        push @mods, $1 while $raw =~ /^[^#\n]*?(?<![\w:])([A-Z][\w:]*)\s*->\s*import\b/mg;

        my %seen;
        for my $mod ( grep { !$seen{$_}++ } @mods )
        {
            next
                if !can_load( $mod );

            no strict 'refs';

            for my $n ( @{ "${mod}::EXPORT" } )
            {
                ( my $clean = $n ) =~ s/^&//;
                $RUNTIME_EXPORT{$clean} ||= $mod;
            }
        }
    }

    return $RUNTIME_EXPORT{$name};
}

# #
#   Runtime › Perl Builtin
#   
#   Ask perl if a name is one of its own builtin funcs or keywords.
#   prototype( 'CORE::name' ) dies when the name is not a builtin.
#   Catches builtins missing from %builtin ( getpwent, setpgrp, ... ).
#   
#   @params     name            str             Func name
#   @return     builtin         int             Builtin name check
#                                               1               Perl recognizes builtin name
#                                               0               Perl doesn't recognize name
# #

sub _is_builtin
{
    my ( $name ) = @_;

    return eval
    {
        my $proto = prototype( "CORE::$name" );
        1;
    } ? 1 : 0;
}

# #
#   Runtime › Check Short Calls
#   
#   Check funcs/consts called within a pkg name:
#       function( )
#       CONSTANT
#   
#   Ignore perl's builtin funcs and keywords. Report calls that are
#   missing or were imported from another module. Imported calls
#   would stop working if that module is changed to use ModuleName( ).
# #

if ( $self_pkg )
{

    # #
    #   Perl builtin funcs, keywords, and operators that the test
    #   should IGNORE.
    #   
    #   These are names associated with Perl itself, shouldn't be
    #   reported as missing
    # #

    my %builtin = map { $_ => 1 } qw(
        print printf sprintf open close binmode sysopen seek truncate flock chomp chop chr ord lc uc lcfirst ucfirst
        length substr index rindex join split grep map sort reverse keys values each delete exists defined undef
        push pop shift unshift splice scalar wantarray die warn eval exit return local my our sub if elsif unless
        while until for foreach last next redo time localtime gmtime sleep alarm waitpid fork exec system kill
        unlink rename mkdir rmdir symlink readlink stat lstat glob chdir chmod chown umask utime select fileno
        abs int hex oct sqrt rand srand lock bless ref require use no package qw qq q m s tr y do
        and or not xor eq ne lt gt le ge cmp x
        quotemeta pack unpack say read sysread syswrite eof tell getc readline caller wait sprintf
        opendir readdir closedir rewinddir exp log sin cos atan2 lc uc fc sprintf chained
    );

    dbg( "pass 2: short calls in $self_pkg" );

    my $in_pod2 = 0;
    for my $i ( 0 .. $#lines )
    {
        my $line    = $lines[ $i ];
        $in_pod2    = 1 if $line =~ /^=[a-z]/;

        if ( $DEBUG and $line =~ /\S/ )
        {
            ( my $shown = $line ) =~ s/\s+\z//;
            dbg( sprintf( "p2 line %-5d %s", $i + 1, substr( $shown, 0, 70 ) ) );
        }

        if ( $in_pod2 )
        {
            $in_pod2 = 0
                if $line =~ /^=cut/;

            next;
        }

        next
            if $line =~ /^\s*#/;

        next
            if $line =~ /^\s*(?:use|no|require|package)\s/;         # eg: use utf8 ( );

        # #
        #   Strip quoted strs so text like "test (something)" is not read as a call
        # #

        my $code = _code_only( $line );

        # #
        #   Bare const such as LOCK_SH, O_RDWR (imported from Fcntl etc)
        # #

        while ( $code =~ /(?<![\$\@\%\w:>&\-\\])([A-Z][A-Z0-9_]+)\b(?!\s*(?:::|=>|\())/g )
        {
            my $name = $1;

            no strict 'refs';

            if ( !defined( &{ "${self_pkg}::$name" } ) )
            {
                my $mod = $code =~ /\{\s*\Q$name\E\s*\}/ ? undef : _runtime_import( $name );        # not a hash key: $config{SYSLOG}
                if ( $mod )
                {
                    report( 'FQN', $i + 1, $name, "${mod}::$name( )" );
                    $imported_i++;
                }

                next;
            }

            my $from = origin( $name );
            next
                if !defined( $from );

            report( 'FQN', $i + 1, $name, imported_note( $name, $from ) );
            $imported_i++;
        }

        while ( $code =~ /(?<![\$\@\%\w:>&\-\\])([A-Za-z_]\w*)\s*\(/g )
        {
            my $name = $1;

            # #
            #   print STDERR ( "text" );
            # #

            next
                if $name =~ /\A(?:STDIN|STDOUT|STDERR|ARGV|DATA)\z/ or substr( $code, 0, $-[ 1 ] ) =~ /\bprintf?\s*\(?\s*\z/;

            dbg( "   call $name( )" );

            next
                if $builtin{$name} or _is_builtin( $name );

            no strict 'refs';
            if ( defined( &{ "${self_pkg}::$name" } ) )
            {
                my $from = origin( $name );
                if ( defined( $from ) )
                {
                    report( 'FQN', $i + 1, $name . '( )', imported_note( $name, $from ) );
                    $imported_i++;
                }
                next;
            }

            if ( my $mod = _runtime_import( $name ) )
            {
                report( 'FQN', $i + 1, $name . '( )', "${mod}::$name( )" );
                $imported_i++;
                next;
            }

            report( 'MISSING', $i + 1, $name . '( )', "not defined or imported" );

            $missing_i++;
        }
    }
}

# #
#   Runtime › Code Rules
#   
#   Checks for the CSF code rules; each finding has its own label.
#   Review the top of the file for the list of rules. No need to 
#   type them twice.
# #

sub rule
{
    my ( $label, $linenum, $what, $fix ) = @_;

    report( $label, $linenum, $what, $fix );
    $rule_i{$label}++;

    return;
}

# #
#   Runtime › In Eval
#   
#   If code is inside eval { }. A missing module or func does not stop
#   the script at that point.
#   
#   Reads backwards from the code, find the { it's inside of.
#   
#   @params     code            arrayref    All lines, without strs and comments
#               i               int         Line for the code; start at 0
#               pos             int         Where code start within that line
#   @return                     bool        If inside eval { }
#                                               1               Inside
#                                               0               Not inside
# #

sub _in_eval
{
    my ( $code, $i, $pos ) = @_;

    my $depth_i     = 0;
    my $text        = substr( $code->[ $i ], 0, $pos );

    while ( 1 )
    {
        while ( $text =~ /\A(.*)([{}])/s )
        {
            my ( $before, $brace )  = ( $1, $2 );
            $text                   = $before;

            if ( $brace eq '}' )
            {
                $depth_i++;
                next;
            }

            if ( $depth_i )
            {
                $depth_i--;
                next;
            }

            my $j = $i;
            while ( $before !~ /\S/ and $j > 0 )
            {
                $j--;
                $before = $code->[ $j ];
            }

            return 1
                if $before =~ /\beval\s*\z/;
        }

        return 0
            if $i == 0 or $code->[ $i ] =~ /^sub\b/;

        $i--;
        $text = $code->[ $i ];
    }
}

# #
#   Runtime › Call Args
#   
#   Splits what's given to a sub into a list. Reads the next lines too,
#   if the call is not finished on the first one.
#       system( 'rm', '-f', $file );    =>  'rm'  '-f'  $file
#   
#   @params     i               int         Line of the call; start at 0
#               pos             int         Where the args start in that line
#   @return     args            array       Each arg, as written in the file
# #

sub _call_args
{
    my ( $i, $pos ) = @_;

    my $text    = substr( $lines[ $i ], $pos );
    my $last    = $i + 30 < $#lines ? $i + 30 : $#lines;
    $text       .= $_ =~ /^\s*#/ ? "\n" : $_
        for @lines[ $i + 1 .. $last ];

    my $has_parens  = $text =~ s/\A\s*\(// ? 1 : 0;
    my $depth_i     = 0;
    my @args        = ( '' );

    while ( $text =~ /\G("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\s#[^\n]*|[\w:]+|.)/gs )
    {
        my $part = $1;
        next
            if $part =~ /\A\s#/;

        if ( $depth_i == 0 )
        {
            last
                if $part eq ';' or $part =~ /\A[)}\]]\z/ or ( !$has_parens and $part =~ /\A(?:if|unless|or|and|for|foreach|while|until)\z/ );

            if ( $part eq ',' )
            {
                push( @args, '' );
                next;
            }
        }

        $depth_i++
            if $part =~ /\A[(\[{]\z/;

        $depth_i--
            if $part =~ /\A[)\]}]\z/;

        $args[ -1 ] .= $part;
    }

    for my $arg ( @args )
    {
        $arg =~ s/\A\s+|\s+\z//g;
        $arg =~ s/\s*\n\s*/ /g;
    }

    pop( @args )
        if $args[ -1 ] eq '';

    return @args;
}

# #
#   Runtime › Has Var
#   
#   If a text has a var in it.
#   
#   @params     arg             str         Arg, as written in file
#   @return                     bool        If it has a var
#                                               1       "rm $file", 'rm ' . $file
#                                               0       "rm file", 'rm $file'
# #

sub _has_var
{
    my ( $arg ) = @_;

    my $code = '';
    while ( $arg =~ /"((?:\\.|[^"\\])*)"|'(?:\\.|[^'\\])*'|([^"']+|.)/gs )
    {
        return 1
            if defined( $1 ) and $1 =~ /(?<!\\)(?:\$[\w{:]|\@[A-Za-z_{\$])/;

        $code .= $2
            if defined( $2 );
    }

    return $code =~ /\$[\w{:]/ ? 1 : 0;
}

# #
#   Runtime › Shell Command
#   
#   Finds cmds that are not safe to run; see 'SHELL' at the top.
#   
#   Not reported:
#       $config{NAME} by itself     Admin picked this cmd in csf.conf
#       @cmd                        Already a list
#   
#   @params     args            array       Cmd, and what's given to it
#   @return                     bool        If the cmd is not safe
#                                               1           Not safe; report it
#                                               0           Safe
# #

sub _is_shell_cmd
{
    my ( @args ) = @_;

    # #
    #   '/bin/sh', '-c', "text $var"
    # #

    for my $j ( 0 .. $#args - 2 )
    {
        return 1
            if $args[ $j ] =~ /\b(?:ba|da|z|k)?sh['"]\z/ and $args[ $j + 1 ] =~ /\A['"]-\w*c['"]\z/ and _has_var( $args[ $j + 2 ] );
    }

    return 0
        if @args != 1 or $args[ 0 ] =~ /\A(?:\@|\w[\w:]*\s*\()/;

    return 0
        if $args[ 0 ] =~ /\A"?\$config\{\s*['"]?\w+['"]?\s*\}"?\z/;

    return _has_var( $args[ 0 ] );
}

dbg( "pass 3: code rules" );

{
    my $in_pod_r    = 0;
    my $has_strict  = 0;
    my $sub_pkg     = '';
    my %sub_line;
    my $qw_end;

    # #
    #   COMPAT; lines without strs and comments, and the funcs the
    #   file checks for before it uses them
    # #

    my @bare;
    my %func_checked;

    for my $line ( @lines )
    {
        ( my $bare = $line =~ /^\s*#/ ? "\n" : $line ) =~ s/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'//g;
        $bare =~ s/(?:^|\s)#.*$/\n/s;
        push( @bare, $bare );

        $func_checked{$1} = 1
            while $line =~ /\bdefined\s*\(?\s*&([\w:]+)/g;

        $func_checked{"$1::$2"} = 1
            while $line =~ /([\w:]+)->can\(\s*['"](\w+)['"]/g;
    }

    for my $i ( 0 .. $#lines )
    {
        my $line        = $lines[ $i ];
        my $linenum     = $i + 1;

        if ( $in_pod_r or $line =~ /^=[a-z]/ )
        {
            $in_pod_r = $line =~ /^=cut/ ? 0 : 1;
            next;
        }

        next
            if $line =~ /^\s*#/;

        ( my $raw   = $line ) =~ s/(?:^|\s)#.*$//s;                 # trailing comment
        my $in_qw   = defined( $qw_end ) ? 1 : 0;
        if ( $in_qw )
        {
            undef( $qw_end )
                if $raw =~ /\Q$qw_end\E/;
        }
        elsif ( $raw =~ /\bqw\s*([(\[{])[^)\]}]*\z/ )
        {
            $qw_end = $1 eq '(' ? ')' : $1 eq '[' ? ']' : '}';
        }

        my $code        = _code_only( $line );
        $has_strict     = 1 if $raw =~ /^\s*use\s+strict\b/;

        # #
        #   USE / ISA (use base / parent)
        #   'use' might span lines; read until ending ';'
        # #

        if ( $raw =~ /^\s*use\s+([A-Za-z_][\w:]*)/ )
        {
            my $mod     = $1;
            my $stmt    = $raw;
            my $j       = $i;

            while ( $stmt !~ /;/ and $j < $#lines and $j < $i + 30 )
            {
                $j++;
                ( my $more = $lines[ $j ] ) =~ s/(?:^|\s)#.*$//s;
                $stmt .= $more;
            }

            $stmt =~ s/\s+/ /g;

            if ( $mod eq 'base' or $mod eq 'parent' )
            {
                rule( 'ISA', $linenum, "use $mod", "inherits from another module; call it with full names instead" );
            }
            elsif ( $mod =~ /\A[A-Z]/ )
            {
                my ( $args ) = $stmt =~ /^\s*use\s+\Q$mod\E\s*(?:v?\d[\d._]*\s*)?(.*?)\s*;/;
                $args = ''
                    if !defined( $args );

                my $is_exporter = ( $mod eq 'Exporter' and $args =~ /\A(?:qw\s*[(\[{\/]\s*import\s*[)\]}\/]|\(\s*['"]import['"]\s*\)|['"]import['"])\z/ );
                if ( !$is_exporter and $args !~ /\A\(\s*\)\z/ )
                {
                    my $reason = $args eq '' ? "imports $mod default exports"
                        : $args =~ /\Aqw\s*[(\[{\/]\s*[)\]}\/]\z/ ? "imports nothing, but use the standard form"
                        : "imports $args";

                    rule( 'USE', $linenum, "use $mod" . ( $args ne '' ? " $args" : '' ), "$reason; use $mod ( );" );
                }
            }
        }

        # #
        #   COMPAT (module, func, syntax)
        # #

        if ( $raw =~ /^\s*use\s+(v?5[\d._]*)\s*;/ and _perl_too_new( $1 ) )
        {
            rule( 'COMPAT', $linenum, "use $1", "stops on any older Perl" );
        }

        while ( $bare[ $i ] =~ /(?<![\w:\$\@%&>-])(?:use|require)\s+([A-Za-z][\w:]*)/g )
        {
            my ( $mod, $pos ) = ( $1, $-[ 0 ] );
            next
                if !$perl_mods{$mod} or !_perl_too_new( $perl_mods{$mod} );

            ( my $mod_file = "$mod.pm" ) =~ s{::}{/}g;
            next
                if -f "$module_dir/$mod_file" or _in_eval( \@bare, $i, $pos );

            rule( 'COMPAT', $linenum, $mod, $mod =~ /\A[a-z]/
                ? "needs Perl $perl_mods{$mod}"
                : "only comes with Perl $perl_mods{$mod} and newer; load it inside eval { }" );
        }

        while ( $bare[ $i ] =~ /(?<![\w:\$\@%&>-])([A-Za-z]\w*(?:::\w+)+)\s*(?=[({])/g )
        {
            my ( $func, $pos ) = ( $1, $-[ 0 ] );
            next
                if !$funcs_perl{$func} or !_perl_too_new( $funcs_perl{$func} );

            next
                if $func_checked{$func} or _in_eval( \@bare, $i, $pos );

            rule( 'COMPAT', $linenum, "$func( )", "needs Perl $funcs_perl{$func}; check first: if ( defined( &$func ) )" );
        }

        for my $case ( @perl_syntax )
        {
            my ( $regex, $ver, $name )  = @{$case};
            ( my $regex_only = $raw )   =~ s/'[^']*'//g;
            my $text                    = $name =~ /capture/ ? $regex_only : $name =~ /\A(?:package|<<~)/ ? $line : $code;

            rule( 'COMPAT', $linenum, $name, "needs Perl $ver" )
                if _perl_too_new( $ver ) and $text =~ $regex;
        }

        $sub_pkg = "$1::"
            if $line =~ /^\s*package\s+([\w:]+)/;

        next
            if $line =~ /^\s*(?:use|no|require|package)\s/;

        # #
        #   USE (run time import)
        # #

        while ( $code =~ /(?<![\w:\$])([A-Z][\w:]*)\s*->\s*import\b|(?<![\w:>\$])\bimport\s+([A-Z][\w:]*)/g )
        {
            my $mod = defined( $1 ) ? $1 : $2;
            rule( 'USE', $linenum, "$mod->import", "imports $mod names while running; call them with full names" );
        }

        # #
        #   ISA
        # #

        if ( $code =~ /\@ISA\b|\$ISA\[/ )
        {
            rule( 'ISA', $linenum, '@ISA', "not used; remove it ( for exports: use Exporter qw( import ); )" );
        }

        # #
        #   EXPORT (def exports)
        # #

        if ( $raw =~ /^\s*(?:our\s+)?\@EXPORT\s*=\s*(.*)/ )
        {
            my $rest = $1;

            rule( 'EXPORT', $linenum, '@EXPORT', "exported by default; move the names to \@EXPORT_OK" )
                if $rest !~ /\A(?:qw\s*[(\[{\/]\s*[)\]}\/]|\(\s*\))\s*;/;
        }

        # #
        #   AMPCALL
        # #

        while ( $code =~ /(?:^|(?<=[\s(,=!?:{;]))&(?!&)([A-Za-z_][\w:]*)\b(\s*\()?/g )
        {
            my ( $name, $paren )    = ( $1, $2 );
            my $prefix              = substr( $code, 0, $-[ 0 ] );

            next
                if $prefix =~ /(?:\\|\bdefined\s*\(?|\bexists\s*\(?|\bgoto)\s*\z/;

            # #
            #   Perl has its own shutdown() func.
            #   
            #   If csf has a sub with the same name (like lfd.pl), then
            #   '&' needs to be added, or perl will run its own func.
            # #

            next
                if _is_builtin( $name );

            if ( defined( $paren ) )
            {
                rule( 'AMPCALL', $linenum, "&$name( )", "drop the &: $name( ... )" );
            }
            else
            {
                rule( 'AMPCALL', $linenum, "&$name", "passes the caller's \@_; use $name( ) or $name( \@_ )" );
            }
        }

        # #
        #   COMPAT (old code that does the same)
        # #

        ( my $no_subst = $line ) =~ s{=~\s*(?:s|tr|y)\s*/(?:\\.|[^/\\])*/(?:\\.|[^/\\])*/[a-z]*}{}g;
        $no_subst = _code_only( $no_subst );

        while ( _perl_too_new( '5.10' ) and $no_subst =~ /[\w)\]}]\s*(\/\/=?)(?!\/)/g )
        {
            rule( 'COMPAT', $linenum, $1, "needs Perl 5.10; use defined( \$x ) ? \$x : \$default" );
        }

        if ( _perl_too_new( '5.14' ) and ( $raw =~ m{[=!]~\s*(?:s|tr|y)\s*/(?:\\.|[^/\\])*/(?:\\.|[^/\\])*/[a-z]*r}
          or $raw =~ m{[=!]~\s*(?:s|tr|y)\s*\{(?:\\.|[^{}\\])*\}\s*\{(?:\\.|[^{}\\])*\}[a-z]*r} ) )
        {
            rule( 'COMPAT', $linenum, 's///r', "needs Perl 5.14; copy first: ( my \$new = \$old ) =~ s/// " );
        }

        # #
        #   PARENS
        #   
        #   Swap each quoted str for a word first. _code_only( ) removes
        #   strs, so 'unlink "/file";' would look like it has no args.
        # #

        ( my $marked = $line ) =~ s/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'/STR/g;
        $marked = _code_only( $marked );
        $marked =~ s/\bqw\s*[(\[{].*\z//s
            if defined( $qw_end );

        while ( !$in_qw and $marked =~ /(?<![\w\$\@%&*>:\-\\])([a-z]+)\s+(?=(\S.*))/g )
        {
            my ( $name, $args ) = ( $1, $2 );
            my $prefix          = substr( $marked, 0, $-[ 1 ] );
            next
                if !$parens_func{ $name } or $prefix =~ /\bsub\s+\z/;

            next
                if $args !~ /\A(?:[\$\@%\\]|&(?!&)|\d|(?!(?:eq|ne|lt|gt|le|ge|cmp|x|and|or|xor|if|unless|while|until|for|foreach)\b)[A-Za-z_])/
                and !( $name eq 'split' and $args =~ /\A,/ );

            my ( $arg ) = $args =~ /\A([^\s;,)}]*)/;
            $arg        =~ s/\bSTR\b/"..."/g;

            rule( 'PARENS', $linenum, $arg ne '' ? "$name $arg" : $name, "add the brackets: $name( ... )" );
        }

        # #
        #   OPEN
        # #

        while ( $marked =~ /(?<![\w\$\@%&*>:\-\\])(open|sysopen|opendir)\s*\(?\s*([A-Z][A-Z0-9_]*)\s*,/g )
        {
            my ( $func, $fh ) = ( $1, $2 );
            next
                if $fh =~ /\A(?:STDIN|STDOUT|STDERR)\z/;            # redirect; has no other form

            rule( 'OPEN', $linenum, "$func( $fh, ... )", "use a variable: $func( my \$" . lc( $fh ) . ", ... )" );
        }

        while ( $marked =~ /(?<![\w\$\@%&*>:\-\\])open\s*\(\s*((?:my\s+)?\$\w+|[A-Z][A-Z0-9_]*)\s*,\s*[^,()]+\)/g )
        {
            rule( 'OPEN', $linenum, "open( $1, file )", "put the mode in its own arg: open( $1, '<', \$file )" );
        }

        # #
        #   SHELL
        #   
        #   Hide each quoted str, but keep its len. The same position
        #   can then be used to read the args from the real line.
        # #

        ( my $hidden = $line ) =~ s/("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')/"\x01" x length( $1 )/ge;
        $hidden =~ s/(?:^|\s)#.*$//s;

        while ( $hidden =~ /(?<![\w\$\@%&*>:\-\\{])((?:IPC::Open[23]::)?open[23]|system|exec|open)\b(?=\s*[(\x01\$\@])/g )
        {
            my ( $func, $pos ) = ( $1, $+[ 1 ] );
            next
                if substr( $hidden, 0, $-[ 1 ] ) =~ /\bsub\s+\z/;

            my @args    = _call_args( $i, $pos );
            my $fix     = "$func( \$cmd, \$arg1, \$arg2 )";

            if ( $func =~ /open([23])\z/ )
            {
                splice( @args, 0, $1 );
                $fix = "$func( " . ( $1 == 3 ? '$in, $out, $err' : '$out, $in' ) . ", \$cmd, \$arg1, \$arg2 )";
            }
            elsif ( $func eq 'open' )
            {
                my $mode    = @args > 1 ? $args[ 1 ] : '';
                my $is_old  = ( @args == 2 and $mode =~ /\A["']\s*\||\|\s*["']\z/ ) ? 1 : 0;

                next
                    if !$is_old and $mode !~ /\A["']\s*(?:\|-|-\|)\s*["']\z/;

                @args       = $is_old ? ( $mode ) : @args[ 2 .. $#args ];
                $fix        = "open( my \$fh, '|-', \$cmd, \$arg1, \$arg2 )";
            }

            next
                if !_is_shell_cmd( @args );

            my $shown = join( ', ', @args );
            $shown = substr( $shown, 0, 57 ) . '...'
                if length( $shown ) > 60;

            rule( 'SHELL', $linenum, "$func( $shown )", @args > 1
                ? "don't put a variable in the 'sh -c' text; run the command without sh"
                : "give each word its own arg: $fix" );
        }

        while ( $hidden =~ /(?:^|[\s=(,{}])(`[^`]*`|qx\s*(?:\([^()]*\)|\{[^{}]*\}|\[[^\[\]]*\]|\/[^\/]*\/))/g )
        {
            my $shown = substr( $line, $-[ 1 ], $+[ 1 ] - $-[ 1 ] );

            rule( 'SHELL', $linenum, $shown, "use open3 with each word as its own arg: IPC::Open3::open3( \$in, \$out, \$err, \$cmd, \$arg1 )" )
                if $shown =~ /(?<!\\)(?:\$[\w{:]|\@[A-Za-z_{\$])/;
        }

        # #
        #   DUPE; subs inside a str eval not seen
        # #

        if ( $code =~ /^\s*sub\s+(\w+)/ and $1 !~ /\A(?:BEGIN|END|INIT|CHECK|UNITCHECK)\z/ )
        {
            my $name = $1;
            rule( 'DUPE', $linenum, "sub $name", "already written on line $sub_line{ $sub_pkg . $name }; perl only uses the last one" )
                if $sub_line{ $sub_pkg . $name };

            $sub_line{ $sub_pkg . $name } = $linenum;
        }

        # #
        #   QUOTES
        # #

        ( my $keyed = $line ) =~ s/\{\s*(['"])([A-Za-z_]\w*)\1\s*\}/\x01$2\x02/g;
        $keyed = _code_only( $keyed );

        while ( $keyed =~ /([\$\@%][A-Za-z_][\w:]*|->|[}\]\x02])\x01(\w+)(?=\x02)/g )
        {
            my ( $hash, $key )  = ( $1, $2 );
            $hash               = '...' if $hash !~ /\A[\$\@%]/;

            rule( 'QUOTES', $linenum, "$hash\{'$key'}", "remove the quotes: $hash\{$key}" );
        }
    }

    rule( 'STRICT', 1, "use strict", "add 'use strict;' at the top of the file" )
        if !$has_strict;
}

# #
#   Runtime › Network
#   
#   Only used if NETWORK is not in CHECKSUBS_FAIL; otherwise it was
#   already checked before the file was loaded.
# #

if ( !$fail_on{NETWORK} )
{
    rule( 'NETWORK', @{$_} )
        for _net_check( $file );
}

# #
#   Runtime › Unused Modules
#   
#   Reports 'UNUSED' when module is loaded but no use of it is found
# #

{
    my ( %load_line, @load_order, @code );
    my $in_pod3 = 0;

    for my $i ( 0 .. $#lines )
    {
        my $line        = $lines[ $i ];
        $code[ $i ]     = '';

        if ( $in_pod3 or $line =~ /^=[a-z]/ )
        {
            $in_pod3    = $line =~ /^=cut/ ? 0 : 1;
            next;
        }

        next
            if $line =~ /^\s*#/;

        # #
        #   Find use / require statements
        # #

        ( my $plain = $line ) =~ s/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'//g;
        $plain =~ s/(?:^|\s)#.*$//s;

        while ( $plain =~ /\b(use|require)\s+([A-Z][\w:]*)/g )
        {
            my ( $how, $mod ) = ( $1, $2 );
            next
                if $mod eq 'Exporter' or ( defined( $self_pkg ) and $mod eq $self_pkg ) or exists( $load_line{$mod} );

            $load_line{$mod} = [ $i + 1, $how ];
            push @load_order, $mod;
        }

        $code[ $i ] = _code_only( $line );                          # load statements removed
    }

    # #
    #   Which module provides each imported name
    # #

    my %imports_by;
    if ( $self_pkg and @load_order )
    {
        no strict 'refs';

        for my $n ( keys %{ "${self_pkg}::" } )
        {
            next
                if $n !~ /\A[A-Za-z_]\w*\z/ or $n =~ /\A(?:import|unimport|AUTOLOAD|DESTROY|BEGIN|END)\z/ or !defined( &{ "${self_pkg}::$n" } );

            $imports_by{$_}{$n} = 1
                for _import_sources( $n, @load_order );
        }
    }

    # #
    #   Count fh methods like autoflush( ) as module use
    # #

    my %method_use =
    (
        'IO::Handle'    => qr/\bautoflush\b|->\s*(?:blocking|flush|printflush|opened|fdopen|input_line_number)\b/,
        'IO::File'      => qr/\bautoflush\b|->\s*(?:binmode|blocking|flush|printflush|opened)\b/,
    );

    my $all = join( "\n", grep { length } @code );
    for my $mod ( @load_order )
    {
        my $used = $all =~ /(?<![\w:])\Q$mod\E(?!\w)/ ? 1 : 0;
        $used ||= ( grep { !/^\s*#/ and /\bISA\b/ and /(?<![\w:])\Q$mod\E(?!\w)/ } @lines ) ? 1 : 0;
        $used ||= ( $method_use{$mod} and $all =~ $method_use{$mod} ) ? 1 : 0;

        if ( !$used )
        {
            _runtime_import( '' );                                  # builds %RUNTIME_EXPORT once

            for my $n ( grep { $RUNTIME_EXPORT{$_} eq $mod } keys %RUNTIME_EXPORT )
            {
                next
                    if $all !~ /(?<![\$\@\%\w:>])\Q$n\E\b(?!\s*=>)/;

                $used = 1;
                last;
            }
        }

        if ( !$used and $imports_by{$mod} )
        {
            for my $n ( sort keys %{ $imports_by{$mod} } )
            {
                next
                    if $all !~ /(?<![\$\@\%\w:>])\Q$n\E\b(?!\s*=>)/;

                $used = 1;
                last;
            }
        }

        next
            if $used;

        my ( $linenum, $how ) = @{ $load_line{$mod} };
        report( 'UNUSED', $linenum, $mod, "not used; remove this '$how' line" );
        $unused_i++;
    }
}

# #
#   Output
# #

$is_finished = 1;

# #
#   Output › Selected Checks
#   
#   With CHECKSUBS_FAIL, only show the totals of those checks.
#   File passed if its text was never shown.
# #

my %found_i     = ( MISSING => $missing_i, FQN => $imported_i, %rule_i );

if ( $is_filter )
{
    exit( 0 )
        if $held_text ne '';

    my @totals = map
    {
        my $clr = $found_i{$_} ? $C{ $REPORT_CLR{$_} } : $C{greyd};
        sprintf( "%s%d %s%s", $clr, $found_i{$_}, lc( $_ ), $C{end} );
    } grep { $fail_on{$_} } @fail_names;

    print "\n" . join( ', ', @totals ) . "\n";
    exit( ( grep { $fail_on{$_} and $found_i{$_} } @fail_names ) ? 1 : 0 );
}

# #
#   Output › All Checks
# #

printf "\n%s%d ok%s, %s%d missing%s, %s%d skipped%s, %s%d imported%s, %s%d unused%s\n",
    $C{greenm}, $ok_i, $C{end},
    ( $missing_i ? $C{ $REPORT_CLR{MISSING} } : $C{greyd} ), $missing_i, $C{end},
    ( $skipped_i ? $C{ $REPORT_CLR{SKIPPED} } : $C{greyd} ), $skipped_i, $C{end},
    ( $imported_i ? $C{ $REPORT_CLR{FQN} } : $C{greyd} ), $imported_i, $C{end},
    ( $unused_i ? $C{ $REPORT_CLR{UNUSED} } : $C{greyd} ), $unused_i, $C{end};

print join( ', ', map
{
    sprintf( "%s%d %s%s", ( $rule_i{$_} ? $C{ $REPORT_CLR{$_} } : $C{greyd} ), $rule_i{$_}, lc( $_ ), $C{end} )
} qw( USE ISA EXPORT AMPCALL COMPAT PARENS QUOTES OPEN SHELL NETWORK DUPE STRICT ) ) . "\n";

# #
#   Count findings from all checks marked "fail".
#   
#   Exit with 1 (if any were found, or 0 otherwise).
#   When checking several modules, exit code 1 marks this failed.
# #

my $fail_i      = 0;
$fail_i         += $found_i{$_} for grep { $fail_on{$_} } keys %found_i;

exit( $fail_i ? 1 : 0 );
