# #
#   @app                ConfigServer Security & Firewall (CSF)
#                       Login Failure Daemon (LFD)
#   @website            https://configserver.dev
#   @docs               https://docs.configserver.dev
#   @download           https://download.configserver.dev
#   @repo               https://github.com/Aetherinox/csf-firewall
#   @copyright          Copyright (C) 2025-2026 Aetherinox
#   @license            GPLv3
#   @updated            12.22.2026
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
#   
#   @commands       Check module for syntax errors:
#                       sudo perl -I. -c ConfigServer/Colors.pm
# #

## no critic (RequireUseWarnings)

# #
#   Colors › Overview
#   
#   Terminal color table used by:
#       ConfigServer::Logger        terminal log output
#       ConfigServer::CloudFlare    terminal output
#       ConfigServer::DebugLocal    STDERR debug output
#       ConfigServer::CheckIP       test output
#       csf.pl / csget.pl           terminal output
#   
#   Colors only returned when output is in terminal. If output goes to
#   file, pipe, cron mail, or cwp control panel, colors should be
#   removed / excluded in the output.
#   
#   This module also honors the env variable NO_COLOR, when it is set
#   to any non empty value.
#   
#   @ref        https://no-color.org
# #

# #
#   Declare › Package
# #

package ConfigServer::Colors;

# #
#   Declare › Use
# #

use strict;

# #
#   Declare › Version
# #

our $VERSION = '16.04';

# #
#   Colors › Map
#   
#   @ref        https://gist.github.com/fnky/458719343aabd01cfb17a3a4f7296797
# #

my %MAP_COLORS =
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
#   Colors › Enabled
#   
#   Check if clrs should be used.
#   
#   @usage      my $clr_enabled = ConfigServer::Colors::enabled( );                 # STDOUT
#               my $clr_enabled = ConfigServer::Colors::enabled( \*STDERR );        # STDERR
#   
#   @params     fh              glob|undef      (Optional) Filehandle text printed to; (def: STDOUT)
#   @return     enabled         int             Color status
#                                                   1           Terminal, or CSF_COLOR envvar set; use clrs
#                                                   0           Not terminal, or NO_COLOR envvar set
# #

sub enabled
{
    my ( $fh ) = @_;

    $fh = \*STDOUT
        if !defined( $fh );

    return 0
        if defined( $ENV{NO_COLOR} ) and $ENV{NO_COLOR} ne '';

    # #
    #   Set by bash installer global.sh. Saves output to file,
    #   then shows it in terminal. Clrs must stay on
    # #

    return 1
        if defined( $ENV{CSF_COLOR} ) and $ENV{CSF_COLOR} ne '';

    return ( -t $fh ) ? 1 : 0;
}

# #
#   Colors › Get
#   
#   Returns clr table.
#   
#   Are empty strings if clrs are turned off.
#       "$C{bluel}text$C{end}"  =>  "text"
#   
#   @usage      my %C = %{ ConfigServer::Colors::colors( ) };               # STDOUT
#               my %C = %{ ConfigServer::Colors::colors( \*STDERR ) };      # STDERR
#   
#   @params     fh              glob|undef      (Optional) Filehandle text printed to; (def: STDOUT)
#   @return     colors          hashref         Color name => escape seq
#                                               '' if clr not enabled
# #

sub colors
{
    my ( $fh ) = @_;

    return { %MAP_COLORS }
        if enabled( $fh );

    return { map { $_ => '' } keys %MAP_COLORS };
}

1;
