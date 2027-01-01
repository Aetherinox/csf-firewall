# #
#   @app                ConfigServer Security & Firewall (CSF)
#                       Login Failure Daemon (LFD)
#   @website            https://configserver.dev
#   @docs               https://docs.configserver.dev
#   @download           https://download.configserver.dev
#   @repo               https://github.com/Aetherinox/csf-firewall
#   @copyright          Copyright (C) 2025-2026 Aetherinox
#   @license            GPLv3
#   @updated            12.20.2026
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

## no critic (RequireUseWarnings, ProhibitExplicitReturnUndef, RequireBriefOpen)

# #
#   License › Overview
#   
#   For insiders / sponsorship access, if a license key is not 
#   provided by the user in /etc/csf/csf.conf, then absolutely nothing
#   happens in CSF, not even a request to validate the license.
#   It is disabled by default. CSF should stay separated from 
#   needing any internet access.
#   
#   If a user wishes to get a license for the insiders program, the
#   license can be added to /etc/csf/csf.conf:
#       SPONSOR_LICENSE = "XXXXXXXXX"
#       SPONSOR_RELEASE_INSIDERS = "1"
#   
#   After, the user must restart CSF via 'sudo csf -ra' in order for
#   the license to be checked. 
#   
#   The only task if the license server is to verify that a license
#   exists. No transmission of names, email, or other private info.
#   We don't want to store or log anything. We just want the license
#   server to say:
#       "Yup, that license is valid to whoever".
#   
#   License validation is sent via a header.
#   
#   For the sponsor portal, server returns a one time temp token. The 
#   browser posts the token back to the portal to create a session.
#   This module keeps the token out of the url, registers it for
#   local log redaction (Secrets module)
#   
#   License status check runs in bg.
#   
#   Cache:
#       /var/lib/csf/license.cache                      (0600 root)
#       Store a sha256 fingerprint of the key, not the key itself.
#       No digest module or sha256sum, means no cached key.
#   
#   Server Unreachable:
#       Keep the last result for the same key for a grace period after
#       the last successful check.
# #

# #
#   Declare › Package
# #

package ConfigServer::License;

# #
#   Declare › Use
# #

use strict;
use lib '/usr/local/csf/lib';
use Fcntl ( );
use IO::Select ( );
use POSIX ( );
use ConfigServer::Config ( );
use ConfigServer::URLGet ( );
use ConfigServer::JSON ( );
use ConfigServer::Secrets ( );
use ConfigServer::Sanitize ( );

# #
#   Declare › Version
# #

our $VERSION 	= '16.02';

# #
#   Declare › Constants
#   
#   Shouldn't need to change these.
#   
#   LICENSE_URL         License server api endpoint.
#   PORTAL_URL          Sponsor portal opened from CSF web ui.
#   TRUSTED_DOMAIN_URL  Primary domain CSF communicates with.
#                       License key is only sent here and its subdomains.
#   CACHE_FILE          Cached result from last successful license check.
#   TIMEOUT_FG          Max secs a user waits on license server when
#                       running 'sudo csf --insiders', or the sponsor portal.
#                       Performing normal actions does not make user wait.
#   TIMEOUT_BG          Max secs to wait for the license server with the daily
#                       background recheck ( verify_background() ).
#   RECHECK_TIME        Secs before status() starts a bg recheck.
#   OFFLINE_GRACE_TIME  Max secs a cached valid result is kept when license
#                       server can't be reached. (30 days)
#   RESP_BYTES_MAX      Max bytes read from license server.
#   RESP_LEN_MAX        Max len for message / errors from license server when
#                       responding back from a request. Message is saved to
#                       /var/lib/csf/license.cache. Shows in web ui, or by using
#                       'sudo csf --insiders'.
#   FD_CLOSE_DEF        Fallback default close limit for fds when system limit
#                       can't be read.
#   FD_CLOSE_MAX        Max limit for fd numbers the bf license worker tries 
#                       to close after forking. Releases inherited csf/lfd log
#                       files, locks, sockets, etc, while limiting the close
#                       loop on systems with a high openfile limit.
#   PORTAL_PORTS_MAX    Max len of each port list sent to the portal.
#   READ_CHUNK_BYTES    Num of bytes read at one time from a response by the
#                       license server. Max amount sysread can read in one call.
#   LICENSE_LEN_MAX     Max len of license key.
#                       Min len comes from Secrets module's const:
#                           SECRET_BYTE_MINIMUM
#   LICENSE_HEADER      Header that the license key is sent in.
#                       Alt to sending params in urls (bad)
#   TOKEN_PATH          Path for download server that swaps the license key
#                       for a short period download token. Used for Insiders.
#   TOKEN_TIMEOUT       Max secs to wait for a download token. url_channel()
#                       waits on this before 'sudo csf -u' can start.
#   TOKEN_TTL_MAX       Max secs a download token can last. Anything longer
#                       than 900 is refused.
#   TOKEN_RETRY         Secs that a failed token request is remembered. Allows
#                       the same run in url_channel() but doesn't wait on 
#                       TOKEN_TIMEOUT again.
#   CLOCK_SKEW          Secs a cached timestamp can be head of the system
#                       clock before the cache is ignored.
# #

use constant
{
    LICENSE_URL         => "https://license.configserver.dev/",
    PORTAL_URL          => "https://sponsor.configserver.dev",
    TRUSTED_DOMAIN_URL  => 'configserver.dev',
    CACHE_FILE          => "/var/lib/csf/license.cache",
    TIMEOUT_FG          => 10,
    TIMEOUT_BG          => 30,
    TIMEOUT_FIRST       => 5,
    OFFLINE_RETRY_TIME  => 300,                 # 5 min
    RECHECK_TIME        => 86400,               # 1 day
    OFFLINE_GRACE_TIME  => 30 * 86400,          # 30 day
    RESP_BYTES_MAX      => 1024 * 64,           # 64 KiB
    RESP_LEN_MAX        => 200,
    FD_CLOSE_DEF        => 1024,
    FD_CLOSE_MAX        => 4096,
    PORTAL_PORTS_MAX    => 1000,
    READ_CHUNK_BYTES    => 1024 * 8,            # 8 KiB
    LICENSE_LEN_MAX     => 128,
    LICENSE_HEADER      => 'X-CSF-License',
    TOKEN_PATH          => '/insiders/token',
    TOKEN_TIMEOUT       => 5,
    TOKEN_TTL_MAX       => 900,                 # 15 min
    TOKEN_RETRY         => 300,                 # 5 min
    CLOCK_SKEW          => 300,                 # 5 min
};

# #
#   License › Messages
# #

use constant
{
    MSG_SUCCESS         => "Success",
    MSG_INVALID         => "License Error: License key not valid or is empty",
    MSG_NOKEY           => "License Error: License key not specified via /etc/csf/csf.conf",
    MSG_UNVERIFIED      => "License Error: License key not verified yet; restart csf or run 'csf --insiders'",
    MSG_CHANGED         => "License Error: License key has changed, restart csf or run: 'csf --insiders'",
    MSG_OFFLINE         => "License Error: Could not reach license server; restart csf or run: 'csf --insiders'",
    MSG_EXPIRED         => "License Error: License key could not be reverified within the offline grace period; check that your server can reach '" . LICENSE_URL . "'",
    MSG_NODIGEST        => "License Error: Perl module 'Digest::SHA' or the 'sha256sum' command is required to cache your license key",
    MSG_PORTAL_LICENSE  => "Portal Error: A valid sponsor license is required",
    MSG_PORTAL_DENIED   => "Portal Error: Sponsor portal did not accept your license key",
    MSG_PORTAL_OFFLINE  => "Portal Error: Could not reach '" . PORTAL_URL . "'",
    MSG_PORTAL_RESP     => "Portal Error: Unexpected response from sponsor portal",
    MSG_PORTAL_OPEN     => "Opening sponsor portal, please wait ...",
};

# #
#   License › Interface › Status Emojis
#   
#   Used for CSF web ui.
#   
#   No, a real human is using emojis here. It makes the status stand
#   out better.
#   
#   \x{2705}            ✅  Checkmark       (Success)
#   \x{274C}            ❌  Red Cross       (Failure)
# #

use constant
{
    EMOJI_OK    => "\x{2705}",
    EMOJI_FAIL  => "\x{274C}"
};

# #
#   License › Interface › Labels
#   
#   Labels show in CSF web ui (DisplayUI) via sub json_status().
# #

use constant
{
    LABEL_SPONSOR_YES   => EMOJI_OK . " You are a sponsor",
    LABEL_SPONSOR_NO    => EMOJI_FAIL . " No sponsorship",
    LABEL_INSIDERS_ON   => EMOJI_OK . " Enabled",
    LABEL_INSIDERS_OFF  => EMOJI_FAIL . " Disabled",
};

# #
#   License › Fork Status
#   
#   Used for the detached license worker / license check.
# #

my $bg_started = 0;

# #
#   License › Download Token Cache
#   
#   Remembers download tokens so that a single query to the license
#   server only needs to ask once.
#   
#   Also remembers when a server request failed so that CSF doesn't
#   keep waiting. 
#   
#   Kept in memory only.
# #

my %dl_tokens;

# #
#   License › Insiders › Error
#
#   Str reason why the last update used the 'stable' channel instead
#   of 'insiders'. Keep empty if a request for an insiders release
#   worked, or, is not enabled via:
#       SPONSOR_RELEASE_INSIDERS = "0"
# #

our $INSIDERS_ERR = '';

# #
#   License › Portal › Ports
#   
#   List of port fields within the /etc/csf/csf.conf that will be
#   checked within the CSF sponsor portal.
# #

my @PORTAL_CONFIG_PORTS = qw(
    TCP_IN
    TCP6_IN
    IPV6
);

# #
#   License › Portal › Config Settings
#   
#   List of settings from /etc/csf/csf.conf that will be checked
#   within the CSF sponsor portal.
#   
#   Only the on/off state is checked, no actual string values.
# #

my @PORTAL_CONFIG_KEYS = qw(
    TESTING
    LF_DAEMON
    LF_SPI
    IPV6
    LF_SSHD
    PT_LIMIT
    UI
    UI_ALLOW
    UI_BLOCK_PRIVATE_NET
    UI_CSRF
    UI_USER
    UI_PASS
    RESTRICT_UI
    RESTRICT_SYSLOG
    AUTO_UPDATES
    DEBUG
);

# #
#   License › Paths › Cached License File
#   
#   Reads the cached license file:
#       Eg: /var/lib/csf/license.cache
#   
#   @params     void
#   @return     path            str             Absolute path to cached license file
# #

sub _file_cache
{
    return CACHE_FILE;
}

# #
#   License › Paths › License URL
#   
#   Gets license url
#   
#   @params     void
#   @return     url             str             License api endpoint
# #

sub _license_url
{
    return LICENSE_URL;
}

# #
#   License › Valid Format
#   
#   Check license key before being used.
#   
#   Format check only for license key, does not valiate if license key
#   is really valid. That is done on the license server side (obvious reasons).
# #

sub _license_valid
{
    my ( $lic ) = @_;

    return 0
        if !defined( $lic ) or ref( $lic );

    return ( length( $lic ) >= ConfigServer::Secrets::SECRET_BYTE_MINIMUM( ) and length( $lic ) <= LICENSE_LEN_MAX and $lic =~ /\A[\x{0021}-\x{007E}]+\z/ ) ? 1 : 0;
}

# #
#   License › Options
#   
#   Collect and prep specified license opts.
#   A custom 'license' option can be passed for our tests; or else, 
#   read the SPONSOR_LICENSE setting from csf.conf.
#   
#   Registers a license with the Secrets module if valid.
#   
#   @note       Allows both function and class method calls for
#               compatibility.
#   
#   @usage      Read SPONSOR_LICENSE from csf.conf (no license opt):
#                   my %opts = _opts( );
#   
# #

sub _opts
{
    shift
        if @_% 2;

    my %opts = @_;
    if ( !exists( $opts{license} ) )
    {
        $opts{license} = eval
        {
            ConfigServer::Config->getsingle( 'SPONSOR_LICENSE' )
        };
    }

    $opts{license_invalid} = $opts{license_invalid} ? 1 : 0;

    if ( ref( $opts{license} ) )
    {
        $opts{license}          = '';
        $opts{license_invalid}  = 1;
    }

    $opts{license} = ''
        if !defined( $opts{license} );

    $opts{license} =~ s/^\s+|\s+$//g;
    if ( $opts{license} ne '' and !_license_valid( $opts{license} ) )
    {
        ConfigServer::Secrets::register_secret( 'SPONSOR_LICENSE', $opts{license} );

        $opts{license}          = '';
        $opts{license_invalid}  = 1;
    }

    if ( $opts{license} ne '' )
    {
        ConfigServer::Secrets::register_secret( 'SPONSOR_LICENSE', $opts{license} );
        ConfigServer::Secrets::register_secret( 'SPONSOR_LICENSE', _uri_escape( $opts{license} ) );
    }

    return %opts;
}

# #
#   License › Fingerprint
#   
#   Create a fingerprint; allow CSF to identify which license belongs
#   to a specific cached hash, without storing the license key itself.
#       -   Use Digest::SHA (if perl module available)
#               Could be in a separate pkg on RHEL (perl-Digest-SHA).
#       -   Use 'sha256sum' (if Digest::SHA not available
#   
#   Return empty str if:
#       -   license missing
#       -   Missing Digest:SHA
#       -   Missing sha256sum
#   
#   Empty fingerprint prevents result from being cached.
# #

sub _fingerprint
{
    my ( $lic ) = @_;

    return ''
        if !defined( $lic ) or $lic eq '';

    # #
    #   @note       sudo dnf install perl-Digest-SHA
    # #

    return 'sha256:' . Digest::SHA::sha256_hex( $lic )
        if eval
        {
            require Digest::SHA;
            1;
        };

    # #
    #   Fallback when Digest::SHA missing.
    #   
    #   sha256sum command (coreutils) should be installed on most
    #   Linux servers.
    #   
    #   Key is sent to it on stdin, so it never shows in 'ps'.
    # #

    for my $bin ( '/usr/bin/sha256sum', '/bin/sha256sum' )
    {
        next
            if !-x $bin;

        my $hex = eval
        {
            require IPC::Open2;
            local $SIG{PIPE} = 'IGNORE';
            local $?;

            my $pid     = IPC::Open2::open2( my $OUT, my $IN, $bin );
            my $sent    = print { $IN } $lic;
            my $closed  = close( $IN );

            my $output  = do
            {
                local $/;
                <$OUT>;
            };
            close( $OUT );

            my $waited  = waitpid( $pid, 0 );
            my $exit    = $?;

            ( $sent and $closed and $waited == $pid and $exit == 0
                and defined( $output ) and $output =~ /\A([0-9a-f]{64})  -\n?\z/ ) ? $1 : undef;
        };

        return 'sha256:' . $hex
            if $hex;
    }

    return '';
}

# #
#   License › Clean String
#   
#   Clean chars before using the str.
#   
#   @usage      my $clean = _clean( " Error:\tbad <value>\n\x{0000}\x{263A} " );
#                   >   "Error: bad value"
#   
#   @params     str             str|undef       Message to clean
#   @return     str             str             Cleaned msg
# #

sub _clean
{
    my ( $str ) = @_;

    $str = ''
        if !defined( $str );

    $str =~ s/[^\x{0020}-\x{007E}]+/ /g;    # replace anything except A-Z, 0-9, space, and punct (with 1 space)
    $str =~ s/[<>]//g;                      # remove '<>' brackets
    $str =~ s/\s{2,}/ /g;                   # replace multiple spaces (with 1 space)
    $str =~ s/^\s+|\s+$//g;                 # remove spaces from ends of str

    return substr( $str, 0, RESP_LEN_MAX );
}

# #
#   License › Uri › Escape
#   
#   Prep text tht will be used in a url:
#       -   Keep:       a-z A-Z 0-9 - . _ ~
#       -   Replace:    everything else › %XX 
#                       eg: space => %20
#                           + => %2B
#                           @ => %40
#   
#   @usage      my $esc = _uri_escape( 'license key+1@csf.dev' );
#                   >   license%20key%2B1%40csf.dev
#   
#               my $esc = _uri_escape( 'ABC-123_test.csf~key' );
#                   >   ABC-123_test.csf~key
#   
#   @params     str             str             Text to esc
#   @return     str             str             Text safe for use in url
# #

sub _uri_escape
{
    my ( $str ) = @_;
    $str =~ s/([^A-Za-z0-9\-._~])/sprintf( '%%%02X', ord( $1 ) )/ge;

    return $str;
}

# #
#   License › URL › Trusted Origin
#   
#   License key is only ever sent to hosts defined in
#   TRUSTED_DOMAIN_URL, and over https via the default port.
#   
#   Any other url never gets the key.
# #

sub _url_origin_trusted
{
    my ( $url ) = @_;

    return ''
        if !defined( $url ) or ref( $url );

    my ( $host, $port ) = $url =~ m{\Ahttps://([A-Za-z0-9.-]+)(?::(\d{1,5}))?(?:[/?#]|\z)}i;
    return ''
        if !defined( $host ) or ( defined( $port ) and $port != 443 );

    $host           = lc( $host );
    my $domain      = TRUSTED_DOMAIN_URL;

    return ( $host eq $domain or $host =~ /\A[a-z0-9-]+(?:\.[a-z0-9-]+)*\.\Q$domain\E\z/ ) ? "https://$host" : '';
}

# #
#   License › URL › Remove Params
#   
#   Remove query params by name (any letter casing works), while
#   keeping the rest of the params in order.
#   
#   Deletes params from a url before CSF adds its own params, avoids
#   the same param being duplicated.
#   
#   Deletes 'license=' param to prevent it from being in a url.
# #

sub _url_strip_params
{
    my ( $url, @params ) = @_;

    # #
    #   $url_base   Everything before questionmark
    #               Eg: https://configserver.dev/f?license=old&name=random&Channel=stable =>
    #                       https://configserver.dev/f
    # #

    my ( $url_base, $url_query ) = split( /\?/, $url, 2 );
    return $url
        if !defined( $url_query );

    my %params_drop = map { lc( $_ ) => 1 } @params;
    my @params_keep = grep
    {
        my ( $name )    = split( /=/, $_, 2 );
        $name           = defined( $name ) ? $name : '';
        $name           =~ s/%([0-9A-Fa-f]{2})/chr( hex( $1 ) )/ge;     # %6Cicense => license

        $_ ne '' and !$params_drop{ lc( $name ) };
    } split( /&/, $url_query );

    return @params_keep ? $url_base . '?' . join( '&', @params_keep ) : $url_base;
}

# #
#   License › URL › Managed Params
#   
#   Remove old license params before creating the new url
#   
#   Remove from every url:
#       channel, license, dl_token
#   
#   Removed on configserver.dev urls only:
#       api, key        Download server treats these as license key.
#                       Left alone if passed on other domains.
#   
#   Keep api and key on other domains because they may be used
#   for something else.
# #

sub _url_managed_params
{
    my ( $url ) = @_;

    my @params_rm   = qw( channel license dl_token );
    my $domain      = TRUSTED_DOMAIN_URL;

    my ( $host ) = ( defined( $url ) and !ref( $url ) )
        ? $url =~ m{\Ahttps?://([A-Za-z0-9.-]+)(?::\d{1,5})?(?:[/?#]|\z)}i
        : ( );

    push( @params_rm, qw( api key ) )
        if defined( $host ) and ( lc( $host ) eq $domain or lc( $host ) =~ /\A[a-z0-9-]+(?:\.[a-z0-9-]+)*\.\Q$domain\E\z/ );

    return @params_rm;
}

# #
#   License › URL › Insiders Download Token
#   
#   Swap license key for a download token that only survives for a
#   short period of time.
#   
#   When insiders release downloaded, pass '?dl_token=' instead of
#   the actual license key. 
#   
#   Tokens and other secrets are ran through redaction, however, if
#   for whatever reason, one does leak into the logs, the token
#   expires quickly, and the license key is never sent to logs at all.
#   
#   Token cached per license + server, reused until 30s before it
#   expires. Only cached if a fingerprint can be created via
#   Digest::SHA or sha256sum.
#   
#   Two keys never share the same cached token.
#   
#   Return ''; default to stable channel if:
#       -   Url not trusted
#       -   License server can't be reached
#       -   Server has no token support
# #

sub _insiders_token
{
    my ( $url, $lic, $cfg ) = @_;

    $INSIDERS_ERR = '';

    if ( !_license_valid( $lic ) )
    {
        $INSIDERS_ERR = MSG_INVALID;
        return '';
    }

    # #
    #   Only trust https
    # #

    my $origin = _url_origin_trusted( $url );
    if ( $origin eq '' )
    {
        $INSIDERS_ERR = 'Insiders: Download url not secure (https): [ ' . TRUSTED_DOMAIN_URL . ' ]; license key not sent';
        return '';
    }

    # #
    #   Server recently failed a request, don't wait on it again
    # #

    my $failed = $dl_tokens{ 'fail|' . $origin };
    if ( $failed and $failed->{until} > time )
    {
        $INSIDERS_ERR = $failed->{error};
        return '';
    }

    # #
    #   Cache only when Digest::SHA or sha256sum created fingerprint
    # #

    my $fp      = _fingerprint( $lic );
    my $cache   = $fp ne '' ? $fp . '|' . $origin : '';
    my $hit     = $cache ne '' ? $dl_tokens{ $cache } : undef;

    return $hit->{token}
        if $hit and $hit->{until} > time;

    my ( $status, $resp, $code ) = _urlget_fetch( _urlget( ref( $cfg ) eq 'HASH' ? $cfg : undef ), $origin . TOKEN_PATH, TOKEN_TIMEOUT,
    {
        headers =>
        {
            LICENSE_HEADER( )   => $lic,
            'Accept'            => 'application/json',
        },
        body    => '',
    } );

    if ( $status or !$code or $code != 200 )
    {
        $INSIDERS_ERR = 'Insiders: Could not get download token from ' . $origin . ( $code ? " ( http $code )" : ': ' . _clean( ConfigServer::Secrets::redact_obj_str( defined( $resp ) ? $resp : '' ) ) );

        $dl_tokens{ 'fail|' . $origin } =
        {
            until => time + TOKEN_RETRY, error => $INSIDERS_ERR
        };

        return '';
    }

    my $data = eval
    {
        local $SIG{__DIE__};
        local $SIG{__WARN__} = sub { };
        ConfigServer::JSON::decode_json( $resp )
    };

    my $msg         = ( ref( $data ) eq 'HASH' and ref( $data->{message} ) eq 'HASH' ) ? $data->{message} : {};
    my $token       = ( defined( $msg->{token} ) and !ref( $msg->{token} ) ) ? $msg->{token} : '';
    my $ttl         = ( defined( $msg->{expires_in} ) and !ref( $msg->{expires_in} ) and $msg->{expires_in} =~ /\A\d{1,6}\z/ ) ? $msg->{expires_in} : 0;

    if ( $token !~ /\A[A-Za-z0-9_-]{40,400}\z/ or $ttl < 60 or $ttl > TOKEN_TTL_MAX )
    {
        $INSIDERS_ERR = 'Insiders: Received unexpected download token response from ' . $origin;
        $dl_tokens{ 'fail|' . $origin } =
        {
            until => time + TOKEN_RETRY, error => $INSIDERS_ERR
        };
        return '';
    }

    delete( $dl_tokens{ 'fail|' . $origin } );

    ConfigServer::Secrets::register_secret( 'INSIDERS_TOKEN', $token );

    # #
    #   Stop using token 30s before the server says its about to
    #   expire. (Safety margin)
    #   
    #   5 minute token, usable for 270s
    # #

    $dl_tokens{ $cache } =
    {
        token => $token, until => time + $ttl - 30      # 30s safety margin
    } if $cache ne '';

    return $token;
}

# #
#   License › URL › Channel › All
#   
#   Append 'stable' or 'insiders' release channel to a url.
#   
#   Use 'stable' channel as default.
#   Use 'insiders' channel when:
#       -   SPONSOR_RELEASE_INSIDERS = "1";                 (csf.conf)
#       -   Valid license key in /etc/csf/csf.conf
#       -   Url is in TRUSTED_DOMAIN_URL, and server issued a
#           download token.
#   
#   License key NEVER put in the url. Insiders urls have a dl_token 
#   that expires after a short duration. If token can't be generated,
#   stable channel is used, output a failure reason for the user.
#   
#   Keeps other url opts and fragments. Any params that this sub
#   adds, will first be removed, to prevent the param being added
#   twice.
#   
#   Force insiders to use SSL (https)
# #

sub url_channel
{
    my ( $url, $cfg ) = @_;

    my $channel     = 'stable';
    my $token       = '';

    $INSIDERS_ERR   = '';

    if (
        ref( $cfg ) eq 'HASH'
        and defined( $cfg->{SPONSOR_RELEASE_INSIDERS} )
        and !ref( $cfg->{SPONSOR_RELEASE_INSIDERS} )
        and $cfg->{SPONSOR_RELEASE_INSIDERS} eq '1'
    )
    {
        my $lic = defined( $cfg->{SPONSOR_LICENSE} ) && !ref( $cfg->{SPONSOR_LICENSE} ) ? $cfg->{SPONSOR_LICENSE} : '';
        $lic    =~ s/^\s+|\s+$//g;

        # #
        #   Missing / bad key, use stable channel, give user a reason
        #   why insiders couldn't be used.
        # #

        $INSIDERS_ERR = $lic eq '' ? MSG_NOKEY : MSG_INVALID;
        if ( _license_valid( $lic ) )
        {
            $INSIDERS_ERR = '';

            # #
            #   Register two versions of the secret, just to be safe.
            #       1. Regular license key
            #       2. Url encoded license key
            # #

            ConfigServer::Secrets::register_secret( 'SPONSOR_LICENSE', $lic );
            ConfigServer::Secrets::register_secret( 'SPONSOR_LICENSE', _uri_escape( $lic ) );

            # #
            #   Requires a insiders token; no token forces stable channel
            # #

            ( my $https = $url )    =~ s{^http://}{https://}i;
            $token                  = _insiders_token( $https, $lic, $cfg );

            if ( $token ne '' )
            {
                $channel    = 'insiders';
                $url        = $https;
            }
        }
    }

    my $frag    = '';
    $frag       = $1 if $url =~ s/(#.*)\z//s;

    $url        = _url_strip_params( $url, _url_managed_params( $url ) );

    my $sep     = ( index( $url, '?' ) >= 0 ) ? '&' : '?';
    my $query   = 'channel=' . $channel;

    $query     .= '&dl_token=' . $token
                    if $channel eq 'insiders';

    return ( $url . $sep . $query . $frag, $channel );
}

# #
#   License › URL › Channel › Insiders
#   
#   Append 'insiders' release channel to a url.
#   
#   Use 'stable' channel as default.
#   Use 'insiders' channel when:
#       -   SPONSOR_RELEASE_INSIDERS = "1";         (csf.conf)
#       -   Valid license key in /etc/csf/csf.conf
#       -   Url is in TRUSTED_DOMAIN_URL, and server issued a download
#           token.
#   
#   License key NEVER put in the url. Insiders urls have a dl_token 
#   that expires after a short duration. If a token can't be generated,
#   stable channel is used and a reason is output for the user.
#   
#   Keeps other url opts and fragments. Any params that this sub
#   adds, will first be removed, to prevent the param being added
#   twice.
#   
#   Force insiders to use SSL (https)
# #

sub url_channel_insiders
{
    my ( $url, $cfg ) = @_;

    $INSIDERS_ERR = '';

    return ( $url, 0 )
        if ref( $cfg ) ne 'HASH'
        or !defined( $cfg->{SPONSOR_RELEASE_INSIDERS} )
        or $cfg->{SPONSOR_RELEASE_INSIDERS} ne '1';

    my $lic     = ( defined( $cfg->{SPONSOR_LICENSE} ) and !ref( $cfg->{SPONSOR_LICENSE} ) ) ? $cfg->{SPONSOR_LICENSE} : '';
    $lic        =~ s/^\s+|\s+$//g;

    # #
    #   Missing / bad key, use stable channel, give user a reason
    #   why insiders couldn't be used.
    # #

    if ( !_license_valid( $lic ) )
    {
        $INSIDERS_ERR = $lic eq '' ? MSG_NOKEY : MSG_INVALID;
        return ( $url, 0 );
    }

    # #
    #   Register two versions of the secret, just to be safe.
    #       1. Regular license key
    #       2. Url encoded license key
    # #

    ConfigServer::Secrets::register_secret( 'SPONSOR_LICENSE', $lic );
    ConfigServer::Secrets::register_secret( 'SPONSOR_LICENSE', _uri_escape( $lic ) );

    # #
    #   Requires a insiders token; no token forces stable channel
    # #

    ( my $https = $url )    =~ s{^http://}{https://}i;
    my $token               = _insiders_token( $https, $lic, $cfg );

    return ( $url, 0 )
        if $token eq '';

    my $frag    = '';
    $frag       = $1
                    if $https =~ s/(#.*)\z//s;

    $https      = _url_strip_params( $https, _url_managed_params( $https ) );
    my $sep     = ( index( $https, '?' ) >= 0 ) ? '&' : '?';

    return ( $https . $sep . 'channel=insiders&dl_token=' . $token . $frag, 1 );
}

# #
#   License › URL › Redact
#
#   Replace secrets / license keys with '[REDACTED]' before url is
#   logged or displayed, via ConfigServer::Secrets package
# #

sub url_redact
{
    my ( $url ) = @_;
    return ConfigServer::Secrets::redact_obj_url_replace( $url );
}

# #
#   License › JSON › Bool
#   
#   Convert values returned by json decoder into Perl bools.
#   
#   Supports json bool objects, scalarref, num, and text values:
#       "true"
#       "false"
# #

sub _json_bool
{
    my ( $v ) = @_;

    return undef
        if !defined( $v );

    $v = ${$v}
        if ref( $v ) eq 'SCALAR';

    return undef
        if ref( $v ) and ref( $v ) !~ /Boolean/i;

    return 1
        if "$v" =~ /\A(?:1|true)\z/i;

    return 0
        if "$v" =~ /\A(?:0|false)\z/i;

    return undef;
}

# #
#   License › Json › Parse Response
#
#   Read json resp returned by the license server. Return license
#   status and message.
#   
#   Return undef and an empty message when the json is invalid or
#   does not have message data.
#   
#   Response must have:
#       { "message": { "valid": true, "response": "Success" } }
# #

sub _json_parse
{
    my ( $resp ) = @_;

    my $data = eval
    {
        local $SIG{__DIE__};
        ConfigServer::JSON::decode_json( $resp )
    };

    return ( undef, '' )
        if ref( $data ) ne 'HASH' or ref( $data->{message} ) ne 'HASH';

    my $is_valid    = _json_bool( $data->{message}{valid} );
    my $msg         = $data->{message}{response};
    $msg            = '' if !defined( $msg ) or ref( $msg );

    return ( $is_valid, $msg );
}

# #
#   License › Build Data
#   
#   Prepares a license check result for display in the CSF web ui.
#   Adds the license, insiders status, message, and other details.
#   Adds labels:
#       -   Valid
#       -   Invalid
#       -   Enabled
#   
#   Does not check the actual license key.
#
#   @params     valid           int             License validity
#               message         str|undef       License status message
#               nfo             hashref|undef   Verification or cache info
#               insiders        str|undef       SPONSOR_RELEASE_INSIDERS value
#   @return     data            hashref         Normalized license status data
# #

sub _data_build
{
    my ( $is_valid, $msg, $nfo, $insiders ) = @_;

    $is_valid   = $is_valid ? 1 : 0;
    $msg        = '' if !defined( $msg ) or ref( $msg );
    $nfo        = {} if ref( $nfo ) ne 'HASH';

    my $is_valid_insiders   = ( $is_valid and defined( $insiders ) and !ref( $insiders ) and $insiders eq '1' ) ? 1 : 0;
    return {
        valid               => $is_valid,
        insiders            => $is_valid_insiders,
        status_label        => $is_valid ? 'OK' : 'Failed',
        license_label       => $is_valid ? 'Valid' : 'Invalid',
        insiders_label      => $is_valid_insiders ? 'Enabled' : 'Disabled',
        message             => $msg,
        message_label       => $msg ? $msg : '-',
        info                => $nfo,
    };
}

# #
#   License › Cache › Read
#
#   Read the last saved license result from the cached file.
#   
#   Ignore the cache if it's missing, invalid, or has a check time
#   too long ahead, which is controlled by CLOCK_SKEW.
#   
#   Makes CSF check the license again instead of trusting results
#   with the wrong time.
# #

sub _cache_read
{
    my %cache;

    open( my $IN, '<', _file_cache( ) )
        or return undef;

    if ( !CORE::flock( $IN, Fcntl::LOCK_SH() ) )
    {
        close( $IN );
        return undef;
    }

    while ( my $line = <$IN> )
    {
        $line =~ s/[\r\n]+$//;

        next
            if $line !~ /^(\w+)=(.*)$/;

        $cache{$1} = $2;
    }

    close( $IN );

    return undef
        if !defined( $cache{fingerprint} )
        or $cache{fingerprint} !~ /\Asha256:[0-9a-f]{64}\z/
        or !defined( $cache{valid} )
        or $cache{valid} !~ /\A[01]\z/
        or !defined( $cache{checked} )
        or $cache{checked} !~ /\A\d+\z/
        or ( defined( $cache{attempted} ) and $cache{attempted} !~ /\A\d+\z/ );

    $cache{attempted}   = 0 if !defined( $cache{attempted} );

    # #
    #   Ahead of the clock, ignore so that status() rechecks.
    # #

    my $limit = time + CLOCK_SKEW;
    return undef
        if $cache{checked} > $limit or $cache{attempted} > $limit;

    $cache{message}     = _clean( $cache{message} );
    $cache{error}       = _clean( $cache{error} );

    return \%cache;
}

# #
#   License › Cache › Write
#   
#   Save latest license result to cache file.
#   
#   Cleans the saved value and writes to private temp file. Replace
#   current cache only after the temp file has been written
#   successfully.
#   
#   If it fails, remove temp file, keep current cache.
#   
#   @params     data            hashref         Key / value pairs to store
#   @return     status          int             License write status
#                                                   1           Write successful
#                                                   0           Write failed
# #

sub _cache_write
{
    my ( $data ) = @_;

    my $tmp = _file_cache( ) . ".tmp.$$";
    return 0
        if !defined( $data->{fingerprint} ) or $data->{fingerprint} eq '';

    unlink( $tmp );
    sysopen( my $OUT, $tmp, Fcntl::O_WRONLY() | Fcntl::O_CREAT() | Fcntl::O_EXCL(), 0600 )
        or return 0;

    my $ok = 1;
    foreach my $key ( sort keys %{$data} )
    {
        next
            if $key !~ /^\w+$/;

        my $v   = defined( $data->{$key} ) ? $data->{$key} : '';
        $v      =~ s/[\x00-\x1F\x7F]+/ /g;

        # #
        #   Key = value
        # #

        $ok = 0
            if !print( $OUT "$key=$v\n" );
    }

    if ( !close( $OUT ) or !$ok or !rename( $tmp, _file_cache( ) ) )
    {
        unlink( $tmp );
        return 0;
    }

    return 1;
}

# #
#   License › CSF Version
#   
#   Read first line of CSF installed version file:
#       /etc/csf/version.txt
#   
#   Keep up to 32 approved chars:
#       0-9 a-z A-Z . _ -
#   
#   Return 'unknown' if version.txt file can't be read or has bad
#   chars.
#   
#   @usage      my $version = _csf_version( );
#                   >   16.02
#   
#   @params     void
#   @return     version         str             CSF ver or 'unknown'
# #

sub _csf_version
{
    my $ver = '';

    if ( open( my $IN, '<', '/etc/csf/version.txt' ) )
    {
        my $line = <$IN>;
        close( $IN );

        $ver = $line
            if defined( $line );
    }

    $ver =~ s/[^0-9A-Za-z._-]//g;
    $ver = substr( $ver, 0, 32 );

    return $ver ne '' ? $ver : 'unknown';
}

# #
#   License › URLGet
#   
#   Create URLGet obj to contact license server.
#   
#   Settings will be used from /etc/csf/csf.conf:
#           URLGET = "1"
#               1 = HTTP::Tiny
#               2 = LWP::UserAgent
#               3 = curl/wget
#           URLPROXY = ""
#   
#   @usage      Two ways to provide settings:
#               1.  Read URLGET and URLPROXY from /etc/csf/csf.conf:
#                   my $uget = _urlget( );
#   
#               2.  Use custom values instead of csf.conf:
#                   my $uget = _urlget( { URLGET => 1, URLPROXY => 'http://proxy.configserver.dev:8080' });
#   
#   @note       Use 'HTTP::Tiny' when the selected 'LWP' method is not
#               available.
#   
#   @params     cfg             hashref|undef   (Optional) Loaded csf.conf settings
#   @return     urlget          obj             ConfigServer::URLGet obj
# #

sub _urlget
{
    my ( $cfg )  = @_;

    my $method      = $cfg ? $cfg->{URLGET}   : eval { ConfigServer::Config->getsingle( 'URLGET' ) };
    my $proxy       = $cfg ? $cfg->{URLPROXY} : eval { ConfigServer::Config->getsingle( 'URLPROXY' ) };
    my $version     = _csf_version( );

    my $uget        = ConfigServer::URLGet->new( $method, "csf/$version", $proxy );
    $uget           = ConfigServer::URLGet->new( 1, "csf/$version", $proxy )
                        if !defined( $uget );

    return $uget;
}

# #
#   License › URLGet › Fetch
#   
#   Run license req in a separate process using URLGet()
#   
#   Stop req and any curl/wget process if it does not finish
#   within allowed time.
# #

sub _urlget_fetch
{
    my ( $uget, $url, $timeout, $post ) = @_;
    
    my ( $READ, $WRITE );

    pipe( $READ, $WRITE )
        or return ( 1, "Unable to create pipe: $!", 0 );

    my $pid = fork( );
    if ( !defined( $pid ) )
    {
        close( $READ );
        close( $WRITE );

        return ( 1, "Unable to fork: $!", 0 );
    }

    # #
    #   Process: Request
    #   
    #   Request license url, send status and resp back to waiting proc.
    # #

    if ( $pid == 0 )
    {
        close( $READ );
        setpgrp( 0, 0 );

        local $SIG{__DIE__};
        my ( $status, $resp, $code ) = eval
        {
            ref( $post ) eq 'HASH'
                ? $uget->post( $url, { %{$post}, timeout => $timeout } )
                : $uget->urlget( $url )
        };

        ( $status, $resp, $code ) = ( 1, "$@", 0 )
            if $@;

        $status     = $status ? 1 : 0;
        $code       = ( defined( $code ) and $code =~ /\A\d{1,3}\z/ ) ? $code : 0;
        $resp       = '' if !defined( $resp );
        $resp       = substr( $resp, 0, RESP_BYTES_MAX );

        my $out     = "$status $code\n$resp";
        my $offset  = 0;

        while ( $offset < length( $out ) )
        {
            my $written = syswrite(
                $WRITE,
                $out,
                length( $out ) - $offset,
                $offset,
            );

            if ( !defined( $written ) )
            {
                next
                    if $!{EINTR};

                last;
            }

            last
                if $written == 0;

            $offset += $written;
        }

        close( $WRITE );
        POSIX::_exit( 0 );
    }

    # #
    #   Process: Waiting
    #   
    #   Read request result until it's complete or time runs out.
    # #

    close( $WRITE );

    my $select      = IO::Select->new( $READ );
    my $timeout_at  = time + $timeout;
    my $buff        = '';
    my $eof         = 0;

    while ( ( my $remains = $timeout_at - time ) > 0 )
    {
        my @is_ready = $select->can_read( $remains );
        if ( !@is_ready )
        {
            next
                if $!{EINTR};

            last;
        }

        my $read_bytes = sysread( $READ, $buff, READ_CHUNK_BYTES, length( $buff ) );
        if ( !defined( $read_bytes ) )
        {
            next
                if $!{EINTR};

            last;
        }

        if ( $read_bytes == 0 )
        {
            $eof = 1;
            last;
        }

        last
            if length( $buff ) > RESP_BYTES_MAX + 16;
    }

    close( $READ );
    kill( 'KILL', -$pid );
    kill( 'KILL', $pid );
    waitpid( $pid, 0 );

    return ( 1, "License server did not respond within $timeout seconds", 0 )
        if !$eof;

    # #
    #   Separate request status from response.
    #   
    #   First line has status (0, 1) and http code. Everything after
    #   the first line has a server resp or err msg.
    #   
    #   Eg 1:
    #       $buff_head      = '0 200'
    #       $buff_resp      = '{"message":{"valid":true,"response":"Success"}}'
    #   
    #   Eg 2:
    #       $buff_head      = '1 0'
    #       $buff_resp      = 'Unable to download from license server'
    # #

    my ( $buff_head, $buff_resp )       = split( /\n/, $buff, 2 );
    my ( $buff_status, $buff_code )     = ( defined( $buff_head ) and $buff_head =~ /\A([01]) (\d{1,3})\z/ ) ? ( $1, $2 ) : ( );

    return ( 1, "Empty response from license check", 0 )
        if !defined( $buff_status );

    return ( $buff_status, defined( $buff_resp ) ? $buff_resp : '', $buff_code );
}

# #
#   License › Status › Cache
#   
#   Return license status saved in local cache, without waiting on
#   external csf license server. Cached:
#       /var/lib/csf/license.cache
#   
#   Start bg license check worker when:
#       -   No saved results currently exist
#       -   Saved / cached result belongs to another license key
#       -   Last check / attempt older than RECHECK_TIME (1d)
#   
#   Return the cached/saved result immediately while bg check is
#   running.
# #

sub status
{
    my %opts        = _opts( @_ );
    my $lic         = $opts{license};

    # #
    #   Key failed _license_valid(); don't recheck, it'll just fail
    #   the same way again.
    # #

    return ( 0, MSG_INVALID, {} )
        if $opts{license_invalid};

    return ( 0, MSG_NOKEY, {} )
        if $lic eq '';

    my $fp = _fingerprint( $lic );
    return ( 0, MSG_NODIGEST, {} )
        if $fp eq '';

    my $cache   = _cache_read( );
    my $now     = time;

    # #
    #   First Check for key
    #   
    #   No cache yet, or the cache belongs to a different key (key just
    #   added or changed?).
    #   
    #   Check now so that the first page load shows the real result.
    #   
    #   Short timeout; verify() writes to cache, so every page reload
    #   after this one reads it.
    # #

    if ( !$cache or $cache->{fingerprint} ne $fp )
    {
        my ( $is_valid, $msg, $nfo ) = verify( %opts, timeout => TIMEOUT_FIRST );
        return ( $is_valid ? 1 : 0, $msg, $nfo );
    }

    # #
    #   Cached result for this key exists; recheck in bg when:
    #       -   Last check older than RECHECK_TIME (1d)
    #       -   Last attempt was offline, and OFFLINE_RETRY_TIME (5m) has passed
    # #

    my $last = $cache->{attempted} > $cache->{checked} ? $cache->{attempted} : $cache->{checked};

    verify_background( %opts )
        if ( $now - $last ) > RECHECK_TIME
        or ( !$cache->{checked} and ( $now - $cache->{attempted} ) > OFFLINE_RETRY_TIME );

    return ( 0, MSG_EXPIRED, { %{$cache}, valid => 0, message => MSG_EXPIRED } )
        if $cache->{valid} and OFFLINE_GRACE_TIME > 0 and ( $now - $cache->{checked} ) > OFFLINE_GRACE_TIME;

    return ( $cache->{valid} ? 1 : 0, $cache->{message}, $cache );
}

# #
#   License › Status › Data
#   
#   Read saved license result and return it as a hash.
#   
#   Could start a background license check if saved result is bad,
#   old, missing.
# #

sub status_data
{
    my %opts = _opts( @_ );

    my ( $is_valid, $msg, $nfo ) = status( %opts );
    return _data_build( $is_valid, $msg, $nfo, $opts{insiders} );
}

# #
#   License › Status › Cached
#   
#   Read result of last license check from cache only.
#   Does not contact license server, no bg check.
#   Use for sponsor / license check for web elements.
#   
#   Return invalid:
#       -   No license key, or key bad format
#       -   No cache yet, or cache belongs to diff key
#       -   Cached result invalid
#       -   Last successful check older than OFFLINE_GRACE_TIME (30d)
#   
#   @usage      my $data = ConfigServer::License::status_cached(
#                   license     => $config{SPONSOR_LICENSE},
#                   insiders    => $config{SPONSOR_RELEASE_INSIDERS},
#               );
#                   >   $data->{valid}      1 / 0
#                   >   $data->{insiders}   1 / 0
#   
#   @params     opts                hash            License opts; see status_data( )
#   @return     data                hashref         Same keys as status_data( )
# #

sub status_cached
{
    my %opts    = _opts( @_ );
    my $lic     = $opts{license};

    return _data_build( 0, MSG_INVALID, {}, $opts{insiders} )
        if $opts{license_invalid};

    return _data_build( 0, MSG_NOKEY, {}, $opts{insiders} )
        if $lic eq '';

    my $fp = _fingerprint( $lic );
    return _data_build( 0, MSG_NODIGEST, {}, $opts{insiders} )
        if $fp eq '';

    my $cache = _cache_read( );
    return _data_build( 0, ( $cache ? MSG_CHANGED : MSG_UNVERIFIED ), {}, $opts{insiders} )
        if !$cache or $cache->{fingerprint} ne $fp;

    return _data_build( 0, MSG_EXPIRED, $cache, $opts{insiders} )
        if $cache->{valid} and OFFLINE_GRACE_TIME > 0 and ( time - $cache->{checked} ) > OFFLINE_GRACE_TIME;

    return _data_build( $cache->{valid}, $cache->{message}, $cache, $opts{insiders} );
}

# #
#   License › JSON › Status
#   
#   Read saved license status, return it as json for the web
#   interface.
#   
#   Could start a background license check when saved result is
#   bad, missing, old
#   
#   Response includes:
#       License status, insiders status, response msg, text label
# #

sub json_status
{
    my $data = status_data( @_ );

    my $license_text    = $data->{valid} ? LABEL_SPONSOR_YES : LABEL_SPONSOR_NO . ( $data->{message} ne '' ? ": $data->{message}" : '' );
    my $insiders_text   = $data->{insiders} ? LABEL_INSIDERS_ON : LABEL_INSIDERS_OFF;
    my $json            = ConfigServer::JSON::encode_json(
                        {
                            licenseValid    => $data->{valid} ? \1 : \0,
                            insidersFlag    => $data->{insiders} ? \1 : \0,
                            licenseMsg      => $data->{message},
                            licenseText     => $license_text,
                            insidersText    => $insiders_text,
                        });

    return _json_escape( $json );
}

# #
#   License › Json › Escape
#   
#   Prep json text; places text inside web script.
#   
#   Escape html chars <, >, and &; prevent them from being seen as
#   web code.
#   
#   Accept json stored as decoded chars or utf8 bytes.
# #

sub _json_escape
{
    my ( $json ) = @_;

    utf8::decode( $json )
        if !utf8::is_utf8( $json );

    $json =~ s/([^\x{0000}-\x{007F}])/_json_escape_u( ord( $1 ) )/ge;   # replace non ascii chars ( 'café' => 'caf\u00E9' )
    $json =~ s/</\\u003C/g;                                             # esc html opening bracket '<'
    $json =~ s/>/\\u003E/g;                                             # esc html closing bracket '>'
    $json =~ s/&/\\u0026/g;                                             # esc html &amp; '&'

    return $json;
}

# #
#   License › Json › Escape › Unicode
#   
#   Convert char num into json \uXXXX format.
#   
#   Numbers:
#       0 - 65535           One escape val
#       65536+              Two escape val
# #

sub _json_escape_u
{
    my ( $code ) = @_;

    # #
    #   Convert char nums below 65536 into 4 digit json esc.
    #       169 => \u00A9
    # #

    my $esc_templ = '\\u%04X';
    return sprintf( $esc_templ, $code )
        if $code < 0x10000;             # \u0000 - \uFFFF (0 - 65535)

    $code -= 0x10000;

    return sprintf( $esc_templ . $esc_templ, 0xD800 + ( $code >> 10 ), 0xDC00 + ( $code & 0x03FF ) );
}

# #
#   License › Verify › Live
#   
#   Check license with license server.
#   
#   Save new result when server replies to a request. If the server
#   can't be reached, use the saved/cached result for the license key.
#   
#   A saved (and valid) result, becomes invalid when its last 
#   successful check is older than OFFLINE_GRACE_TIME (30d)
#   
#   Called by sub { verify_background( ) and verify_data( ) }
# #

sub verify
{
    my %opts    = _opts( @_ );
    my $lic     = $opts{license};

    # #
    #   Use custom $opts{timeout}; or use constant TIMEOUT_FG (10s)
    # #

    my $timeout     = ( defined( $opts{timeout} ) and $opts{timeout} =~ /^\d+$/ and $opts{timeout} > 0 )
                        ? $opts{timeout}
                        : TIMEOUT_FG;

    # #
    #   Key failed _license_valid(); never sent to license server.
    #   Leave cache alone, it will use the last valid key it had.
    # #

    return ( 0, MSG_INVALID,
    {
        reachable   => 0,
        cached      => 0,
        checked     => 0,
        error       => ''
    } ) if $opts{license_invalid};

    # #
    #   No license key; remove old cache, return 'no license' result.
    # #

    if ( $lic eq '' )
    {
        unlink( _file_cache( ) );
        return ( 0, MSG_NOKEY,
        {
            reachable   => 0,
            cached      => 0,
            checked     => 0,
            error       => ''
        } );
    }

    # #
    #   Use custom $opts{urlget}; or create new obj
    # #

    my $uget    = $opts{urlget} || _urlget( $opts{config} );
    my $fp      = _fingerprint( $lic );
    my $now     = time;

    # #
    #   Request: Send License Check
    #   
    #   Ask license server if the key is valid. Key sent in header,
    #   not in the web addr (url).
    #   
    #   This method ensures keys aren't caught up in logfiles,
    #   and also not found in commands such as 'ps'.
    #       (keys are redacted using Secrets module anyway)
    #   
    #   If the server tries to send the req somewhere else, do not
    #   follow it. Reject large responses
    # #

    my ( $status, $resp, $code ) = _urlget_fetch( $uget, _license_url( ), $timeout,
    {
        headers =>
        {
            LICENSE_HEADER( )   => $lic,
            'Accept'            => 'application/json',
        },
        body    => '',
    } );

    # #
    #   Request: Server Can't Send Request
    #   
    #   If server has no way to make https requests; AND curl is not 
    #   installed, AND perl is missing the modules required for https.
    #   
    #   Don't allow CSF to fall back to an unsafe method.
    #   
    #   Tell user what to install to fix.
    #   
    #   This counts the same as the license server being offline; the
    #   last saved result keeps working for 30d (OFFLINE_GRACE_TIME)
    # #

    if ( $status and !$code and defined( $resp ) and $resp =~ /https support not installed|HTTP::Tiny not installed|curl not found/ )
    {
        $resp = 'Cannot send the license check from this server; install curl, or the Perl modules IO::Socket::SSL and Net::SSLeay';
    }

    # #
    #   Response: Request Answered
    #   
    #   License server answers with syntax:
    #       { message: { valid } }
    #   
    #   200     registered      valid: true
    #   400     bad format      valid: false
    #   404     not registered  valid: false
    #   
    #   Any other status (eg: 429, 5xx) means that the server is 
    #   having a stroke and something went wrong. The server can't give
    #   us a response to the key being valid, so it treats this as
    #   the server being offline. The saved/cached result is used.
    #   
    #   undef $code with $status 0 = older URLGet object, treat as 200.
    # #

    my ( $is_valid, $msg )  = ( undef, '' );
    my $http = ( defined( $code ) and $code =~ /\A\d+\z/ and $code > 0 ) ? $code : ( $status ? 0 : 200 );
    if ( $http == 200 or $http == 400 or $http == 404 )
    {
        ( $is_valid, $msg ) = _json_parse( $resp );
        $status             = 0;

        # #
        #   Code not '200, doesn't approve a key ($is_valid=0), in case
        #   there's a bug with the response, use as failsafe.
        # #

        # $http = 404;
        if ( $http != 200 and $is_valid )
        {
            $is_valid   = 0;
            $msg        = '';
        }
    }
    else
    {
        $status = 1;
        $resp   = "License server answered http: [ $http ]"
                    if $http;
    }

    ( $status, $resp ) = ( 1, "Unexpected response from license server" )
        if !$status and !defined( $is_valid );

    # #
    #   Response: Unreachable / Offline
    #   
    #   Use prev cached/saved result, if that cached result matches
    #   the same license key it was generated from
    # #

    if ( $status )
    {
        # #
        #   If for some reason, the licenes key gets parroted back to the
        #   user, ensure it's redacted.
        # #

        my $err                 = _clean( ConfigServer::Secrets::redact_obj_str( $resp ) );
        my $cached_key_prev     = _cache_read( );

        # #
        #   Expire prev cached/saved (valid) license key, if last
        #   successful check is older than the allowed period:
        #       OFFLINE_GRACE_TIME (30d)
        # #

        if ( $cached_key_prev and $cached_key_prev->{fingerprint} eq $fp and $cached_key_prev->{checked} )
        {
            if ( $cached_key_prev->{valid} and OFFLINE_GRACE_TIME > 0 and ( $now - $cached_key_prev->{checked} ) > OFFLINE_GRACE_TIME )
            {
                $cached_key_prev->{valid}       = 0;
                $cached_key_prev->{message}     = MSG_EXPIRED;
            }

            $cached_key_prev->{attempted}       = $now;
            $cached_key_prev->{error}           = $err;
            my $cached                          = _cache_write( $cached_key_prev );

            # #
            #   Return prev valid / invalid result
            # #

            return ( $cached_key_prev->{valid} ? 1 : 0, $cached_key_prev->{message}, { %{$cached_key_prev}, reachable => 0, cached => $cached } );
        }

        # #
        #   No prev result exists for the license key.
        #   Save and return ofline result
        # #

        my %data =
        (
            fingerprint     => $fp,
            valid           => 0,
            checked         => 0,
            attempted       => $now,
            message         => MSG_OFFLINE,
            error           => $err,
        );

        my $cached = _cache_write( \%data );
        return ( 0, MSG_OFFLINE,
        {
            %data,
            reachable       => 0,
            cached          => $cached
        } );
    }

    # #
    #   Response: Reachable
    #   
    #   All went good. Save / return new fetched license result.
    #   Add secrets redaction as a precaution in case something
    #   like the license key is parroted back
    # #

    $msg    = _clean( ConfigServer::Secrets::redact_obj_str( $msg ) );
    $msg    = $is_valid ? MSG_SUCCESS : MSG_INVALID
                    if $msg eq '';

    my %data =
    (
        fingerprint     => $fp,
        valid           => $is_valid,
        checked         => $now,
        attempted       => $now,
        message         => $msg,
        error           => '',
    );

    my $cached = _cache_write( \%data );
    return (
        $is_valid,
        $msg,
        {
            %data,
            reachable   => 1,
            cached      => $cached
        }
    );
}

# #
#   License › Verify › Data
#   
#   Check license key, return current status of it. Calls sub
#   { verify() }, puts the details in a hash.
# #

sub verify_data
{
    my %opts = _opts( @_ );

    my ( $valid, $msg, $nfo )   = verify( %opts );
    my $lic                     = $opts{license};

    $nfo = {}
        if ref( $nfo ) ne 'HASH';

    # #
    #   License server can't be reached
    # #

    if ( $lic ne '' and !$nfo->{reachable} )
    {
        my $err = $nfo->{error} || 'unknown error';

        # #
        #   Existing saved result (valid); too old to keep using it
        # #
    
        if ( $msg eq MSG_EXPIRED )
        {
            $msg = MSG_EXPIRED . " (license server unreachable: [ $err ])";
        }

        # #
        #   Use result from last successful license check
        # #

        elsif ( $nfo->{checked} )
        {
            $msg = "License server unreachable: [ $err ]; using last result from " . localtime( $nfo->{checked} );
        }

        # #
        #   No prev successful license check found
        # #
    
        else
        {
            $msg = "License server unreachable: [ $err ]";
        }
    }

    # #
    #   License result couldn't be saved to cache
    # #

    if ( $lic ne '' and !$nfo->{cached} )
    {
        $msg .= " (warning: result could not be saved to " . _file_cache( ) . ")";
    }

    return _data_build( $valid, $msg, $nfo, $opts{insiders} );
}

# #
#   License › Verify › Background Process
#   
#   Start detacted bg process, checks license without making CSF hang
#   or the user wait. Return after worker starts.
#   
#   Can only start one worker from the current process. Lock file 
#   stops worker from running multiple license checks at a time.
#       /var/lib/csf/license.cache.lock
# #

sub verify_background
{
    my %opts = _opts( @_ );

    return 0
        if $bg_started;

    # #
    #   Key failed _license_valid(); don't recheck, keep the cache
    # #

    return 0
        if $opts{license_invalid};

    if ( $opts{license} eq '' )
    {
        unlink( _file_cache( ) );
        return 0;
    }

    # #
    #   Create first child proc
    # #

    my $pid = fork( );
    return 0
        if !defined( $pid );

    # #
    #   Wait for first child proc to create bg worker
    # #

    if ( $pid )
    {
        waitpid( $pid, 0 );

        return 0
            if $? != 0;

        $bg_started = 1;
        return 1;
    }

    # #
    #   First child; detach from current sess, create bg worker
    # #

    POSIX::setsid( );
    my $worker = fork( );

    # #
    #   Bg worker failed to be created
    # #

    POSIX::_exit( 1 )
        if !defined( $worker );

    # #
    #   First child no longer needed after creating worker
    # #

    POSIX::_exit( 0 )
        if $worker;

    # #
    #   Detact bg worker; move to root dir, don't wait on worker
    # #

    chdir( '/' );
    open( STDIN,    '<', '/dev/null' );
    open( STDOUT,   '>', '/dev/null' );
    open( STDERR,   '>', '/dev/null' );

    # #
    #   How many open files sys allows.
    #   Use default (1024) when sys value can't be read.
    #   
    #   Limit max fd worker checks (4096)
    # #

    my $fd_close_max = eval
    {
        POSIX::sysconf( POSIX::_SC_OPEN_MAX( ) )
    } || FD_CLOSE_DEF;

    $fd_close_max = FD_CLOSE_MAX
        if $fd_close_max > FD_CLOSE_MAX;

    POSIX::close( $_ ) for 3 .. $fd_close_max - 1;

    # #
    #   Run one license check in bg at a time.
    #   
    #   Exit if another check has control over the lock file. If not,
    #   run license check and then exit.
    # #

    my $nofollow = eval
    {
        Fcntl::O_NOFOLLOW( )
    } || 0;

    # #
    #   Open the license cache's lock file. Exit if lock file can't
    #   be opened.
    # #

    my $_cache_lock;
    sysopen( $_cache_lock, _file_cache( ) . '.lock', Fcntl::O_WRONLY( ) | Fcntl::O_CREAT( ) | $nofollow, 0600 )
        or POSIX::_exit( 0 );

    # #
    #   Run one bg license check at a time. Exit when another proc 
    #   already has the lock:
    #       /var/lib/csf/license.cache.lock
    # #

    CORE::flock( $_cache_lock, Fcntl::LOCK_EX( ) | Fcntl::LOCK_NB( ) )
        or POSIX::_exit( 0 );

    $0 = 'CSF License Check';

    eval
    {
        verify(
            %opts,
            timeout => ( $opts{timeout} || TIMEOUT_BG )
        )
    };

    POSIX::_exit( 0 );
}

# #
#   License › Portal › Url
#   
#   Build sponsor portal url from PORTAL_URL and path.
#   
#   @usage      my $url = _portal_url( '/api/session' );
#                   >   https://sponsor.configserver.dev/api/session
#   
#   @params     path            str             Path starting with '/'
#   @return     url             str             Full portal url
# #

sub _portal_url
{
    my ( $path ) = @_;
    return PORTAL_URL . $path;
}

# #
#   License › Portal › Enabled
#   
#   Check if sponsor portal button should be shown in CSF webui.
#   Uses saved license status, never contacts sponsor portal.
#   
#   Could start a background license check if saved result is bad,
#   missing, old
#   
#   @usage      Use SPONSOR_LICENSE from csf.conf:
#                   my $show = ConfigServer::License::portal_enabled( );
#   
#               Use Custom Settings:
#                   my $show = ConfigServer::License::portal_enabled( license => $cfg{SPONSOR_LICENSE} );
#   
#   @params     opts            hash            License opts; see status( )
#   @return     enabled         int             Portal Enabled
#                                                   0           Hide button
#                                                   1           License valid
# #

sub portal_enabled
{
    my ( $is_valid ) = status( @_ );
    return $is_valid ? 1 : 0;
}

# #
#   License › Portal › Ports › List
#   
#   Get / clean the port list from csf.conf (TCP_IN, TCP6_IN); before
#   it's sent to the sponsor portal for tests.
#       -   Port range 1 - 65535
#       -   Max of 1000 chars (About 200-300 ports on avg)
#       -   CSF csf.conf specifies a range of ports using ':'.
#           Sponsor portal specifies a range using '-'.
#       -   Comma separated
#
#   @usage      my $list = _portal_ports_list( '22,80, 443,30000:35000,abc,0' );
#                   >   22,80,443,30000-35000
#
#   @params     port_list       str             Comma separated ports / ranges
#   @return     list            str             Cleaned list; '' if none
# #

sub _portal_ports_list
{
    my ( $port_list ) = @_;

    my ( %seen, @ports );
    for my $port ( split( /,/, defined( $port_list ) ? $port_list : '' ) )
    {
        $port =~ s/^\s+|\s+$//g;
        next
            if $port !~ /\A(\d{1,5})(?:[:-](\d{1,5}))?\z/;

        # #
        #   Validate port / port range, remove dupes.
        #       port start - port end
        # #

        my $port_s = $1 + 0;
        my $port_e = defined( $2 ) ? $2 + 0 : $port_s;

        next
            if $port_s < 1 or $port_e > 65535 or $port_s > $port_e;

        my $port_out = ( $port_s == $port_e ) ? $port_s : "$port_s-$port_e";
        next
            if $seen{ $port_out }++;

        push( @ports, [ $port_s, $port_e, $port_out ] );
    }

    my $port_out = '';
    for my $port ( sort { $a->[ 0 ] <=> $b->[ 0 ] or $a->[ 1 ] <=> $b->[ 1 ] } @ports )
    {
        my $port_next = ( $port_out eq '' ) ? $port->[ 2 ] : "$port_out,$port->[2]";
        last
            if length( $port_next ) > PORTAL_PORTS_MAX;

        $port_out = $port_next;
    }

    return $port_out;
}

# #
#   License › Portal › Ports
#   
#   Open ports from /etc/csf/csf.conf, sent to the portal, so that
#   the port check can compare what CSF allows, with what the
#   internet can reach.
#   
#   Only port nums are sent, no IPs, hosts, etc.
#   
#   'TCP6_IN' only sent to portal when /etc/csf/csf.conf is set:
#       IPV6 = "1"
#
#   @usage      Use csf.conf:
#                   my $ports = _portal_ports( );
#
#               Use loaded config:
#                   my $ports = _portal_ports( \%cfg );
#                       >   { tcp_in => '20,21,22,2077-2078', tcp6_in => '22,80,443' }
#
#   @params     cfg             hashref|undef   (Optional) Loaded CSF config
#   @return     ports_tcp       hashref         Cleaned ports list
#                   tcp_in      str                 TCP_IN
#                   tcp6_in     str                 TCP6_IN; only when IPV6 = 1
# #

sub _portal_ports
{
    my ( $cfg ) = @_;

    my %conf;
    for my $k ( @PORTAL_CONFIG_PORTS )
    {
        $conf{ $k } = $cfg ? $cfg->{ $k } : eval
        {
            ConfigServer::Config->getsingle( $k )
        };

        $conf{ $k } = ''
            if !defined( $conf{ $k } ) or ref( $conf{ $k } );
    }

    my %ports_tcp = ( tcp_in => _portal_ports_list( $conf{TCP_IN} ) );
    $ports_tcp{tcp6_in} = _portal_ports_list( $conf{TCP6_IN} )
        if $conf{IPV6} =~ /\A\s*1\s*\z/;

    return \%ports_tcp;
}

# #
#   License › Portal › Insiders
#   
#   Send 'SPONSOR_RELEASE_INSIDERS' from /etc/csf/csf.conf to portal,
#   update check also looks to see if there is a newer version of CSF
#   from the insiders channel.
#
#   @usage      Use csf.conf:
#                   my $insiders = _portal_insiders( );
#
#               Use loaded config:
#                   my $insiders = _portal_insiders( \%cfg );
#                       >   1
#
#   @params     cfg             hashref|undef   (Optional) Loaded CSF config
#   @return     insiders        int             Insiders setting status
#                                                   0           Disabled
#                                                   1           Enabled
# #

sub _portal_insiders
{
    my ( $cfg ) = @_;

    my $v = $cfg ? $cfg->{SPONSOR_RELEASE_INSIDERS} : eval
    {
        ConfigServer::Config->getsingle( 'SPONSOR_RELEASE_INSIDERS' )
    };
    return ( defined( $v ) and !ref( $v ) and $v =~ /\A\s*1\s*\z/ ) ? 1 : 0;
}

# #
#   License › Portal › Config
#   
#   This sub deals with the on/off state of settings in
#   /etc/csf/csf.conf that will be sent to the portal.
#   
#   These deal with features such as the 'Config Check'; which will
#   warn users when certain settings may be risky for their server.
#   
#   Only nums are sent to the portal. 
#   
#   @note       UI_USER and UI_PASS are never sent to the server. To
#               check the security of these, use an internal / local
#               process.
#   
#   @warn       If changing these config names; MUST be changed in
#               csf-sponsor portal server.
# #

sub _portal_config
{
    my ( $cfg ) = @_;

    my %conf;
    for my $k ( @PORTAL_CONFIG_KEYS )
    {
        $conf{ $k } = $cfg ? $cfg->{ $k } : eval
        {
            ConfigServer::Config->getsingle( $k )
        };

        $conf{ $k } = ''
            if !defined( $conf{ $k } ) or ref( $conf{ $k } );

        $conf{ $k } =~ s/^\s+|\s+$//g;
    }

    # #
    #   $on         "1"
    #   $num        Whole number 1 - 9
    #   $range      Whole num within port_s - port_e (otherwise -1 / unknown)
    # #

    my $on          = sub { return $_[ 0 ] eq '1' ? 1 : 0 };
    my $num         = sub { return $_[ 0 ] =~ /\A\d{1,9}\z/ ? $_[ 0 ] + 0 : 0 };
    my $range       = sub { return ( $_[ 0 ] =~ /\A\d{1,9}\z/ and $_[ 0 ] >= $_[ 1 ] and $_[ 0 ] <= $_[ 2 ] ) ? $_[ 0 ] + 0 : -1 };
    my $weak        = ( $conf{UI_USER} eq 'username' or $conf{UI_PASS} eq 'password' or length( $conf{UI_PASS} ) < 8 ) ? 1 : 0;

    # #
    #   @warn       If changing these config names; MUST be changed in
    #               csf-sponsor portal server.
    # #

    return {
        testing                 => $on->( $conf{TESTING} ),
        lf_daemon               => $on->( $conf{LF_DAEMON} ),
        lf_spi                  => $on->( $conf{LF_SPI} ),
        ipv6                    => $on->( $conf{IPV6} ),
        lf_sshd                 => $num->( $conf{LF_SSHD} ) > 0 ? 1 : 0,
        pt_limit                => $num->( $conf{PT_LIMIT} ) > 0 ? 1 : 0,
        ui                      => $on->( $conf{UI} ),
        ui_block_private_net    => $on->( $conf{UI_BLOCK_PRIVATE_NET} ),
        ui_csrf                 => $on->( $conf{UI_CSRF} ),
        ui_allow                => $on->( $conf{UI_ALLOW} ),
        ui_weak_login           => $weak,
        restrict_ui             => $range->( $conf{RESTRICT_UI}, 0, 2 ),
        restrict_syslog         => $range->( $conf{RESTRICT_SYSLOG}, 0, 3 ),
        auto_updates            => $on->( $conf{AUTO_UPDATES} ),
        debug                   => $conf{DEBUG} =~ /\A\d{1,9}\z/ ? ( $conf{DEBUG} > 5 ? 5 : $conf{DEBUG} + 0 ) : -1,
    };
}

# #
#   License › Portal › Session
#   
#   Request a one time signin token from sponsor portal.
#   
#   License key only sent to the server in a auth header. Browser
#   only gets one time token, which the sponsor portal switches out
#   for a session cookie.
#   
#   If request is bad, returns:
#       { "error": "<message>" }                (http 4xx / 5xx)
# #

sub portal_session
{
    my %opts        = _opts( @_ );
    my $lic         = $opts{license};

    # #
    #   License must already be valid in the license cache:
    #       /var/lib/csf/license.cache
    #   
    #   Have status() read cached result; start bg refresh (if needed)
    # #

    my ( $is_valid, $status_msg ) = status( %opts );
    return ( 0, MSG_PORTAL_LICENSE . ( $status_msg ne '' ? " ($status_msg)" : '' ), {} )
        if !$is_valid;

    my $timeout = ( defined( $opts{timeout} ) and $opts{timeout} =~ /^\d+$/ and $opts{timeout} > 0 )
                    ? $opts{timeout}
                    : TIMEOUT_FG;

    my $uget = $opts{urlget} || _urlget( $opts{config} );
    my ( $status, $resp, $code ) = _urlget_fetch( $uget, _portal_url( '/api/session' ), $timeout,
    {
        headers =>
        {
            'Authorization'     => "Bearer $lic",
            'Accept'            => 'application/json',
            'Content-Type'      => 'application/json',
        },
        body => ConfigServer::JSON::encode_json(
        {
            csf_version         => _csf_version( ),
            ports               => _portal_ports( $opts{config} ),
            insiders            => _portal_insiders( $opts{config} ),
            config              => _portal_config( $opts{config} ),
        } ),
    } );

    # #
    #   Request failed before the portal returned a http status
    # #

    return ( 0, MSG_PORTAL_OFFLINE . ': ' . _clean( ConfigServer::Secrets::redact_obj_str( $resp ) ), {} )
        if !$code;

    my $data = eval
    {
        local $SIG{__DIE__};
        local $SIG{__WARN__} = sub { };     # bad json handled below
        ConfigServer::JSON::decode_json( $resp )
    };

    $data = {}
        if ref( $data ) ne 'HASH';

    # #
    #   Portal returned with http err
    # #

    if ( $status or $code != 200 )
    {
        my $err = ( defined( $data->{error} ) and !ref( $data->{error} ) )
                    ? _clean( ConfigServer::Secrets::redact_obj_str( $data->{error} ) )
                    : '';

        my $msg     = ( $code == 401 or $code == 403 ) ? MSG_PORTAL_DENIED : "Portal Error: http $code";
        $msg        .= " ( $err )"
                        if $err ne '';

        return ( 0, $msg, {} );
    }

    # #
    #   Validate one time token returned from the portal.
    #   
    #   Token:  32-256 chars
    # #

    my $token = ( defined( $data->{token} ) and !ref( $data->{token} ) ) ? $data->{token} : '';
    return ( 0, MSG_PORTAL_RESP, {} )
        if $token !~ /\A[A-Za-z0-9_-]{32,256}\z/;

    ConfigServer::Secrets::register_secret( 'PORTAL_TOKEN', $token );

    return ( 1, MSG_PORTAL_OPEN,
    {
        action  => _portal_url( '/auth' ),
        token   => $token,
    } );
}

# #
#   License › Portal › Html
#   
#   Html for the CSF web ui page opened by the sponsor 'Portal'
#   button ( new tab ).
#   
#   Success:    Form posts one time token to the portal and submits.
#               No token in url / history / ref header.
#   Failure:    Err message.
#   
#   @usage      Use SPONSOR_LICENSE from csf.conf:
#                   print ConfigServer::License::portal_html( );
#   
#               Use Custom Settings:
#                   print ConfigServer::License::portal_html( license => $cfg{SPONSOR_LICENSE}, config => \%cfg );
#   
#   @params     opts            hash            License opts; see portal_session( )
#   @return     html            str             Html for the web ui
# #

sub portal_html
{
    my ( $ok, $msg, $sess ) = portal_session( @_ );

    # #
    #   No valid license key
    #   
    #   Send user to sponsor portal homepage. The page will explain what
    #   the sponsor program is, and how to get a license key.
    # #

    if ( !$ok and index( $msg, MSG_PORTAL_LICENSE ) == 0 )
    {
        my $url     = ConfigServer::Sanitize::html_escape( PORTAL_URL );
        my $text    = ConfigServer::Sanitize::html_escape( $msg );

        return <<"END_HTML";
<div class='bs-callout bs-callout-warning'>$text</div>
<p>Redirecting to <a href='$url' rel='noreferrer'>$url</a> ...</p>
<script>
( window.top || window ).location.replace( '$url' );
</script>
END_HTML
    }

    return "<div class='bs-callout bs-callout-danger'>" . ConfigServer::Sanitize::html_escape( $msg ) . "</div>\n"
        if !$ok;

    my $action  = ConfigServer::Sanitize::html_escape( $sess->{action} );
    my $token   = ConfigServer::Sanitize::html_escape( $sess->{token} );
    my $text    = ConfigServer::Sanitize::html_escape( $msg );

    return <<"END_HTML";
<div class='bs-callout bs-callout-info'>$text</div>
<form id='csf-portal' method='post' action='$action' rel='noreferrer'>
    <input type='hidden' name='token' value='$token'>
    <noscript><button type='submit' class='btn btn-default'>Continue</button></noscript>
</form>
<script>
( function( )
{
    const meta      = document.createElement( 'meta' );
    meta.name       = 'referrer';
    meta.content    = 'no-referrer';
    document.head.appendChild( meta );

    document.getElementById( 'csf-portal' ).submit( );
})();
</script>
END_HTML
}


1;
