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
#   @updated            12.12.2026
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

## no critic (RequireUseWarnings, ProhibitExplicitReturnUndef, ProhibitMixedBooleanOperators, RequireBriefOpen)

# #
#   Declare › Package
# #

package ConfigServer::URLGet;

# #
#   Declare › Use
# #

use strict;
use warnings;
use lib '/usr/local/csf/lib';
use Fcntl ( );
use Carp ( );
use IPC::Open3 ( );
use ConfigServer::Config ( );
use ConfigServer::Logger ( );
use ConfigServer::Secrets ( );

# #
#	URLGet › Declare › Version
# #

our $VERSION 	= '16.02';

# #
#	URLGet › Declare › Config
# #

my $config		= ConfigServer::Config->loadconfig();
my %config 		= $config->config();

# #
#	URLGet › Declare › Generic
# #

$SIG{PIPE} 		= 'IGNORE';

# #
#	URLGet › Declare › Settings
#	
#	GET_METHOD
#       1       HTTP::Tiny          Perl module     (default)
#       2       LWP::UserAgent      Perl module
#       3       curl/wget           set location at bottom of /etc/csf/csf.conf
#	
#	GET_AGENT
#		Useragent passed in URLGet requests
#	
#	GET_PROXY
#       Users can define proxy using Linux env vars:
#           all_proxy           Default proxy for http and https
#           http_proxy          Proxy for http requests
#           https_proxy         Proxy for https requests
#           no_proxy            No proxy; host connects directly
#   
#       CSF includes the csf.conf setting 'URLPROXY'; also for 
#       defining a proxy.
#           URLPROXY = "http://proxy:8080"  Use csf proxy
#           URLPROXY = ""                   No csf proxy
#   
#       POST requests ignore Linux env var proxy settings. URLPROXY
#       has priority. GET requests may still use Linux env for proxy.
#   
#       HTTP::Tiny calls the 'all_proxy' setting 'proxy'
#   
#   @ref        https://perldoc.perl.org/5.42.0/HTTP%3A%3ATiny
#               https://everything.curl.dev/usingcurl/proxies/env.html
# #

my $GET_METHOD          = 1;
my $GET_AGENT           = "ConfigServer $VERSION";
my $GET_PROXY           = "";

# #
#	URLGet › Declare › Constants
#   
#   Should be no reason to change these.
#   
#   GET_URL_LEN_MAX
#       Max len allowed per url passed to URLGet
#   
#   GET_TIMEOUT_CONNECT
#       Http client timeout (secs)
#   
#   GET_TIMEOUT_ALARM
#       Overall perl alarm protection (secs)
#   
#   GET_TIMEOUT_DEFAULT
#       Default timeout duration (secs)
#   
#   POST_RESP_BYTES_MAX
#       Max bytes accepted in a post( ) response
#   
#   GET_VERIFY_SSL
#       Some servers may have issues updating CSF or contacting
#       websites with this setting enabled.
#   
#       Turning it off makes curl skip cert checks (-k). 
#       HTTP::Tiny, LWP, and wget fall back to their defaults.
#   
#           0       disabled: HTTP::Tiny uses version default
#                   curl uses -k
#           1       Enabled: HTTP::Tiny verify_SSL => 1, curl without -k
#       
#       @note       LWP and wget always verify SSLs (default).
# #

use constant
{
    GET_URL_LEN_MAX         => 2048,
    GET_TIMEOUT_CONNECT     => 300,
    GET_TIMEOUT_ALARM       => 600,
    GET_TIMEOUT_DEFAULT     => 120,
    POST_RESP_BYTES_MAX     => 1024 * 1024,         # 1 MiB
    GET_VERIFY_SSL          => 1,
};

# #
#	URLGet › Redact Secrets
#	
#	Redact secrets using Secrets module.
#	
#   @params     text            str         Url or text to redact
#   @return     text            str         Redacted text
# #

sub _redact
{
    my ( $text ) = @_;

    return ''
        if !defined( $text ) or $text eq '';

    return ConfigServer::Secrets::redact_obj_str( $text );
}

# #
#	URLGet › Temp File › Open
#   
#   Create new empty temp file to download into.
#   
#   Remove any existing file contents, then create new file.
#   Does not follow symlinks. Fails if something else recreates
#   the path inbetween the process.
#   
#   @note       Prevent attacker from planting a link that root could
#               write over.
#   
#   @params     path            str             Tmp file path
#   @return     fh              handle|undef    Tmp file handle
#                                                   handle      Open for writing
#                                                   undef       Failed to create
# #

sub _tmp_open
{
    my ( $path ) = @_;

    unlink( $path );

    my $nofollow = eval
    {
        Fcntl::O_NOFOLLOW( )
    } || 0;

    sysopen( my $fh, $path, Fcntl::O_WRONLY( ) | Fcntl::O_CREAT( ) | Fcntl::O_EXCL( ) | $nofollow, 0666 )
        or return;

    return $fh;
}

# #
#	URLGet › Timeout › Limit
#   
#   How many seconds the request can run.
#   
#   @params     timeout         int|undef   Req timeout (secs)
#               default         int         Def limit (secs)
#   @return     limit           int         Seconds
# #

sub _timeout_limit
{
    my ( $timeout, $default ) = @_;

    return ( defined( $timeout ) and $timeout =~ /^\d+$/ and $timeout > 0 and $timeout < $default )
        ? $timeout
        : $default;
}

# #
#	URLGet › Timeout › Remaining
#   
#   Figure out remaining time on current request.
#   
#   If HTTP::Tiny or LWP fail, the same request will trigger curl/wget.
#   Subtract the time already used up so the request stays within
#   the limit
#   
#   @params     timeout         int|undef   Timeout
#               started         int         time() when req started
#   @return     remaining       int|undef   Tme remaining (secs)
#                                               undef           no timeout
# #

sub _timeout_remains
{
    my ( $timeout, $started ) = @_;

    return undef
        if !defined( $timeout ) or $timeout !~ /^\d+$/ or $timeout <= 0;

    return $timeout - ( time - $started );
}

# #
#	URLGet › Method › HTTP::Tiny (1)
#   
#   Request url using HTTP::Tiny. Fall back to curl/wget if request
#   fails.
#                   
#   @params     url             str             url to request
#               file            str|undef       (Optional) Path to save resp to
#                                                   undef       Return resp body
#               quiet           int|undef       (Optional) Hide progress output
#                                                   0           Show Progress
#                                                   1           Quiet Progress
#   @return     status          int             Response status
#                                                   0           Success
#                                                   1           Fail
#               text            str             Response body, saved file path, err msg
# #

sub _method_tiny
{
    my ( $url, $file, $quiet, $limit ) = @_;

    my $status      = 0;
    my $timeout     = _timeout_limit( $limit, GET_TIMEOUT_ALARM );
    my $started     = time;

    # #
    #   Empty $proxy disables all_proxy
    #   
    #   HTTP::Tiny may still use http_proxy, https_proxy, or no_proxy
    #   from Linux env var
    # #

    my $proxy = ( defined( $GET_PROXY ) and $GET_PROXY ne "" ) ? $GET_PROXY : undef;

    my %opts =
    (
        'agent'     => $GET_AGENT,
        'timeout'   => _timeout_limit( $limit, GET_TIMEOUT_CONNECT ),
        'proxy'     => $proxy,
    );
    
    # #
    #   Force certificate checks when GET_VERIFY_SSL = "1"
    #   
    #   @note       Older versions of HTTP::Tiny ( pre v0.083 | 2023-06-11 )
    #               do not set 'verify_SSL = 1' by default. (CVE-2023-31486)
    #   
    #   @ref        https://metacpan.org/dist/HTTP-Tiny/changes
    # #

    $opts{verify_SSL} = 1
        if GET_VERIFY_SSL;

    my $res;
    my $text;
    my $agent = HTTP::Tiny->new( %opts );

    ( $status, $text ) = eval
    {
        local $SIG{__DIE__} = undef;
        local $SIG{'ALRM'}  = sub
        {
            die "Download timeout after $timeout seconds \n"
        };
    
        alarm( $timeout );

        if ( $file )
        {
            local $|=1;

            my $expect_len;
            my $bytes_received  = 0;
            my $percent         = 0;
            my $percent_prog    = 0;
    
            my $OUT = _tmp_open( "$file.tmp" )
                or return ( 1, "Unable to create $file.tmp: $!" );

            flock ( $OUT, Fcntl::LOCK_EX( ) );
            binmode ( $OUT );

            $res = $agent->request( 'GET', $url,
            {
                data_callback => sub
                {
                    my( $chunk, $res ) = @_;
                    $bytes_received += length( $chunk );
    
                    if ( !defined $expect_len )
                    {
                        $expect_len = $res->{headers}->{ 'content-length' } or 0;
                    }
    
                    if ( $expect_len )
                    {
                        my $percent = int( 100 * $bytes_received / $expect_len );
                        if ( ( int( $percent / 5 ) == $percent / 5 ) and ( $percent != $percent_prog ) and !$quiet )
                        {
                            print "...$percent\%\n";
                            $percent_prog = $percent;
                        }
                    }
                    else
                    {
                        if ( ! $quiet )
                        {
                            print "."
                        }
                    }
    
                    print $OUT $chunk;
                }
            });

            close ( $OUT );
            if ( ! $quiet )
            {
                print "\n"
            }
        }
        else
        {
            $res = $agent->request( 'GET', $url );
        }

        alarm( 0 );

        if ( $res->{success} )
        {
            if ( $file )
            {
                rename ( "$file.tmp", "$file" )
                    or return ( 1, "Unable to rename file [ $file.tmp ] to $file: $!" );

                return ( 0, $file );
            }
            else
            {
                return ( 0, $res->{content} );
            }
        }
        else
        {
            my $reason                      = $res->{reason};
            if ( $res->{status} == 599 )    { $reason = $res->{content} }

            my $time_remains = _timeout_remains( $limit, $started );
            return ( 1, "Download timeout after $timeout seconds" )
                if defined( $time_remains ) and $time_remains <= 0;

            ( $status, $text )              = _method_curlwget( $url, $file, $quiet, $reason, $time_remains );
            return ( $status, $text );
        }
    };

    alarm( 0 );

    if ( $@ )
    {
        return ( 1, $@ )
    }

    # #
    #   An empty response body must not be reported as a successful download;
    #   otherwise the caller replaces the existing list with an empty one.
    # #

    if ( defined $text and length $text )
    {
        return ( $status, $text );
    }
    return ( 1, "Empty response received from server" );
}

# #
#	URLGet › Method › LWP::UserAgent (2)
#   
#   Request url using LWP::UserAgent. Fall back to curl/wget if request fails.
#                   
#   @params     url             str             url to req
#               file            str|undef       (Optional) Path to save resp to
#                                                   undef       Return resp body
#               quiet           int|undef       (Optional) Hide progress output
#                                                   0           Show Progress
#                                                   1           Quiet Progress
#   @return     status          int             Response status
#                                                   0           Success
#                                                   1           Fail
#               text            str             Response body, saved file path, err msg
# #

sub _method_lwp
{
    my ( $url, $file, $quiet, $limit ) = @_;

    my $status      = 0;
    my $timeout     = _timeout_limit( $limit, GET_TIMEOUT_ALARM );
    my $started     = time;
    my $agent       = LWP::UserAgent->new;

    $agent->agent( $GET_AGENT );
    $agent->timeout( _timeout_limit( $limit, GET_TIMEOUT_CONNECT ) );

    # #
    #   LWP: Force verify SSL
    #   
    #   Ignores PERL_LWP_SSL_VERIFY_HOSTNAME=0              (def: 1)
    #       Used by LWP::UserAgent to control if https conns verify
    #       the server's SSL/TLS cert matches expected hostname
    #       @ref        https://metacpan.org/pod/LWP
    # #

    $agent->ssl_opts( verify_hostname => 1 )
        if GET_VERIFY_SSL;

    if ( defined( $GET_PROXY ) and $GET_PROXY ne "" )
    {
        $agent->proxy( [ 'http', 'https' ], $GET_PROXY );
    }

    # #
    #   LWP: Only allow certain protocols:
    #       http / https
    #   
    #   Required, LWP supports other protocols:
    #       'file', 'mailto', 'ssh', 'ftp', 'http', 'https'
    #   
    #   @ref        https://metacpan.org/pod/LWP::UserAgent
    # #

    $agent->protocols_allowed( [ 'http', 'https' ] );

    # #
    #   LWP: New request
    #   
    #   Try curl/wget if fails
    # #

    my $req = HTTP::Request->new( GET => $url );
    my $res;
    my $text;

    ( $status, $text ) = eval
    {
        local $SIG{ __DIE__ } 	= undef;
        local $SIG{'ALRM'} 		= sub
        {
            die "Download timeout after $timeout seconds \n"
        };
    
        alarm( $timeout );
    
        if ( $file )
        {
            local $|=1;
            my $expect_len;
            my $bytes_received  = 0;
            my $percent         = 0;
            my $percent_prog    = 0;
    
            my $OUT = _tmp_open( "$file.tmp" )
                or return ( 1, "Unable to create $file.tmp: $!" );

            flock ( $OUT, Fcntl::LOCK_EX() );
            binmode ( $OUT );

            $res = $agent->request( $req,
            sub {
                my( $chunk, $res )  = @_;
                $bytes_received     += length( $chunk );

                if ( !defined $expect_len )
                {
                    $expect_len = $res->content_length or 0
                }

                if ( $expect_len )
                {
                    my $percent = int( 100 * $bytes_received / $expect_len );
                    if ( ( int( $percent / 5 ) == $percent / 5 ) and ( $percent != $percent_prog ) and !$quiet )
                    {
                        print "...$percent\%\n";
                        $percent_prog = $percent;
                    }
                }
                else
                {
                    if ( ! $quiet ) { print "." }
                }

                print $OUT $chunk;
            });

            close ( $OUT );

            if ( ! $quiet ) { print "\n" }
        }
        else
        {
            $res = $agent->request( $req );
        }

        alarm( 0 );

        if ( $res->is_success )
        {
            if ( $file )
            {
                rename ( "$file.tmp", "$file" )
                    or return ( 1, "Unable to rename file [ $file.tmp ] to $file: $!" );

                return ( 0, $file );
            }
            else
            {
                return ( 0, $res->content );
            }
        }
        else
        {
            my $time_remains = _timeout_remains( $limit, $started );
            return ( 1, "Download timeout after $timeout secs" )
                if defined( $time_remains ) and $time_remains <= 0;

            ( $status, $text ) = _method_curlwget( $url, $file, $quiet, $res->message, $time_remains );
            return ( $status, $text );
        }
    };

    alarm( 0 );

    if ( $@ )
    {
        return ( 1, $@ );
    }

    # #
    #   An empty response body must not be reported as a download timeout; real
    #   timeouts are caught by the eval handler above. Fail so the caller keeps
    #   the existing list instead of replacing it with nothing.
    # #

    if ( defined $text and length $text )
    {
        return ( $status, $text );
    }
    else
    {
        return ( 1, "Empty response received from server" );
    }
}

# #
#	URLGet › Method › Curl / Wget › Err
#   
#   Build err msg when curl/wget fail. Show reason, exit code, size.
#   No important stuff to logs.
#   
#   @params     exit            int             Exit code from curl / wget
#                                                   -1          Unable to read exit code
#                                                   0           Success, but nothing downloaded
#                                                   1 - 255     Failed
#               file            str|undef       Download save path
#                                                   "<path>"    Save to file
#                                                   undef       Return as text
#               output          arrayref        Output from curl / wget
#               errmsg          str|undef       Reason first download method failed
#                                                   "<err>"     Method 1 or 2 failed; curl / wget is fallback
#                                                   undef       Method 3; no other method used
#               cmd             arrayref        Command + url
#   @return     err             str             Err msg for lfd.log
#                                                   "Unable to download: <reason> ..."
#                                                       Method 3
#                                                   "Unable to download: <errmsg>; fallback failed: <reason> ..."
#                                                       Method 1 or 2
# #

sub _curlwget_err
{
    my ( $exit, $file, $output, $errmsg, $cmd ) = @_;

    my $out     = join( '', @{ $output } );
    my $reason  = $out =~ s/(curl: \(\d+\)[^\r\n]*|wget: [^\r\n]*|ERROR \d{3}: [^\r\n]*)\s*\z//
                    ? $1
                    : 'no reason given';

    # #
    #   Shouldn't really trigger, but expect the worst
    # #

    $reason     = 'exit code lost; download may be OK, possibly a CSF bug' if $exit == -1;

    my $bytes   = $file ? ( -s "$file.tmp" || 0 ) : length( $out );
    my $method  = $GET_METHOD == 3 ? '' : _redact( $errmsg ) . '; fallback failed: ';
    $method     =~ s/\s+;/;/;

    return "Unable to download: $method" . _redact( $reason )
         . " ( exit $exit, $bytes bytes ) ["
         . join( ' ', map { _redact( $_ ) } @{ $cmd } ) . "]";
}

# #
#	URLGet › Method › CURL/WGET (3)
#   
#   Request url using curl; uses wget only if curl NOT installed.
#   Used as fallbacks for methods 1 and 2.
#   
#   Url passed through stdin.
#                   
#   @params     url             str             url to req
#               file            str|undef       (Optional) Path to save resp to
#                                                   undef       Return resp body
#               quiet           int|undef       (Optional) Hide progress output
#                                                   0           Show Progress
#                                                   1           Quiet Progress
#   @return     status          int             Response status
#                                                   0           Success
#                                                   1           Fail
#               text            str             Response body, saved file path, err msg
# #

sub _method_curlwget
{
    my ( $url, $file, $quiet, $errmsg, $limit ) = @_;

    my @cmd;
    my $cmd_label;
    my $stdin;
    my $max_secs = _timeout_limit( $limit, GET_TIMEOUT_DEFAULT );

    # #
    #   Reject control chars
    # #

    my $proxy = ( defined( $GET_PROXY ) and $GET_PROXY ne '' ) ? $GET_PROXY : '';
    return ( 1, "Rejected proxy opts: control chars not allowed" )
        if $proxy =~ /[\x{0000}-\x{001F}\x{007F}]/;

    # #
    #	@note       v15.10      Build argv as list, not a shell string.
    #   
    #   @note       Test commands below are for me to diagnose servers that may
    #               have issues with SSL being enabled. SSL could be a problem
    #               on older systems.
    #   
    #   @test       Note:       Check download status
    #                           sudo env DEBUG=4 perl -I. -MHTTP::Tiny -e 'my $all_ok = 1; my $show = sub { my ( $name, $actual, $expected ) = @_; my $status = $actual eq $expected ? "OK" : "FAILED"; $all_ok = 0 if $status eq "FAILED"; printf "%-16s => %-64s [%s]\n", $name, $actual, $status; }; my $url = "https://download.configserver.dev/"; my $response = HTTP::Tiny->new( verify_SSL => 1 )->get( $url ); my $http_result = $response->{success} ? "OK" : "FAILED (status=$response->{status}, reason=$response->{reason})"; $show->( "HTTP::Tiny", $http_result, "OK" ); my $curl_status = system( "curl", "-sSf", "-o", "/dev/null", $url ); my $curl_exit = $curl_status == -1 ? -1 : ( $curl_status >> 8 ); my $curl_result = $curl_exit == 0 ? "OK" : "FAILED (exit=$curl_exit)"; $show->( "curl", $curl_result, "OK" ); printf "%-16s => %s\n", "result", ( $all_ok ? "OK" : "FAILED" ); exit( $all_ok ? 0 : 1 );'
    #   
    #               Note:       Manual test commands
    #               Command:    perl -MHTTP::Tiny -e 'my $r = HTTP::Tiny->new( verify_SSL => 1 )->get( "https://download.configserver.dev/" ); print $r->{success} ? "OK\n" : "$r->{status} $r->{content}\n"'
    #                           curl -sSf -o /dev/null https://download.configserver.dev/ && echo OK
    # #

    if ( -e $config{CURL} )
    {
        $cmd_label = $config{CURL};

        ConfigServer::Logger::logfile( __PACKAGE__ . " :: Running $cmd_label to process url" )
            if $config{DEBUG};

        # #
        #   -k skips cert verification.
        #   
        #   Out of box, added a const to control SSL. I found issues
        #   on older machines which SSL broke URLGet. Should work fine
        #   on newer distros.
        # #

        my $opt_insecure = GET_VERIFY_SSL ? '' : 'k';

        # #
        #   I'm not remembering all these:
        #   
        #   curl opts:
        #       -q              Ignore ~/.curlrc (must be first)
        #       -g              Don't expand { } or [ ] into multiple urls
        #       -k              Don't verify SSL when GET_VERIFY_SSL disabled
        #       -L              Follow redirects
        #       -f              Treat http 400 or higher as a fail
        #       -s              Hide progress and err output for text downloads
        #       -S              Show the err if it fails, even with -s
        #       -m              Stop request after $max_secs
        #       -o              Save resp to '$file.tmp'
        #       -K -            Read url from stdin; keep out of ps
        #       --proto         Original url must use http / https
        #       --proto-redir   Redirect urls must use http / https
        #       --max-filesize  Max size (bytes) of file to download.
        #   
        #   @ref        https://curl.se/docs/manpage.html
        # #

        my @cmd_opts = ( '-g', '--proto', '=http,https', '--proto-redir', '=http,https' );

        @cmd = $file
            ? ( $config{CURL}, '-q', @cmd_opts, "-${opt_insecure}Lf", '-m', $max_secs, '-o', "$file.tmp", '-K', '-' )
            : ( $config{CURL}, '-q', @cmd_opts, "-sS${opt_insecure}Lf", '-m', $max_secs, '-K', '-' );

        ( my $url_conf = $url ) =~ s/([\\"])/\\$1/g;
        $stdin                  = "url = \"$url_conf\"\n";
    }
    elsif ( -e $config{WGET} )
    {
        $cmd_label = $config{WGET};

        ConfigServer::Logger::logfile( __PACKAGE__ . " :: Running $cmd_label to process url" )
            if $config{DEBUG};

        # #
        #   wget opts:
        #       --check-certificate     Verify ssl when GET_VERIFY_SSL enabled;
        #                               override check_certificate = off in wgetrc
        #       -q                      Hide output for text downloads
        #       -t 2                    Try download up to x2 times
        #       -T                      Set network timeout to $max_secs
        #       -O                      Save resp to '$file.tmp'
        #       -O-                     Write resp to stdout
        #       -i -                    Read url from stdin; keeps out of ps
        #   
        #   @ref        https://gnu.org/software/wget/manual/wget.html
        # #

        my @opt_verify_ssl = GET_VERIFY_SSL ? ( '--check-certificate' ) : ( );

        @cmd = $file
            ? ( $config{WGET}, @opt_verify_ssl, '-t', '2', '-T', $max_secs, '-O', "$file.tmp", '-i', '-' )
            : ( $config{WGET}, @opt_verify_ssl, '-q', '-t', '2', '-T', $max_secs, '-O-', '-i', '-' );

        $stdin = "$url\n";
    }

    # #
    #   Command built; run it
    # #

    if ( @cmd )
    {
        ConfigServer::Logger::logfile(
            __PACKAGE__ . " :: CMD [" . join( ' ', map { _redact( $_ ) } @cmd, $url ) . "]"
        ) if $config{DEBUG};

        # #
        #   Create .tmp file before curl/wget write to it:
        #       _tmp_open()
        # #

        if ( $file )
        {
            my $TMP = _tmp_open( "$file.tmp" )
                or return ( 1, "Unable to create $file.tmp: $!" );

            close( $TMP );
        }

        # #
        #   curl/wget ready proxy settings from env vars on system.
        #   
        #   CSF includes the csf.conf setting URLPROXY for its own
        #   overrides, which sets a proxy for http and https.
        #   
        #   Restores the original after the request
        # #

        local %ENV = %ENV;
        if ( $proxy ne '' )
        {
            $ENV{http_proxy}    = $proxy;
            $ENV{https_proxy}   = $proxy;
        }

        # #
        #   Run request to curl/wget
        #   
        #   lfd can ignore SIGCHLD, can result in hiding the exit code from waitpid()
        # #

        local $SIG{CHLD} = 'DEFAULT';

        my ( $childin, $childout, $cmdpid );
        my @output;
        my $exit;

        my $eval_ok = eval
        {
            $cmdpid = IPC::Open3::open3( $childin, $childout, $childout, @cmd );

            if ( defined( $childin ) )
            {
                my $write_ok = print $childin $stdin;
                if ( !$write_ok )
                {
                    die "Unable to write url to [ $cmd_label ]: $! \n";
                }

                my $close_ok    = close( $childin );
                $childin        = undef;

                if ( !$close_ok )
                {
                    die "Unable to close input for [ $cmd_label ]: $! \n";
                }
            }

            @output         = <$childout>;
            my $close_ok    = close( $childout );
            $childout       = undef;

            if ( !$close_ok )
            {
                die "Unable to close output from [ $cmd_label ]: $! \n";
            }

            # #
            #   Exit Codes:
            #       -1          unable to read child proc status
            #       0           Command successful
            #       1 - 255     Command returned failure
            #       128 + N     Command killed by signal N
            #                       Eg: 137 = sig 9 / SIGKILL
            # #

            my $waited  = waitpid( $cmdpid, 0 );
            $exit       = ( $waited != $cmdpid or $? == -1 ) ? -1
                        : ( $? & 127 ) ? 128 + ( $? & 127 )
                        : ( $? >> 8 );

            $cmdpid     = undef;
            1;
        };

        # #
        #   Request failed/timeout
        # #

        if ( !$eval_ok )
        {
            my $err = $@;

            close( $childin )
                if defined( $childin );

            close( $childout )
                if defined( $childout );

            if ( defined( $cmdpid ) )
            {
                kill( 'KILL', $cmdpid );
                waitpid( $cmdpid, 0 );
            }

            unlink( "$file.tmp" )
                if $file;

            die $err;
        }

        ConfigServer::Logger::logfile(
            __PACKAGE__ . " :: exit=$exit bytes=" . length( join( '', @output ) )
            . " file_exists=" . ( ( $file && -e "$file.tmp" ) ? 1 : 0 )
            . " out=[" . _redact( join( '', @output ) ) . "]"
        ) if $config{DEBUG};

        # #
        #   Save resp to file
        # #

        if ( $file )
        {
            if ( !( $quiet and $GET_METHOD != 3 ) )
            {
                print "Using fallback [$cmd_label]\n";
                print map
                {
                    _redact( $_ ) . "\n"
                } split( /\r?\n/, join( '', @output ) );
            }

            if ( $exit == 0 and -e "$file.tmp" )
            {
                rename ( "$file.tmp", "$file" )
                    or return ( 1, "Unable to rename file [ $file.tmp ] to $file: $!" );

                return ( 0, $file );
            }
            else
            {
                my $err = _curlwget_err( $exit, $file, \@output, $errmsg, [ @cmd, $url ] );
                unlink( "$file.tmp" );

                return ( 1, $err );
            }
        }

        # #
        #   Return resp as text (if success)
        #   Return err when download fails / gets no output
        # #

        else
        {
            if ( $exit == 0 and scalar @output > 0 )
            {
                return ( 0, join( "", @output ) );
            }
            else
            {
                return ( 1, _curlwget_err( $exit, undef, \@output, $errmsg, [ @cmd, $url ] ) );
            }
        }
    }

    my $detail = $GET_METHOD == 3 ? "" : ": " . _redact( $errmsg );
    return ( 1, "Unable to download (CURL/WGET not present, see /etc/csf/csf.conf) $detail" );
}

# #
#	URLGet › New
#   
#   Create URLGet object; allows overriding method, agent, and proxy.
#   Invalid values fallback to defaults
#   
#   @note       Settings are across the entire module. Last new() call
#               applies to future URLGet object requests.
#   
#   @usage      Default: HTTP::Tiny, no custom proxy:
#                   my $urlget = ConfigServer::URLGet->new( );
#   
#               Use csf.conf settings:
#                   my $urlget = ConfigServer::URLGet->new( $config{URLGET}, "csf/$version", $config{URLPROXY} );
#   
#               LWP::UserAgent, custom agent:
#                   my $urlget = ConfigServer::URLGet->new( 2, "csf/$version" );
#   
#               Curl, custom proxy:
#                   my $urlget = ConfigServer::URLGet->new( 3, undef, "http://proxy.configserver.dev:8080" );
#   
#               HTTP::Tiny, custom proxy with login:
#                   my $urlget = ConfigServer::URLGet->new( 1, undef, "http://user:pass\@proxy.configserver.dev:8080" );
#   
#               LWP not installed, fallback to HTTP::Tiny:
#                   my $urlget = ConfigServer::URLGet->new( 2, "csf/$version", $proxy )
#                       || ConfigServer::URLGet->new( 1, "csf/$version", $proxy );
#   
#               Fetch:
#                   my $urlget              = ConfigServer::URLGet->new( 2, "csf/$version" );
#                   my ( $status, $text )   = $urlget->urlget( "https://download.configserver.dev/csf/version.txt" );
#                   my ( $status, $file )   = $urlget->urlget( $url, "/tmp/csf.tgz", 1 );
#   
#   @params     method          int|undef       (Optional) Request method
#                                                   undef       HTTP::Tiny (1)
#                                                   1           HTTP::Tiny
#                                                   2           LWP::UserAgent
#                                                   3           curl/wget
#               agent           str|undef       (Optional) Custom user agent
#                                                   undef       ConfigServer $VERSION
#                                                   Control chars ( header injection ) use default
#               proxy           str|undef       (Optional) Custom proxy url
#                                                   undef       No custom proxy
#   @return     self            obj|undef       URLGet object
#                                                   undef       LWP selected, but not installed
# #

sub new
{
    my ( $class, $method, $agent, $proxy ) = @_;

    # #
    #   Allow global var override
    # #

    $GET_METHOD     = ( defined( $method ) and $method =~ /^[123]$/ ) ? $method : 1;
    $GET_AGENT      = ( defined( $agent ) and $agent ne '' and $agent !~ /[\x{0000}-\x{001F}\x{007F}]/ ) ? $agent : "ConfigServer $VERSION";
    $GET_PROXY      = defined( $proxy ) ? $proxy : '';

    my $self = {};
    bless $self, $class;

    # #
    #   Method 3: curl/wget 
    # #

    if ( $GET_METHOD == 3 )
    {
        return $self;
    }

    # #
    #   Method 2: LWP::UserAgent
    # #
    
    elsif ( $GET_METHOD ==  2 )
    {
        eval ( 'use LWP::UserAgent ( );' ); ##no critic
        if ( $@ ) { return undef }
    }

    # #
    #   Method 1: HTTP::Tiny
    # #

    else
    {
        eval
        {
            local $SIG{__DIE__} = undef;
            eval ( 'use HTTP::Tiny ( );' ); ##no critic
        };
    }

    return $self;
}

# #
#   URLGet.pm › Route
#   
#   Send request to method set in $GET_METHOD, defined using:
#       URLGet->new()
#   
#   Methods:
#       1       HTTP::Tiny          Perl module     (default)
#       2       LWP::UserAgent      Perl module
#       3       curl/wget           set location at bottom of /etc/csf/csf.conf
#   
#   Methods 1 and 2 fallback to curl/wget if request failed.
#	
#   @note       Use sub { urlget() }, do not call this sub.
#   
#   @usage      Return resp body:
#                   my ( $status, $text ) = _route_url( "https://download.configserver.dev/csf/version.txt" );
#   
#               Save to file, show progress:
#                   my ( $status, $text ) = _route_url( $url, "/tmp/csf.tgz" );
#   
#               Save to file, quiet
#                   my ( $status, $text ) = _route_url( $url, "/tmp/csf.tgz", 1 );
#                   
#   @params     url             str             url to req
#               file            str|undef       (Optional) Path to save resp to
#                                                   undef       Return resp body
#               quiet           int|undef       (Optional) Hide progress output
#                                                   0           Show Progress
#                                                   1           Quiet Progress
#   @return     status          int             Download status
#                                                   0           Success
#                                                   1           Failed
#               text            str             Download result
#                                                   Resp body       Text download succeeded
#                                                   Saved file path File download succeeded
#                                                   Err msg         Download failed
# #

sub _route_url
{
    my ( $url, $file, $quiet, $limit ) = @_;

    $file = ''
        if !defined( $file );

    my $url_redacted = _redact( $url );

    # #
    #   Method 3: curl/wget 
    # #

    if ( $GET_METHOD == 3 )
    {
        ConfigServer::Logger::logfile( __PACKAGE__ . " :: Routing method curl/wget [ $GET_METHOD ] on url [ $url_redacted ] from file [ $file ]" )
            if $config{DEBUG};

        return _method_curlwget( $url, $file, $quiet, undef, $limit );
    }

    # #
    #   Method 2: LWP::UserAgent
    # #

    elsif ( $GET_METHOD == 2 )
    {
        ConfigServer::Logger::logfile( __PACKAGE__ . " :: Routing method LWP::UserAgent [ $GET_METHOD ] on url [ $url_redacted ] from file [ $file ]" )
            if $config{DEBUG};

        return _method_lwp( $url, $file, $quiet, $limit );
    }

    # #
    #   Method 1: HTTP::Tiny
    # #

    else
    {
        ConfigServer::Logger::logfile( __PACKAGE__ . " :: Routing method HTTP::Tiny [ $GET_METHOD ] on url [ $url_redacted ] from file [ $file ]" )
            if $config{DEBUG};

        return _method_tiny( $url, $file, $quiet, $limit );
    }
}

# #
#	URLGet › Alarm Timeout
#   
#	Run code ref with optional alarm timeout.
#   Return failure if code dies or doesn't complete before timeout.
#   
#   Runs without alarm protection if timeout not valid.
#   
#   @params     timeout         int|undef       Max secs to wait
#               code            coderef         Code to run
#               url             str|undef       (Optional) Url for logging
#   @return     status          int|undef       Coderef result status
#                                                   0               Coderef returned success
#                                                   1               Coderef failed / died / timed out
#                                                   other           Other status returned by code
#                                                   undef           Coderef returned no status
#               text            str|undef       Coderef result
#                                                   "<text>"        Second value returned by code
#                                                   "Request failed: <err>"
#                                                                   Coderef died without a valid timeout
#                                                   "Request failed or timed out: <err>"
#                                                                   Coderef died or timed out
#                                                   undef           Coderef completed without text; check status
# #

sub _with_alarm_timeout
{
    my ( $timeout, $code, $url ) = @_;  		# $url optional; used for logging

    my $url_redacted = _redact( $url );

    # #
    #   No timeout; legacy behavior for CSF prior to timeout protection being
    #   added
    #   
    #   Run without timeout protection
    # #

    if ( !defined $timeout or $timeout !~ /^\d+$/ or $timeout <= 0 )
    {
        ConfigServer::Logger::logfile( __PACKAGE__ . " :: No valid timeout provided; execute using default behavior without alarm protection or timeout." )
            if $config{DEBUG};

        # #
        #   Catch errors, failed request MUST return ( 1, $msg );
        #   or this damn thing crashes.
        # #

        my ( $status, $text );
        my $ok = eval
        {
            ( $status, $text ) = $code->( );
            1;
        };

        return ( 1, "Request failed: " . _redact( $@ || 'unknown err' ) )
            if !$ok;

        return ( $status, $text );
    }

    # #
    #   Timeout protection
    # #

    my ( $status, $text );
    my $die_err = "timeout\n";

    eval
    {
        local $SIG{ALRM} = sub
        {
            die $die_err
        };
    
        alarm( $timeout );

        ( $status, $text ) = $code->( );
        alarm( 0 );
        1;
    }
    or do
    {
        my $err = $@ || 'unknown err';
        alarm( 0 );

        if ( $err eq $die_err )
        {
            ConfigServer::Logger::logfile(
                __PACKAGE__ . " :: TIMEOUT after $timeout seconds for url $url_redacted"
            ) if $config{DEBUG};
        }
        else
        {
            ConfigServer::Logger::logfile(
                __PACKAGE__ . " :: ERROR fetching url $url_redacted :: $err"
            ) if $config{DEBUG};
        }

        return ( 1, "Request failed or timed out: " . _redact( $err ) );
    };

    ConfigServer::Logger::logfile( __PACKAGE__ . " :: Completed request for url [ $url_redacted ] in under [ $timeout ] secs" )
        if $config{DEBUG};

    return ( $status, $text );
}

# #
#	URLGet › Get
#   
#   Validate url and save storage path. Request url using the set
#   method, proxy, agent from URLGet->new().
#   
#   Returns response body, or saves to file.
#   
#   Reject:
#       Urls with control chars
#       Urls longer than 2048 chars
#       Urls scheme doesn't start with http:// or https://
#       Save path with control chars
#   
#   Args:
#       Can be be passed in order, or via a hashref with only the
#       opts needed.
#   
#   @usage      Return response body:
#                   my ( $status, $text ) = $urlget->urlget( "https://download.configserver.dev/csf/version.txt" );
#   
#               Save to file, show progress:
#                   my ( $status, $text ) = $urlget->urlget( $url, "/tmp/csf.tgz" );
#   
#               Save to file, quiet:
#                   my ( $status, $text ) = $urlget->urlget( $url, "/tmp/csf.tgz", 1 );
#   
#               Return response body, 30s timeout:
#                   my ( $status, $text ) = $urlget->urlget( $url, undef, undef, 30 );
#   
#               Hashref Args:
#                   my ( $status, $text ) = $urlget->urlget( $url, { timeout => 30 } );
#                   my ( $status, $file ) = $urlget->urlget( $url, { file => "/tmp/csf.tgz", quiet => 1, timeout => 120 } );
#   
#               Check Results:
#                   my ( $status, $text ) = $urlget->urlget( $url );
#                   if ( $status ) { print "Failed: $text" };
#   
#   @params     url             str             Url to req
#               file            str|undef       (Optional) Path to save resp to
#                                                   undef       Return resp body
#               quiet           int|undef       (Optional) Hide progress output
#                                                   0           Show Progress
#                                                   1           Quiet Progress
#               timeout         int|undef       (Optional) Max secs for entire req
#                                                   undef       No limit
#   @return     status          int             Resp status
#                                                   0           Success
#                                                   1           Fail
#               text            str             Resp body, saved file path, err msg.
#                                                   undef       Empty list
# #

sub urlget
{
    my ( $self, $url, @args ) = @_;

    if ( !defined $url )
    {
        Carp::carp "url not specified";
        return;
    }

    # #
    # 	Reject ctrlchars in url; block crlf/nul injection in urls before the
    #   fetch runs
    # #

    if ( $url =~ /[\x{0000}-\x{001F}\x{007F}]/ )
    {
        ConfigServer::Logger::logfile(
            __PACKAGE__ . " :: Rejected url containing control chars"
        ) if $config{DEBUG};

        return ( 1, "Invalid url: control chars not allowed" );
    }

    # #
    #	Restrict url len (2048 chars)
    # #

    if ( length( $url ) > GET_URL_LEN_MAX )
    {
        ConfigServer::Logger::logfile(
            __PACKAGE__ . " :: Rejected url exceeding max len (" . length( $url ) . " > " . GET_URL_LEN_MAX . ")"
        ) if $config{DEBUG};

        return ( 1, "Invalid url: exceeds max len" );
    }

    # #
    #   Scheme must be http / https
    # #

    if ( $url !~ m{^https?://}i )
    {
        return ( 1, "Invalid url: only http and https urls allowed" );
    }

    # #
    #   Reject GET: http://user:pass@
    #   
    #   Don't allow login credentials in url
    #   
    #   @warn       Can break csf.conf blocklists if url has a login
    #               over plain http.
    # #

    # #
    #   if ( $url =~ m{\Ahttp://[^/?#]*@}i )
    #   {
    #       return ( 1, "Invalid url: login in url ( user:pass@ ) requires https" );
    #   }
    # #

    my $url_redacted = _redact( $url );
    my %p;

    if ( @args and ref( $args[ 0 ] ) eq 'HASH' )
    {
        %p = %{ $args[ 0 ] };
    }
    else
    {
        @p{qw(file quiet timeout)} = @args;
    }

    # #
    #	Reject ctrlchars in local save path
    # #

    if ( defined $p{file} and $p{file} ne '' and $p{file} =~ /[\x{0000}-\x{001F}\x{007F}]/ )
    {
        ConfigServer::Logger::logfile(
            __PACKAGE__ . " :: Rejected local save path containing control chars"
        ) if $config{DEBUG};

        return ( 1, "Invalid file path: control chars not allowed" );
    }

    # #
    #   Every folder in the path must be owned by root, not writable 
    #   by other users, unless root + sticky (/tmp), and not a symlink.
    # #

    if ( defined $p{file} and $p{file} ne '' )
    {
        return ( 1, "Invalid file path: must be a full path ( starting with / )" )
            if $p{file} !~ m{\A/};

        return ( 1, "Invalid file path: a folder in [ $p{file} ] is missing, is a link, or can be changed by other users; save to a folder only root can write to" )
            if !ConfigServer::Secrets::_validate_secret_parent_dirs( $p{file}, $> );
    }

    ConfigServer::Logger::logfile(
        __PACKAGE__ . " :: Start request for url $url_redacted"
    ) if $config{DEBUG};

    my ( $status, $text ) = _with_alarm_timeout(
        $p{timeout},
        sub
        {
            _route_url( $url, $p{file}, $p{quiet}, $p{timeout} )
        },
        $url
    );

    ConfigServer::Logger::logfile(
        __PACKAGE__ . " :: Completed request for url $url_redacted"
    ) if $config{DEBUG};

    return ( $status, $text );
}

# #
#   URLGet › Post › Check Headers
#   
#   Check custom headers before sending the request.
#   Leave undef for no custom headers.
#   
#   Also take into account crl header injection.
#   
#   @usage      my $err = _post_headers_check( { 'Accept' => 'application/json' } );
#                   >   ''
# #

sub _post_headers_check
{
    my ( $headers ) = @_;

    return ''
        if !defined( $headers );

    return 'Invalid headers: passed headers must be hashref'
        if ref( $headers ) ne 'HASH';

    # #
    #   List of headers set by curl / HTTP::Tiny / LWP.
    #   Don't allow them to be manually screwed with.
    # #

    my %headers_noedit  = map { $_ => 1 } qw( host content-length transfer-encoding connection keep-alive te trailer upgrade proxy-connection proxy-authorization );
    my %seen;

    # #
    #   $name       content-length
    #               transfer-encoding
    #               [...]
    #   
    #   $reserved   content-length
    #               transfer-encoding
    #               [...]
    # #

    foreach my $name ( sort keys %{$headers} )
    {
        return 'Invalid header name: allows only A-Z, 0-9, and -'
            if $name !~ /\A[A-Za-z0-9-]+\z/;

        return "Invalid header [ $name ]: set by http client, cannot be modified"
            if $headers_noedit{ lc( $name ) };

        return "Invalid header [ $name ]: specified more than once"
            if $seen{ lc( $name ) }++;

        my $v = $headers->{$name};
        return "Invalid header [ $name ]: value is missing / undef"
            if !defined( $v ) or ref( $v );

        return "Invalid header [ $name ]: control chars not allowed"
            if $v =~ /[\x{0000}-\x{001F}\x{007F}]/;
    }

    return '';
}

# #
#	URLGet › Post › HTTP::Tiny
#   
#   Send POST using HTTP::Tiny.
#   
#   Always verify SSL, don't follow redirects, and limit response 
#   via POST_RESP_BYTES_MAX ( 1 MiB )
# #

sub _post_tiny
{
    my ( $url, $headers, $body, $limit ) = @_;

    return ( 1, 'Request failed: Perl package HTTP::Tiny not installed', 0, 1 )
        if !eval
        {
            require HTTP::Tiny;
            1;
        };

    my %opts =
    (
        agent           => $GET_AGENT,
        timeout         => $limit,
        verify_SSL      => 1,
        max_redirect    => 0,
        max_size        => POST_RESP_BYTES_MAX,
    );

    # #
    #   Ignore Linux env proxy settings:
    #       URLPROXY = "http://proxy:8080"  Use csf proxy
    #       URLPROXY = ""                   No csf proxy
    # #

    my $proxy           = ( defined( $GET_PROXY ) and $GET_PROXY ne '' ) ? $GET_PROXY : undef;
    $opts{proxy}        = $proxy;
    $opts{http_proxy}   = $proxy;
    $opts{https_proxy}  = $proxy;
    $opts{no_proxy}     = [ ];

    my $agent           = HTTP::Tiny->new( %opts );

    # #
    #   No https support; do not send request. Try curl instead
    # #

    if ( $url =~ m{^https://}i )
    {
        my $can_ssl = $agent->can( 'can_ssl' )
            ? $agent->can_ssl( )
            : eval
            {
                require IO::Socket::SSL; require Net::SSLeay;
                1;
            };

        return ( 1, 'Request failed: HTTP::Tiny https support not installed ( IO::Socket::SSL, Net::SSLeay )', 0, 1 )
            if !$can_ssl;
    }

    my $res = $agent->request( 'POST', $url,
    {
        headers     => $headers,
        content     => $body,
    } );

    # #
    #   Request might have already reached the server? Don't resend
    # #

    if ( $res->{status} == 599 )
    {
        return ( 1, 'Request failed: response exceeds ' . POST_RESP_BYTES_MAX . ' bytes', 0, 0 )
            if defined( $res->{content} ) and $res->{content} =~ /\ASize of response body exceeds/;

        return ( 1, 'Request failed: ' . _redact( $res->{content} ), 0, 0 );
    }

    return ( $res->{success} ? 0 : 1, $res->{content}, $res->{status}, 0 );
}

# #
#	URLGet › Post › LWP::UserAgent
#   
#   Send POST using LWP::UserAgent.
#   
#   Always verifies SSL, does not follow redirects, and caps the
#   response at POST_RESP_BYTES_MAX.
# #

sub _post_lwp
{
    my ( $url, $headers, $body, $limit ) = @_;

    my $agent = LWP::UserAgent->new(
        agent           => $GET_AGENT,
        timeout         => $limit,
        max_redirect    => 0,
        max_size        => POST_RESP_BYTES_MAX,
        ssl_opts        => { verify_hostname => 1 },
        env_proxy       => 0
    );

    # #
    #   LWP ignores env proxies unless env_proxy is set:
    #       URLPROXY set:       used for every host
    #       URLPROXY empty:     direct connection
    # #

    $agent->proxy( [ 'http', 'https' ], $GET_PROXY )
        if defined( $GET_PROXY ) and $GET_PROXY ne '';

    # #
    #   No https support; do not send request. Try curl instead
    # #

    return ( 1, 'Request failed: LWP https support not installed ( LWP::Protocol::https )', 0, 1 )
        if $url =~ m{^https://}i and !LWP::Protocol::implementor( 'https' );

    my $res = $agent->request( HTTP::Request->new( POST => $url, [ %{$headers} ], $body ) );

    # #
    #   Request might have already reached the server? Don't resend
    # #

    my $client_warning = $res->header( 'Client-Warning' );
    return ( 1, 'Request failed: ' . _redact( $res->message ), 0, 0 )
        if defined( $client_warning ) and $client_warning eq 'Internal response';

    return ( 1, 'Request failed: response exceeds ' . POST_RESP_BYTES_MAX . ' bytes', 0, 0 )
        if $res->header( 'Client-Aborted' );

    return ( $res->is_success ? 0 : 1, $res->content, $res->code, 0 );
}

# #
#	URLGet › Post › curl
#   
#   Send POST using curl.
#   
#   Url, headers, and body passed through stdin ( -K - ), not argv.
#   (See @note); secrets don't show in 'ps'. 
#   
#   Don't allow redirects.
#   
#   @note       wget is not supported; it can only take headers via argv.
# #

sub _post_curl
{
    my ( $url, $headers, $body, $limit ) = @_;

    return ( 1, "Request failed: curl not found, see setting 'CURL' in /etc/csf/csf.conf", 0, 0 )
        if !$config{CURL} or !-x $config{CURL};

    return ( 1, "Request failed: control chars not allowed in proxy", 0, 0 )
        if defined( $GET_PROXY ) and $GET_PROXY =~ /[\x{0000}-\x{001F}\x{007F}]/;

    my $quote = sub
    {
        my ( $v ) = @_;
    
        $v =~ s/([\\"])/\\$1/g;     # esc \ and "
        $v =~ s/\n/\\n/g;           # replace lf => \n
        $v =~ s/\r/\\r/g;           # replace cr => \r
        $v =~ s/\t/\\t/g;           # replace tab => \t

        return "\"$v\"";            # wrap val in double quotes
    };

    my $stdin   = 'url = ' . $quote->( $url ) . "\n"
                . "request = \"POST\"\n"
                . 'user-agent = ' . $quote->( $GET_AGENT ) . "\n"
                . join( '', map { 'header = ' . $quote->( "$_: $headers->{$_}" ) . "\n" } sort keys %{$headers} )
                . 'data-binary = ' . $quote->( $body ) . "\n"
                . "write-out = \"\\n%{http_code}\"\n";

    # #
    #   curl opts:
    #       -q              Ignore ~/.curlrc (must be first)
    #       -g              Don't expand { } or [ ] into multiple urls
    #       -k              Don't verify SSL when GET_VERIFY_SSL disabled
    #       -L              Follow redirects
    #       -f              Treat http 400 or higher as a fail
    #       -s              Hide progress and err output for text downloads
    #       -m              Stop request after $max_secs
    #       -o              Save resp to '$file.tmp'
    #       -K -            Read url from stdin; keep out of ps
    #       --proto         Original url must use http / https
    #       --proto-redir   Redirect urls must use http / https
    #       --max-filesize  Max size (bytes) of file to download.
    #   
    #   @ref        https://curl.se/docs/manpage.html
    # #

    my @cmd     = ( $config{CURL}, '-q', '-g', '-s', '--proto', '=http,https', '-m', $limit, '--max-filesize', POST_RESP_BYTES_MAX, '-K', '-' );

    ConfigServer::Logger::logfile( __PACKAGE__ . " :: CMD [" . join( ' ', @cmd ) . "] POST " . _redact( $url ) )
        if $config{DEBUG};

    # #
    #   Ignore env proxies and no_proxy:
    #       URLPROXY set:       use for every host
    #       URLPROXY empty:     direct connection
    # #

    local %ENV = %ENV;
    delete @ENV{ qw( http_proxy HTTP_PROXY https_proxy HTTPS_PROXY all_proxy ALL_PROXY no_proxy NO_PROXY ) };

    if ( defined( $GET_PROXY ) and $GET_PROXY ne '' )
    {
        $ENV{http_proxy}    = $GET_PROXY;
        $ENV{https_proxy}   = $GET_PROXY;
    }

    # #
    #   Run curl; kill if alarm fires for any reason
    #   
    #   Read output in chunks; stop at POST_RESP_BYTES_MAX (1 MiB)
    #   
    #   @note       --max-filesize can't stop responses of unknown
    #               size before curl 8.4.0
    # #

    # #
    #   lfd can ignore SIGCHLD, can result in hiding the exit code from waitpid()
    # #

    local $SIG{CHLD} = 'DEFAULT';

    my ( $childin, $childout, $cmdpid );

    my $out         = '';
    my $too_large   = 0;
    my $exit;

    my $eval_ok = eval
    {
        $cmdpid = IPC::Open3::open3( $childin, $childout, undef, @cmd );

        print $childin $stdin
            or die "Unable to write request to curl: $! \n";

        close( $childin )
            or die "Unable to close input for curl: $! \n";

        $childin = undef;

        while ( 1 )
        {
            my $read = sysread( $childout, $out, 8192, length( $out ) );
            if ( !defined( $read ) )
            {
                next
                    if $!{EINTR};

                die "Unable to read response from curl: [ $! ] \n";
            }

            last
                if $read == 0;

            # #
            #   POST_RESP_BYTES_MAX ( 1 MiB ) 
            # #

            if ( length( $out ) > POST_RESP_BYTES_MAX + 4 )
            {
                $too_large = 1;
                kill( 'KILL', $cmdpid );
                last;
            }
        }

        close( $childout );
        $childout = undef;

        my $waited  = waitpid( $cmdpid, 0 );
        $exit       = ( $waited != $cmdpid or $? == -1 ) ? -1
                    : ( $? & 127 ) ? 128 + ( $? & 127 )
                    : ( $? >> 8 );

        $cmdpid     = undef;
        1;
    };

    if ( !$eval_ok )
    {
        my $err = $@;

        close( $childin )   if defined( $childin );
        close( $childout )  if defined( $childout );

        if ( defined( $cmdpid ) )
        {
            kill( 'KILL', $cmdpid );
            waitpid( $cmdpid, 0 );
        }

        die $err;
    }

    return ( 1, 'Request failed: response exceeds ' . POST_RESP_BYTES_MAX . ' bytes', 0, 0 )
        if $too_large;

    my $code    = 0;
    $code       = $1 if $out =~ s/\n?(\d{3})\z//;

    return ( 1, 'Request failed: response exceeds ' . POST_RESP_BYTES_MAX . ' bytes', 0, 0 )
        if $exit == 63;

    return ( 1, "Request failed: curl exit $exit", 0, 0 )
        if $exit != 0 or $code == 0;

    return ( ( $code >= 200 and $code < 300 ) ? 0 : 1, $out, $code + 0, 0 );
}

# #
#	URLGet › Post › Route
#   
#   Send POST to method defined in $GET_METHOD.
#   
#   Methods:
#       1       HTTP::Tiny          Perl module     (default)
#       2       LWP::UserAgent      Perl module
#       3       curl/wget           set location at bottom of /etc/csf/csf.conf
#   
#   Method 1 and 2 only use curl if request was never sent
#       Eg: server 'https' support not available
#   
#   Method 3 uses curl / HTTP::Tiny if curl not installed.
#   
#   wget never used, it can only take headers via argv.
#   
#   @note       Use sub { post() }, do not call this sub.
#   
#   @params     url             str             Req url
#               headers         hashref         Header (name => value)
#               body            str             Req body (bytes)
#               limit           int             Timeout (secs)
# #

sub _post_route
{
    my ( $url, $headers, $body, $limit ) = @_;

    my $has_curl    = ( $config{CURL} and -x $config{CURL} ) ? 1 : 0;
    my @res;

    # #
    #   Method 3: curl/wget 
    # #

    if ( $GET_METHOD == 3 )
    {
        @res = $has_curl
            ? _post_curl( $url, $headers, $body, $limit )
            : _post_tiny( $url, $headers, $body, $limit );

        return @res[ 0 .. 2 ];
    }

    @res = $GET_METHOD == 2
        ? _post_lwp( $url, $headers, $body, $limit )
        : _post_tiny( $url, $headers, $body, $limit );

    return @res[ 0 .. 2 ]
        if !$res[ 3 ] or !$has_curl;

    ConfigServer::Logger::logfile( __PACKAGE__ . " :: POST not sent [ $res[1] ]; using curl" )
        if $config{DEBUG};

    @res = _post_curl( $url, $headers, $body, $limit );

    return @res[ 0 .. 2 ];
}

# #
#	URLGet › Post
#   
#   Send http POST with custom headers/body, but use the method,
#   proxy, and agent from URLGet->new( ).
#   
#   Only allows urls under 2048 chars.
# #

sub post
{
    my ( $self, $url, $opts ) = @_;

    $opts = {}
        if !defined( $opts );

    return ( 1, 'Invalid opts: must be a hashref', 0 )
        if ref( $opts ) ne 'HASH';

    # #
    #   Reject opt names that aren't:
    #       headers
    #       body
    #       timeout
    # #

    my @opts_unknown = grep { !/\A(?:headers|body|timeout)\z/ } sort keys %{$opts};
    return ( 1, 'Invalid opts: unknown [ ' . join( ', ', @opts_unknown ) . ' ]', 0 )
        if @opts_unknown;

    return ( 1, 'Invalid opts: timeout must be positive int', 0 )
        if defined( $opts->{timeout} ) and ( $opts->{timeout} !~ /\A\d+\z/ or $opts->{timeout} <= 0 );

    return ( 1, 'Invalid url: url not specified', 0 )
        if !defined( $url ) or ref( $url );

    return ( 1, 'Invalid url: control chars not allowed', 0 )
        if $url =~ /[\x{0000}-\x{001F}\x{007F}]/;

    return ( 1, 'Invalid url: exceeds max len', 0 )
        if length( $url ) > GET_URL_LEN_MAX;

    return ( 1, 'Invalid url: only http and https urls allowed', 0 )
        if $url !~ m{^https?://}i;

    my $err = _post_headers_check( $opts->{headers} );
    return ( 1, $err, 0 )
        if $err ne '';

    # #
    #   Reject POST: http://user:pass@
    #   
    #   Don't allow login credentials in url for POST request.
    #   
    #   @warn       Not the same as login credentials being allowed in
    #               our GET request.
    # #

    my %headers = defined( $opts->{headers} ) ? %{ $opts->{headers} } : ( );
    return ( 1, 'Invalid url: Auth header requires https', 0 )
        if $url !~ m{^https://}i and grep { lc( $_ ) eq 'authorization' } keys %headers;

    return ( 1, 'Invalid url: login in url ( user:pass@ ) requires https', 0 )
        if $url =~ m{\Ahttp://[^/?#]*@}i;

    my $body = defined( $opts->{body} ) ? $opts->{body} : '';
    return ( 1, 'Invalid body: must be a string', 0 )
        if ref( $body );

    # #
    #   Same rules for every method; curl cfg can't carry nul,
    #   reads leading @ as file path
    # #

    return ( 1, 'Invalid body: nul bytes not allowed', 0 )
        if index( $body, "\x{0000}" ) >= 0;

    return ( 1, 'Invalid body: cannot start with @', 0 )
        if $body =~ /\A@/;

    utf8::encode( $body )
        if utf8::is_utf8( $body );

    my $timeout         = _timeout_limit( $opts->{timeout}, GET_TIMEOUT_DEFAULT );
    my $url_redacted    = _redact( $url );
    my $code            = 0;

    ConfigServer::Logger::logfile( __PACKAGE__ . " :: Start POST for url $url_redacted" )
        if $config{DEBUG};

    my ( $status, $text ) = _with_alarm_timeout(
        $timeout,
        sub
        {
            my @res     = _post_route( $url, \%headers, $body, $timeout );
            $code       = $res[ 2 ] || 0;

            return @res[ 0, 1 ];
        },
        $url
    );

    ConfigServer::Logger::logfile( __PACKAGE__ . " :: Completed POST for url $url_redacted ( http $code )" )
        if $config{DEBUG};

    return ( $status ? 1 : 0, defined( $text ) ? $text : '', $code );
}

1;