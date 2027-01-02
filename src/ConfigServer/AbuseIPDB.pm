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
#   @updated            25.12.2026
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

package ConfigServer::AbuseIPDB;

use strict;
use lib '/usr/local/csf/lib';
use Carp;
use HTTP::Tiny;
use JSON::Tiny();
use ConfigServer::Config;
use ConfigServer::Logger qw(logfile);

use Exporter qw(import);
our $VERSION     = 1.00;
our @ISA         = qw(Exporter);
our @EXPORT_OK   = qw(abuseipdb_report abuseipdb_categories abuseipdb_comment abuseipdb_rate_ok abuseipdb_rate_increment);

# #
#   AbuseIPDB reporting settings. These are loaded from /etc/csf/csf.conf by
#   ConfigServer::Config on the first report; the package variables below hold
#   the defaults and can be overridden directly (used by the test suite).
#   The API key is stored inline in csf.conf (ABUSEIPDB_APIKEY) and masked in
#   the web interface like a password.
# #

our $HTTP             = HTTP::Tiny->new(timeout => 10);
our $ENABLED          = 0;
our $APIKEY           = '';
our $CONFIDENCE_LIMIT = 25;
our $SERVER_IP        = '';
our $SERVER_DOMAIN    = '';
our $RATE_LIMIT       = 1000;
our $COUNTER_FILE     = '/var/lib/csf/abuseipdb.count';

# Auto-detected scrubbing identity (see _scrub_identity()). Derived from the
# host so comments never leak the server's hostname, its virtual domains or
# home paths. Empty until the first comment is built.
our $SCRUB_HOSTNAME   = '';
our $SCRUB_DOMAIN     = '';

# #
#   abuseipdb_categories
#	
#   Maps an lfd trigger (and, for LF_TRIGGER / LF_CUSTOMTRIGGER, the block
#   message) to AbuseIPDB category IDs. Mirrors the mapping in csf_report.sh.
#	
#   @param   trigger     lfd trigger name (e.g. LF_SSHD, LF_DISTATTACK)
#   @param   message     block message (used for LF_TRIGGER/LF_CUSTOMTRIGGER)
#   @return          array reference of category IDs, or undef if unknown
# #

sub abuseipdb_categories {
    my ($trigger, $message) = @_;

    $trigger = defined($trigger) ? $trigger : '';
    $message = defined($message) ? $message : '';

    # Subnet-level triggers (netblock / connection-table subnet) block whole
    # ranges; AbuseIPDB expects single addresses, so they are skipped.
    if ($trigger eq 'LF_NETBLOCK_COUNT' or $trigger eq 'CT_SUBNET_LIMIT') {
        return undef;
    }

    # Message-based triggers: the trigger name alone is not specific enough.
    if ($trigger eq 'LF_CUSTOMTRIGGER' or $trigger eq 'LF_TRIGGER') {
        return ['22','18']  if $message =~ /sshd/;
        return ['21']      if $message =~ /nginx_404|nginx_htfiles/;
        return ['19']      if $message =~ /nginx_conn_limit/;
        return ['18']      if $message =~ /pop3d|imapd|smtpauth|eximsyntax/;
        return ['5']       if $message =~ /ftpd/;
        return ['4','21']  if $message =~ /mod_security|htpasswd/;
        return ['18']      if $message =~ /bind/;
        return ['21','5']  if $message =~ /cpanel|directadmin|interworx|cyberpanel|cwp|vesta|webmin|whm|webmail|suhosin/;
        return ['4']       if $message =~ /mod_qos/;
        return ['21']      if $message =~ /symlink/;
        return ['18'];
    }

    my %map = (
        LF_SSHD               => ['22','18'],
        LF_DISTATTACK         => ['4'],
        LF_DISTFTP            => ['4','5'],
        LF_WEBMIN_EMAIL_ALERT => ['18','21'],
        LF_DISTSMTP           => ['4'],
        LF_DISTMYSQL          => ['4'],
        LF_EXIMSYNTAX         => ['18'],
        PS_LIMIT              => ['14'],
    );

    return $map{$trigger} // ['18'];
}

# #
#   _scrub_identity
#	
#   Derives the scrubbing identity from the host so comments never leak it:
#   hostname -f gives the FQDN (falling back to the configured SERVER_DOMAIN),
#   and the parent domain is the last two labels of that FQDN. Cached in the
#   package variables so it runs once per process.
# #

sub _scrub_identity {
    return if length($SCRUB_HOSTNAME);

    my $fqdn = `hostname -f 2>/dev/null`;
    chomp($fqdn);
    $fqdn =~ s/^\s+|\s+$//g;
    $fqdn =~ s/\.$//g;

    if (!length($fqdn) || index($fqdn, '.') < 0) {
        $fqdn = defined($SERVER_DOMAIN) ? $SERVER_DOMAIN : '';
    }

    $SCRUB_HOSTNAME = $fqdn;

    my @labels = split(/\./, $SCRUB_HOSTNAME);
    if (@labels >= 3) {
        # sub.domain.tld -> domain.tld (the parent domain).
        $SCRUB_DOMAIN = join('.', $labels[-2], $labels[-1]);
    } elsif (@labels == 2) {
        $SCRUB_DOMAIN = $SCRUB_HOSTNAME;
    }
}

# #
#   abuseipdb_comment
#	
#   Builds the AbuseIPDB comment from the block message and logs. Keeps only
#   the log lines that mention the reported IP, scrubs the server's own IP and
#   domain plus the auto-detected hostname, parent domain and home paths
#   (privacy), and truncates to AbuseIPDB's 1024 character limit.
#	
#   @param   %args         message, ip, ports, direction, trigger, logs,
#                          server_ip, server_domain
#   @return          the comment string
# #

sub abuseipdb_comment {
    my (%args) = @_;

    my $message   = defined($args{message})   ? $args{message}   : '';
    my $ip        = defined($args{ip})        ? $args{ip}        : '';
    my $ports     = defined($args{ports})     ? $args{ports}     : '';
    my $direction = defined($args{direction}) ? $args{direction} : '';
    my $trigger   = defined($args{trigger})   ? $args{trigger}   : '';
    my $logs      = defined($args{logs})      ? $args{logs}      : '';

    # Keep only the log lines that mention this IP (mirrors csf_report.sh).
    my @lines;
    if (length($ip)) {
        @lines = grep { index($_, $ip) >= 0 } split(/\n/, $logs);
    } else {
        @lines = split(/\n/, $logs);
    }

    my $comment = "$message; IP: $ip; Ports: $ports; Direction: $direction; Trigger: $trigger; Logs: " . join(' ', @lines);

    # Scrub the server's own identity from the comment (privacy): the explicit
    # IP/domain, then the auto-detected hostname, parent domain and home paths.
    if (defined($args{server_ip}) && length($args{server_ip})) {
        $comment =~ s/\Q$args{server_ip}\E//g;
    }
    if (defined($args{server_domain}) && length($args{server_domain})) {
        $comment =~ s/\Q$args{server_domain}\E//g;
    }

    _scrub_identity();

    # Any <label>.<parent-domain> virtual host (nginx Host/Referer headers and
    # filesystem paths) -> *.* ; catches all current and future vhosts. Run this
    # before the bare-hostname pass so FQDNs collapse to a single *.* .
    if (length($SCRUB_DOMAIN)) {
        my $re = qr/\b(?:[A-Za-z0-9-]+\.)*\Q$SCRUB_DOMAIN\E\b/;
        $comment =~ s/$re/*.*/g;
    }

    # Bare hostname (e.g. the syslog prefix "host1 sshd[...]").
    if (length($SCRUB_HOSTNAME)) {
        my ($host) = split(/\./, $SCRUB_HOSTNAME);
        if (defined($host) && length($host)) {
            my $re = qr/\b\Q$host\E\b/;
            $comment =~ s/$re/*/g;
        }
    }

    # Home paths (/home/<user>/...) -> /home/* (never leak the home directory).
    $comment =~ s{/home/[A-Za-z0-9_-]+}{/home/*}g;

    # AbuseIPDB caps comments at 1024 characters.
    if (length($comment) > 1024) {
        $comment = substr($comment, 0, 1024);
    }

    return $comment;
}

# #
#   abuseipdb_rate_ok
#	
#   Returns true when the daily report cap has not been reached. The counter
#   lives in $COUNTER_FILE as "YYYY-MM-DD count" and resets at UTC midnight.
#   A limit of 0 disables the cap entirely.
#	
#   @return          1 if reporting is allowed, 0 if the cap is reached
# #

sub abuseipdb_rate_ok {
    _load_config();

    my $limit = 0 + $RATE_LIMIT;
    if ($limit <= 0) { return 1; }

    my $today = POSIX::strftime('%Y-%m-%d', gmtime());
    my $count = abuseipdb_rate_count($today);

    if ($count >= $limit) {
        logfile("ABUSEIPDB: daily report limit reached ($count/$limit); skipping");
        return 0;
    }

    return 1;
}

# #
#   abuseipdb_rate_increment
#	
#   Increments the daily report counter after a successful report. The counter
#   resets when the stored date is not today.
#	
#   @return          1 on success, 0 if the counter file cannot be written
# #

sub abuseipdb_rate_increment {
    _load_config();

    my $limit = 0 + $RATE_LIMIT;
    if ($limit <= 0) { return 1; }

    my $today = POSIX::strftime('%Y-%m-%d', gmtime());
    my $count = abuseipdb_rate_count($today);

    open(my $out, '>', $COUNTER_FILE) or do {
        logfile("ABUSEIPDB: cannot write rate counter [$COUNTER_FILE]: $!");
        return 0;
    };
    print $out "$today " . ($count + 1) . "\n";
    close($out);

    return 1;
}

# #
#   abuseipdb_rate_count
#	
#   Reads the daily report counter for a given UTC date. Returns 0 when the
#   file is missing or holds a different date (i.e. the counter has reset).
#	
#   @param   today     UTC date string (YYYY-MM-DD)
#   @return          the number of reports recorded today
# #

sub abuseipdb_rate_count {
    my ($today) = @_;

    open(my $fh, '<', $COUNTER_FILE) or return 0;
    my $line = <$fh>;
    close($fh);

    if (defined($line) && $line =~ /^\s*(\d{4}-\d{2}-\d{2})\s+(\d+)\s*$/) {
        my ($stored, $count) = ($1, $2);
        return $stored eq $today ? 0 + $count : 0;
    }

    return 0;
}

# #
#   abuseipdb_uri_escape
#	
#   Percent-encodes a string for use in an AbuseIPDB query string.
#	
#   @param   str         the value to encode
#   @return          the encoded value
# #

sub abuseipdb_uri_escape {
    my ($str) = @_;
    $str =~ s/([^A-Za-z0-9\-_.~])/sprintf('%%%02X', ord($1))/g;
    return $str;
}

# #
#   _load_config
#	
#   Loads the AbuseIPDB settings from /etc/csf/csf.conf once per process.
#   Missing keys keep the defaults declared above.
# #

sub _load_config {
    my $config = ConfigServer::Config->loadconfig();
    my %config = $config->config();

    $ENABLED          = $config{ABUSEIPDB_REPORT}          if defined($config{ABUSEIPDB_REPORT});
    $APIKEY           = $config{ABUSEIPDB_APIKEY}          if defined($config{ABUSEIPDB_APIKEY});
    $SERVER_IP        = $config{ABUSEIPDB_SERVER_IP}       if defined($config{ABUSEIPDB_SERVER_IP});
    $SERVER_DOMAIN    = $config{ABUSEIPDB_SERVER_DOMAIN}   if defined($config{ABUSEIPDB_SERVER_DOMAIN});

    my $limit = $config{ABUSEIPDB_CONFIDENCE_LIMIT};
    $CONFIDENCE_LIMIT = 0 + $limit if (defined($limit) && length($limit));

    my $rate = $config{ABUSEIPDB_RATE_LIMIT};
    $RATE_LIMIT = 0 + $rate if (defined($rate) && length($rate));
}

# #
#   abuseipdb_report
#	
#   Reports a blocked IP to AbuseIPDB. Runs synchronously; the caller (lfd.pl)
#   forks and sets an alarm so a slow API never blocks lfd.
#	
#   Steps: enabled check -> daily rate cap -> confidence check -> comment ->
#   POST /api/v2/report. Any failure is logged and returns without dying.
#	
#   @param   %args         ip, ports, direction, message, logs, trigger
#   @return          1 on a successful report, undef otherwise
# #

sub abuseipdb_report {
    my (%args) = @_;

    _load_config();

    if ($ENABLED ne 1) { return; }

    my $ip        = defined($args{ip})        ? $args{ip}        : '';
    my $ports     = defined($args{ports})     ? $args{ports}     : '';
    my $direction = defined($args{direction}) ? $args{direction} : '';
    my $message   = defined($args{message})   ? $args{message}   : '';
    my $logs      = defined($args{logs})      ? $args{logs}      : '';
    my $trigger   = defined($args{trigger})   ? $args{trigger}   : '';

    if (!length($ip)) { return; }

    my $categories = abuseipdb_categories($trigger, $message);
    if (!defined($categories) || !scalar(@$categories)) {
        logfile("ABUSEIPDB: no category for trigger [$trigger]; skipping");
        return;
    }

    # API key (inline in csf.conf as ABUSEIPDB_APIKEY; masked in the web GUI).
    my $token = defined($APIKEY) ? $APIKEY : '';
    $token =~ s/^\s+|\s+$//g;

    if (!length($token)) {
        logfile("ABUSEIPDB: API key (ABUSEIPDB_APIKEY) is empty; skipping");
        return;
    }

    # Daily report cap (AbuseIPDB free tier: 1,000 reports/day).
    if (!abuseipdb_rate_ok()) { return; }

    my $comment = abuseipdb_comment(
        message       => $message,
        ip            => $ip,
        ports         => $ports,
        direction     => $direction,
        trigger       => $trigger,
        logs          => $logs,
        server_ip     => $SERVER_IP,
        server_domain => $SERVER_DOMAIN,
    );

    # Confidence check: skip when the score is not above the configured limit.
    my $limit = 0 + $CONFIDENCE_LIMIT;
    if ($limit > 0) {
        my $url = "https://api.abuseipdb.com/api/v2/check?ipAddress=" . abuseipdb_uri_escape($ip) . "&maxAgeInDays=90";
        my $res = $HTTP->get($url, { headers => { 'Key' => $token, 'Accept' => 'application/json' } });

        if (!$res->{success}) {
            logfile("ABUSEIPDB: confidence check failed for [$ip]: " . ($res->{status} // '?') . " " . ($res->{reason} // ''));
            return;
        }

        my $data = eval { JSON::Tiny::decode_json($res->{content}) };
        if (!defined($data) || !defined($data->{data})) {
            logfile("ABUSEIPDB: confidence check response invalid for [$ip]; skipping");
            return;
        }

        my $score = 0 + ($data->{data}{abuseConfidenceScore} // 0);
        if ($score <= $limit) {
            logfile("ABUSEIPDB: confidence score $score is not above limit $limit for [$ip]; skipping");
            return;
        }
    }

    # Report. HTTP::Tiny does not form-encode a hashref body (it stringifies
    # it to HASH(0x...)), which makes AbuseIPDB return 422 "field is required".
    # post_form() encodes the fields as application/x-www-form-urlencoded.
    my $res = $HTTP->post_form("https://api.abuseipdb.com/api/v2/report", {
        ip         => $ip,
        categories => join(',', @$categories),
        comment    => $comment,
    }, {
        headers => { 'Key' => $token, 'Accept' => 'application/json' },
    });

    if (!$res->{success}) {
        logfile("ABUSEIPDB: report failed for [$ip]: " . ($res->{status} // '?') . " " . ($res->{reason} // ''));
        return;
    }

    abuseipdb_rate_increment();

    my $data  = eval { JSON::Tiny::decode_json($res->{content}) };
    my $score = (defined($data) && defined($data->{data})) ? (0 + ($data->{data}{abuseConfidenceScore} // 0)) : undef;

    logfile("ABUSEIPDB: reported [$ip] categories [" . join(',', @$categories) . "]" . (defined($score) ? " confidence $score" : ""));

    return 1;
}

1;
