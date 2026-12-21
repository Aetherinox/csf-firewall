#!/usr/bin/perl
###############################################################################
# Copyright 2006, Way to the Web Limited
# URL: http://www.waytotheweb.com
# Email: sales@waytotheweb.com
###############################################################################
# start main
BEGIN {
   push(@INC,"/etc/csf");
}

use Fcntl qw(:DEFAULT :flock);
use strict;
#use POSIX;
use POSIX ":sys_wait_h";
use Socket;
use Net::CIDR::Lite;

use vars qw ($debug %logins $pidfile $pid @lffd @lfino @lfbuf $lasttimeout %db
             $count %config %logfiles $childpid $childcnt %logintimeout $cidr
			 %loginproto $cttimeout %ips %cpconfig %ifaces $scriptline @cidrs
			 %scripts $scripttimeout %blockedips $pttimeout %skip $csftimeout
			 $dshieldtimeout $spamhaustimeout $dirwatchtimeout @suspicious
			 %skipfile %sfile %nofiles @matchfile $toomanymatches $pidino
			 %dirwatchfile $dirwatchfiletimeout %skipuser $globaltimeout
			 %skipscript %ports $smtptimeout $timing $dyndnstimeout @lfsize
			 $loadtimeout %relayip $integritytimeout $tar %relays $relaytimeout
			 );

require "/etc/csf/regex.pm";

$debug = 0;
$timing = 0;
$pidfile = "/var/run/lfd.pid";

if (-e "/etc/csf/csf.disable") {
	print "csf and lfd have been disabled\n";
	exit;
}

unless ($debug) {
	if ($pid = fork)  {
		exit 0;
	} elsif (defined($pid)) {
		$pid = $$;
	} else {
		&cleanup(__LINE__,"Error: Can't fork: $!");
	}
}

$0 = "lfd - starting";

$| = 1;

sysopen(PIDFILE, $pidfile, O_RDWR | O_CREAT) or die "Error: Another instance of lfd is running";
flock (PIDFILE, LOCK_EX | LOCK_NB) or die "Error: Another instance of lfd is running";
print PIDFILE "$pid\n";
$pidino = (stat($pidfile))[1];

unless ($debug) {
	setpgrp(0, 0);
	close(STDIN);
	close(STDOUT);
	close(STDERR);
	chdir("/etc/csf");
}

$SIG{INT} = \&cleanup;
$SIG{TERM} = \&cleanup;
$SIG{HUP} = \&cleanup;
$SIG{__DIE__} = sub {&cleanup(@_);};
$SIG{CHLD} = sub {$childcnt++};

my %configsetting;
open (IN, "</etc/csf/csf.conf") or &cleanup(__LINE__,$!);
my @config = <IN>;
close (IN);
chomp @config;

foreach my $line (@config) {
	if ($line =~ /^\#/) {next}
	if ($line !~ /=/) {next}
	my ($name,$value) = split (/=/,$line);
	$name =~ s/\s//g;
	if ($value =~ /\"(.*)\"/) {
		$value = $1;
	} else {
		&cleanup(__LINE__,"Error: Invalid configuration line");
	}
	if ($configsetting{$name}) {&cleanup(__LINE__,"Error: Setting $name is repeated in /etc/csf/csf.conf - you must remove the duplicates and then restart csf and lfd.")}
	$config{$name} = $value;
	$configsetting{$name} = 1;
}
if (-e "/etc/csf/csf.tempconf") {unlink ("/etc/csf/csf.tempconf")}
#if (-e "/etc/csf/csf.tempban") {unlink ("/etc/csf/csf.tempban")}

unless ($config{GENERIC}) {
	open (IN, "</etc/wwwacct.conf") or &cleanup(__LINE__,"Error: Could not open /etc/wwwacct.conf: $!");
	flock (IN, LOCK_SH) or &cleanup(__LINE__,"Error: Could not lock /etc/wwwacct.conf:$!");
	my @cpconfig = <IN>;
	close (IN);
	chomp @cpconfig;

	foreach my $line (@cpconfig) {
		if ($line =~ /^\#/) {next}
		my ($name,$value) = split (/\s/,$line,2);
		$cpconfig{$name} = $value;
	}
}

&getethdev;

$cidr = Net::CIDR::Lite->new;
if (-e "/etc/csf/csf.ignore") {
	open (IN, "</etc/csf/csf.ignore") or &cleanup(__LINE__,$!);
	flock (IN, LOCK_SH);
	my @ignore = <IN>;
	close (IN);
	chomp @ignore;
	foreach my $line (@ignore) {
		if ($line =~ /^(\d+\.\d+\.\d+\.\d+)\s*/) {$ips{$1} = 1}
		if ($line =~ /^(\d+\.\d+\.\d+\.\d+\/\d+)\s*/) {push @cidrs,$1}
	}
	foreach my $entry (@cidrs) {
		$cidr->add($entry);
	}
}

unless ($config{LF_DAEMON}) {&cleanup(__LINE__,"Error: LF_DAEMON not enabled in /etc/csf/csf.config")}
if ($config{LF_CPANEL}) {$logfiles{$config{CPANEL_LOG}} = 1}
if ($config{LF_SSHD} or $config{LF_SSH_EMAIL_ALERT}) {$logfiles{$config{SSHD_LOG}} = 1}
if ($config{LF_SU_EMAIL_ALERT}) {$logfiles{$config{SU_LOG}} = 1}
if ($config{LF_FTPD}) {$logfiles{$config{FTPD_LOG}} = 1}
if ($config{LF_SCRIPT_ALERT}) {$logfiles{$config{SCRIPT_LOG}} = 1}
if ($config{LF_SMTPAUTH}) {$logfiles{$config{SMTPAUTH_LOG}} = 1}

if ($config{LF_HTACCESS}) {$logfiles{$config{HTACCESS_LOG}} = 1}
if ($config{LF_MODSEC}) {$logfiles{$config{MODSEC_LOG}} = 1}

if ($config{LF_POP3D} or $config{LT_POP3D}) {$logfiles{$config{POP3D_LOG}} = 1}
if ($config{LF_IMAPD} or $config{LT_IMAPD}) {$logfiles{$config{IMAPD_LOG}} = 1}

if ($config{LT_IMAPD}) {$loginproto{imapd} = $config{LT_IMAPD}}
if ($config{LT_POP3D}) {$loginproto{pop3d} = $config{LT_POP3D}}

&logfile("daemon started");

if ($config{LF_CSF}) {
	&logfile("CSF Tracking...");
	&csfcheck;
	$csftimeout = 0;
}

if ($config{PT_LOAD}) {
	&logfile("LOAD Tracking...");
	&loadcheck;
	$loadtimeout = 0;
}

if ($config{DYNDNS}) {
	&logfile("DYNDNS Tracking...");
	&dyndns;
	$dyndnstimeout = 0;
}

if ($config{LF_GLOBAL}) {
	&logfile("Global List Tracking...");
	&global;
	$globaltimeout = 0;
}

if ($config{LF_DSHIELD}) {
	&logfile("DSHIELD Tracking...");
	&dshield;
	$dshieldtimeout = 0;
}

if ($config{LF_SPAMHAUS}) {
	&logfile("SPAMHAUS Tracking...");
	&spamhaus;
	$spamhaustimeout = 0;
}

if ($config{LF_INTEGRITY}) {
	&logfile("System Integrity Tracking...");
	&integrity("start");
	$integritytimeout = 0;
}

if ($config{LF_DIRWATCH}) {
	if (-e "/etc/csf/csf.fignore") {
		open (IN, "</etc/csf/csf.fignore") or &cleanup(__LINE__,$!);
		flock (IN, LOCK_SH);
		my @fignore = <IN>;
		close (IN);
		chomp @fignore;
		foreach my $line (@fignore) {
			if ($line =~ /^\#/) {next}
			if ($line eq "") {next}
			if ($line =~ /\*/) {
				push @matchfile, $line;
			}
			elsif ($line =~ /^user:(.*)/) {
				$skipuser{$1} = 1;
			}
			else {
				$skipfile{$line} = 1;
			}
		}
	}
	if (-e "/etc/csf/csf.tempfiles") {unlink ("/etc/csf/csf.tempfiles")}
	if (-e "/etc/csf/csf.dwdisable") {unlink ("/etc/csf/csf.dwdisable")}
	&logfile("Directory Watching...");
	$dirwatchtimeout = 0;
}

if ($config{LF_DIRWATCH_FILE}) {
	if (-e "/etc/csf/csf.dirwatch") {
		open (IN, "</etc/csf/csf.dirwatch") or &cleanup(__LINE__,$!);
		flock (IN, LOCK_SH);
		my @dirwatch = <IN>;
		close (IN);
		chomp @dirwatch;
		foreach my $line (@dirwatch) {
			if ($line =~ /^\#/) {next}
			if ($line eq "") {next}
			$dirwatchfile{$line} = 1;
		}
	}
	&logfile("Directory File Watching...");
	&dirwatchfile;
	$dirwatchfiletimeout = 0;
}

if ($config{LF_SCRIPT_ALERT}) {
	&logfile("Email Script Tracking...");
	if (-e "/etc/csf/csf.signore") {
		open (IN, "</etc/csf/csf.signore") or &cleanup(__LINE__,$!);
		flock (IN, LOCK_SH);
		my @signore = <IN>;
		close (IN);
		chomp @signore;
		foreach my $line (@signore) {
			if ($line =~ /^\#/) {next}
			if ($line eq "") {next}
			$skipscript{$line} = 1;
		}
	}
}

if ($config{RT_RELAY_ALERT} or $config{RT_AUTHRELAY_ALERT} or $config{RT_POPRELAY_ALERT} or $config{RT_LOCALRELAY_ALERT}) {
	&logfile("Email Relay Tracking...");
}


if ($config{CT_LIMIT}) {
	&logfile("Connection Tracking...");
	&connectiontracking;
	$cttimeout = 0;
}

if ($config{PT_LIMIT}) {
	if (-e "/etc/csf/csf.pignore") {
		open (IN, "</etc/csf/csf.pignore") or &cleanup(__LINE__,$!);
		flock (IN, LOCK_SH);
		my @pignore = <IN>;
		close (IN);
		chomp @pignore;
		foreach my $line (@pignore) {
			if ($line =~ /^\#/) {next}
			if ($line eq "") {next}
			my ($item,$rule) = split(/:/,$line,2);
			if ($item =~ /^(cmd|exe|user)$/) {
				$skip{$item}{$rule} = 1;
				if ($item eq "exe") {
					$rule .= " (deleted)";
					$skip{$item}{$rule} = 1;
				}
			}
		}
	}
	if (-e "/etc/csf/csf.temppids") {unlink ("/etc/csf/csf.temppids")}
	&logfile("Process Tracking...");
	&processtracking;
	$pttimeout = 0;
}

if ($config{PT_SMTP}) {
	&logfile("SMTP Process Tracking...");
	$smtptimeout = 0;
}

if ($config{PT_USERPROC}) {
	&logfile("User Process Tracking...");
}

if ($config{LF_SSH_EMAIL_ALERT}) {
	&logfile("SSH Tracking...");
}
if ($config{LF_SU_EMAIL_ALERT}) {
	&logfile("SU Tracking...");
}

if ($config{LF_SELECT} and !$config{LF_TRIGGER}) {
	$ports{pop3d} = "110,995";
	$ports{imapd} = "143,993";
	$ports{htpasswd} = "80,443";
	$ports{mod_security} = "80,443";
	$ports{cpanel} = "2082,2083";
	$ports{whm} = "2086,2087";
	$ports{webmail} = "2095,2096";
	$ports{ftpd} = "20,21";
	$ports{smtpauth} = "25,465";

	opendir (DIR, "/etc/chkserv.d");
	while (my $file = readdir (DIR)) {
		if ($file =~ /exim-(\d+)/) {$ports{smtpauth} .= ",$1"}
	}
	closedir (DIR);

	$ports{sshd} = "22";
	open (IN, "</etc/ssh/sshd_config") or die $!;
	flock (IN, LOCK_SH) or die $!;
	my @sshconfig = <IN>;
	close (IN);
	chomp @sshconfig;
	foreach my $line (@sshconfig) {
		if ($line =~ /^Port (\d+)/) {$ports{sshd} = $1}
	}
}

$lasttimeout = 0;
$scriptline = "";
my $lastline = "";
$scripttimeout = 0;
while (1)  {
	my $timer = time;
	if ($timing) {$timer = &timer("start","heartbeat",$timer)}

	seek (PIDFILE, 0, 0);
	my @piddata = <PIDFILE>;
	chomp @piddata;
	if (($pid ne $piddata[0]) or ($pidino ne (stat($pidfile))[1])) {
		&logfile("Error: PID mismatch - died");
		exit;
	}

	if (-e "/etc/csf/csf.tempconf") {
		open (IN, "</etc/csf/csf.tempconf") or &cleanup(__LINE__,$!);
		my @config = <IN>;
		close (IN);
		chomp @config;

		foreach my $line (@config) {
			if ($line =~ /^\#/) {next}
			if ($line !~ /=/) {next}
			my ($name,$value) = split (/=/,$line);
			$name =~ s/\s//g;
			if ($value =~ /\"(.*)\"/) {
				$value = $1;
			} else {
				&cleanup(__LINE__,"Error: Invalid configuration line");
			}
			$config{$name} = $value;
		}
	}

	$count = 0;
	$0 = "lfd - scanning log files";
	undef %relayip;
	if ($config{RELAYHOSTS}) {
		open (IN, "</etc/relayhosts");
		flock (IN, LOCK_SH);
		my @relayhosts = <IN>;
		close (IN);
		chomp @relayhosts;

		foreach my $ip (@relayhosts) {
			if (&checkip($ip)) {$relayip{$ip} = 1}
		}
	}
	undef %relayip;
	if ($config{DYNDNS}) {
		open (IN, "</etc/csf/csf.tempdyn");
		flock (IN, LOCK_SH);
		my @relayhosts = <IN>;
		close (IN);
		chomp @relayhosts;

		foreach my $ip (@relayhosts) {
			if (&checkip($ip)) {$relayip{$ip} = 1}
		}
	}
	foreach my $lgfile (keys %logfiles) {
		my $totlines = 0;
		my @data;
		while (my $line = &getlogfile($lgfile,$count,$totlines))  {
			if ($line eq "reopen") {
				undef @data;
				last;
			} else {
				$totlines ++;
				push @data, $line;
			}
		}
		foreach my $line (@data) {
			if (($lastline ne "") and ($line =~ /last message repeated (\d+) times/)) {
				for (my $x = 0;$x <$1 ;$x++) {
					&dochecks($lastline,$lgfile);
				}
			} else {
				&dochecks($line,$lgfile);
				$lastline = $line;
			}
		}
		$lastline = "";
		$count++;
	}

	if ($config{CT_LIMIT}) {
		if ($cttimeout > $config{CT_INTERVAL}) {
			&connectiontracking;
			$cttimeout = 0;
		}
		$cttimeout+=$config{LF_PARSE};
	}

	if ($config{LF_GLOBAL}) {
		if ($globaltimeout > $config{LF_GLOBAL}) {
			&global;
			$globaltimeout = 0;
		}
		$globaltimeout+=$config{LF_PARSE};
	}

	if ($config{LF_DSHIELD}) {
		if ($dshieldtimeout > $config{LF_DSHIELD}) {
			&dshield;
			$dshieldtimeout = 0;
		}
		$dshieldtimeout+=$config{LF_PARSE};
	}

	if ($config{LF_SPAMHAUS}) {
		if ($spamhaustimeout > $config{LF_SPAMHAUS}) {
			&spamhaus;
			$spamhaustimeout = 0;
		}
		$spamhaustimeout+=$config{LF_PARSE};
	}

	if ($config{LF_INTEGRITY}) {
		if ($integritytimeout > $config{LF_INTEGRITY}) {
			&integrity("check");
			$integritytimeout = 0;
		}
		$integritytimeout+=$config{LF_PARSE};
	}

	if ($config{LF_DIRWATCH}) {
		if (not -e "/etc/csf/csf.dwdisable") {
			if ($dirwatchtimeout > $config{LF_DIRWATCH}) {
				&dirwatch;
				$dirwatchtimeout = 0;
			}
			$dirwatchtimeout+=$config{LF_PARSE};
		}
	}

	if ($config{LF_DIRWATCH_FILE}) {
		if ($dirwatchfiletimeout > $config{LF_DIRWATCH_FILE}) {
			&dirwatchfile;
			$dirwatchfiletimeout = 0;
		}
		$dirwatchfiletimeout+=$config{LF_PARSE};
	}

	if ($config{LF_CSF}) {
		if ($csftimeout > 300) {
			&csfcheck;
			$csftimeout = 0;
		}
		$csftimeout+=$config{LF_PARSE};
	}

	if ($config{PT_LOAD}) {
		if ($loadtimeout > $config{PT_LOAD}) {
			&loadcheck;
			$loadtimeout = 0;
		}
		$loadtimeout+=$config{LF_PARSE};
	}

	if ($config{DYNDNS}) {
		if ($dyndnstimeout > $config{DYNDNS}) {
			&dyndns;
			$dyndnstimeout = 0;
		}
		$dyndnstimeout+=$config{LF_PARSE};
	}

	if ($config{PT_LIMIT}) {
		if ($pttimeout >= $config{PT_INTERVAL}) {
			&processtracking;
			$pttimeout = 0;
		}
		$pttimeout+=$config{LF_PARSE};
	}

	if ($config{PT_SMTP}) {
		if ($smtptimeout >= $config{PT_SMTP}) {
			&smtptracking;
			$smtptimeout = 0;
		}
		$smtptimeout+=$config{LF_PARSE};
	}
	if ($config{LT_POP3D}) {
		$logintimeout{pop3d}+=$config{LF_PARSE};
		if ($logintimeout{pop3d} >= 3600) {
			undef $logintimeout{pop3d};
			undef $logins{pop3d};
		}
	}
	if ($config{LT_IMAPD}) {
		$logintimeout{imapd}+=$config{LF_PARSE};
		if ($logintimeout{imapd} >= 3600) {
			undef $logintimeout{imapd};
			undef $logins{imapd};
		}
	}
	if ($config{LF_SCRIPT_ALERT}) {
		$scripttimeout+=$config{LF_PARSE};
		if ($scripttimeout >= 3600) {
			$scripttimeout = 0;
			undef %scripts;
		}
	}
	if ($config{RT_RELAY_ALERT} or $config{RT_AUTHRELAY_ALERT} or $config{RT_POPRELAY_ALERT} or $config{RT_LOCALRELAY_ALERT}) {
		$relaytimeout+=$config{LF_PARSE};
		if ($relaytimeout >= 3600) {
			$relaytimeout = 0;
			undef %relays;
		}
	}

	&ipunblock;

	if ($timing) {$timer = &timer("stop","heartbeat",$timer)}
	$0 = "lfd - sleeping";
	sleep $config{LF_PARSE};
	$lasttimeout+=$config{LF_PARSE};
	if ($lasttimeout >= $config{LF_INTERVAL}) {
		$lasttimeout = 0;
		undef %db;
		undef %blockedips;
	}

	if ($childcnt) {&reaper}
}

exit;

# end main
###############################################################################
# start dochecks
sub dochecks {
	my $line = shift;
	my $lgfile = shift;
	my ($reason, $ip, $app) = &processline ($line,$lgfile);
	if (($ip) and ($ip ne '127.0.0.1') and !&ignoreip($ip)) {
		$db{$ip}{count}++;
		$db{$ip}{text} .= "$line\n";
		$db{$ip}{apps} .= $app." ";
		$db{$ip}{appscount}{$app}++;

		my $hits;
		my $trigger;
		my $setting;
		if ($config{LF_TRIGGER}) {
			$hits = $db{$ip}{count};
			$trigger = "LF_TRIGGER";
		} else {
			$hits = $db{$ip}{appscount}{$app};
			if ($app eq "sshd") {$trigger = "LF_SSHD"}
			elsif ($app eq "pop3d") {$trigger = "LF_POP3D"}
			elsif ($app eq "imapd") {$trigger = "LF_IMAPD"}
			elsif ($app eq "ftpd") {$trigger = "LF_FTPD"}
			elsif ($app eq "smtpauth") {$trigger = "LF_SMTPAUTH"}
			elsif ($app eq "htpasswd") {$trigger = "LF_HTACCESS"}
			elsif ($app eq "mod_security") {$trigger = "LF_MODSEC"}
			elsif ($app eq "cpanel") {$trigger = "LF_CPANEL"}
			elsif ($app eq "whm") {$trigger = "LF_CPANEL"}
			elsif ($app eq "webmail") {$trigger = "LF_CPANEL"}
		}

		&logfile("$reason $ip - $hits failure(s) in the last $lasttimeout secs");

		if ($hits >= $config{$trigger}) {
			$0 = "lfd - blocking $ip";
			&block ($ip,$lasttimeout,$hits,$app,$config{"$trigger\_PERM"});
			undef $db{$ip};
			$0 = "lfd - scanning $lgfile";
		}
	}
	elsif (&ignoreip($ip)) {&logfile("$reason $ip - ignored")}

	if ($config{LT_POP3D} or $config{LT_IMAPD}) {
		my ($app, $account, $ip) = &processloginline ($line);
		if ($account and $loginproto{$app} and ($ip ne '127.0.0.1') and !&ignoreip($ip)) {
			$logins{$app}{$account}{$ip}++;
			if ($logins{$app}{$account}{$ip} > $loginproto{$app}) {
				$0 = "lfd - disabling $app logins for $account";
				&logindisable($app,$ip,$logins{$app}{$account}{$ip},$account);
				undef $logins{$app}{$account}{$ip};
				$0 = "lfd - scanning $lgfile";
			}
		}
	}

	if ($config{LF_SSH_EMAIL_ALERT}) {
		my ($account, $ip, $method) = &processsshline ($line);
		if ($account and $ip and ($ip ne '127.0.0.1') and !&ignoreip($ip)) {
			&sshalert($account, $ip, $method);
		}
		elsif (&ignoreip($ip)) {&logfile("*SSH login* from $ip into the $account account using $method authentication - ignored")}
	}

	if ($config{LF_SU_EMAIL_ALERT}) {
		my ($to, $from, $status) = &processsuline ($line);
		if ($to and $from) {
			&sualert($to, $from, $status);
		}
	}

	if ($config{LF_SCRIPT_ALERT} and ($lgfile eq $config{SCRIPT_LOG})) {
		if ($scriptline ne "") {
			$scripts{$scriptline}{cnt}++;
			if ($scripts{$scriptline}{cnt} <= 10) {
				$scripts{$scriptline}{mails} .= "$line\n";
			}
			if ($scripts{$scriptline}{cnt} > $config{LF_SCRIPT_LIMIT}) {
				&scriptalert($scriptline,$scripts{$scriptline}{cnt},$scripts{$scriptline}{mails});
				undef $scripts{$scriptline};
			}
			$scriptline = "";
		}
		if (my $path = &scriptlinecheck($line)) {$scriptline = $path}
	}

	if ((($config{RT_RELAY_ALERT} or $config{RT_AUTHRELAY_ALERT} or $config{RT_POPRELAY_ALERT} or $config{RT_LOCALRELAY_ALERT})) and ($lgfile eq $config{SMTPRELAY_LOG})) {
		my ($ip,$check) = &relaycheck($line);
		if ($ip and ($ip ne "mailnull") and ($ip ne "root")) {
			if ($check eq "RELAY" and !$relays{$ip}{check}) {
				open (IN, "</etc/relayhosts");
				flock (IN, LOCK_SH);
				my @relayhosts = <IN>;
				close (IN);
				chomp @relayhosts;
				if (grep {$_ =~ /^$ip$/} @relayhosts) {$check = "POPRELAY"}
				open (IN, "</etc/alwaysrelay");
				flock (IN, LOCK_SH);
				@relayhosts = <IN>;
				close (IN);
				chomp @relayhosts;
				if (grep {$_ =~ /^$ip$/} @relayhosts) {$check = "POPRELAY"}
			}

			$relays{$ip}{cnt}++;
			unless ($relays{$ip}{check}) {$relays{$ip}{check} = $check}
			if ($relays{$ip}{cnt} <= 10) {
				$relays{$ip}{mails} .= "$line\n";
			}

			if ($relays{$ip}{cnt} > $config{"RT\_$check\_LIMIT"} and ($ip ne '127.0.0.1') and !&ignoreip($ip) and $config{"RT\_$check\_ALERT"}) {
				&relayalert($ip,$relays{$ip}{cnt},$relays{$ip}{check},$relays{$ip}{mails});
				undef $relays{$ip};
			}
		}
	}
}
# end dochecks
###############################################################################
# start getlogfile
sub getlogfile {
	my $logfile = shift;
	my $lfn = shift;
	my $totlines = shift;
    my $junk;
    my $ino;
	my $size;
    my $line;
	my $count;

    if (!defined($lffd[$lfn]))  {
		if (&openlogfile($logfile,$lfn)) {return undef}
    }

    ($junk, $ino, $junk, $junk, $junk, $junk, $junk, $size, $junk) = stat($logfile);

    if ($ino != $lfino[$lfn])  {
		&logfile("$logfile rotated. Reopening log file");
		if (&openlogfile($logfile,$lfn)) {return undef}
	    return "reopen";
    }

	if ($size < $lfsize[$lfn])  {
		&logfile("$logfile has been reset. Reopening log file");
		if (&openlogfile($logfile,$lfn)) {return undef}
	    return "reopen";
    }

	$line = readline($lffd[$lfn]);

	if ($totlines > ($config{LF_PARSE} * 100)) {
		&logfile("Error: Log line flooding/looping in $logfile. Reopening log file");
		if (&openlogfile($logfile,$lfn)) {return undef}
	    return "reopen";
	}
	
	chomp $line;
    if ($line)  {
		$lfsize[$lfn] = $size;
		return $line;
    }

    return undef;
}
# end getlogfile
###############################################################################
# start openlogfile
sub openlogfile {
	my $logfile = shift;
	my $lfn = shift;
    my $junk;

    if (defined($lffd[$lfn]))  {
		close($lffd[$lfn]);
		undef($lffd[$lfn]);
	}

	sysopen($lffd[$lfn], $logfile, O_RDONLY | O_NONBLOCK);
	if (!defined($lffd[$lfn]))  {
		&logfile("Error: Can't open $logfile");
		return 1;
	}
	if (seek($lffd[$lfn], 0, 2) == -1)  {
		&logfile("Error: Can't seek to end of $logfile");
		return 1;
	}

	&logfile("Watching $logfile...");
	($junk, $lfino[$lfn], $junk, $junk, $junk, $junk, $junk, $lfsize[$lfn], $junk) = stat($lffd[$lfn]);

	return 0;
}
# end openlogfile
###############################################################################
# start block
sub block {
	my $ip = shift;
	my $iptick = shift;
	my $ipcount = shift;
	my $app = shift;
	my $temp = shift;

	my $text = $db{$ip}{text};
	my $apps = $db{$ip}{apps};
	unless ($config{LF_TRIGGER}) {$apps = $app}

	if ($blockedips{$ip}) {
		&logfile("$ipcount login failures from $ip within the last $iptick seconds - already blocked");
		return;
	}
	$blockedips{$ip} = 1;

	unless (defined ($childpid = fork)) {
		&cleanup(__LINE__,"Error: cannot fork: $!");
	} 
	unless ($childpid) {
		my $timer = time;
		if ($timing) {$timer = &timer("start","block",$timer)}
		my %logapps;
		my $apptext;
		foreach my $app (split(/ /,$apps)) {$logapps{$app} = 1}
		foreach my $key (keys %logapps) {
			if ($apptext eq "") {$apptext = $key} else {$apptext .= ",$key"}
		}
		$ipcount .= " ($apptext)";
		my $perm = 1;
		if ($temp > 1) {$perm = 0}

		$0 = "lfd - (child) blocking $ip";
		if ($config{LF_SELECT} and !$config{LF_TRIGGER}) {
			foreach my $port (split(/,/,$ports{$app})) {
				&ipblock($perm,"$ipcount login failures from $ip",$ip,$port,"inout",$temp);
			}
		} else {
			&ipblock($perm,"$ipcount login failures from $ip",$ip,"","inout",$temp);
		}

		my $time = localtime(time);
		$0 = "lfd - (child) logging $ip";

		if ($config{LF_EMAIL_ALERT}) {
			$0 = "lfd - (child) sending alert email for $ip";

			open (IN, "</etc/csf/alert.txt");
			my @alert = <IN>;
			close (IN);
			chomp @alert;

			my $tip = &iplookup($ip);
			open (MAIL, "|$config{SENDMAIL} -f root -t");
			foreach my $line (@alert) {
				$line =~ s/\r//;
				$line =~ s/\[ip\]/$tip/ig;
				$line =~ s/\[ipcount\]/$ipcount/ig;
				$line =~ s/\[iptick\]/$iptick/ig;
				$line =~ s/\[time\]/$time/ig;
				$line =~ s/\[text\]/$text/ig;
				print MAIL $line."\n";
			}
			close (MAIL);

			&logfile("alert email sent for $ip");
		}

		if ($timing) {$timer = &timer("stop","block",$timer)}
		$0 = "lfd - child closing";
		exit;
	}
}
# end block
###############################################################################
# start logindisable
sub logindisable {
	my $app = shift;
	my $ip = shift;
	my $logins = shift;
	my $account = shift;

	my $port = "110";
	my $sport = "995";
	if ($app eq "imapd") {$port = "143"; $sport = "993"}

	unless (defined ($childpid = fork)) {
		&cleanup(__LINE__,"Error: cannot fork: $!");
	} 
	unless ($childpid) {
		my $timer = time;
		if ($timing) {$timer = &timer("start","logindisable",$timer)}
		my $time = localtime(time);
		my $flush = (3600-$logintimeout{$app});

		open (IN, "</etc/csf/csf.allow") or &cleanup(__LINE__,"Error: Could not open /etc/csf/csf.allow: $!");
		flock (IN, LOCK_SH) or &cleanup(__LINE__,"Error: Could not lock /etc/csf/csf.allow: $!");
		my @allow = <IN>;
		close (IN) or &cleanup(__LINE__,"Error: Could not close /etc/csf/csf.allow: $!");
		chomp @allow;

		if (grep {$_ =~ /^$ip$/} @allow) {
			&logfile("lfd: $app - $logins logins in $logintimeout{$app} secs from $ip for $account exceeds $loginproto{$app}/hour - IP in allow file so not blocked");
		} else {
			&ipblock(0,"$app - $logins logins in $logintimeout{$app} secs from $ip for $account exceeds $loginproto{$app}/hour",$ip,"$port,$sport","in",$flush);

			if ($config{LT_EMAIL_ALERT}) {
				$0 = "lfd - (child) sending alert email for $account";

				open (IN, "</etc/csf/tracking.txt");
				my @alert = <IN>;
				close (IN);
				chomp @alert;

				my $tip = &iplookup($ip);
				open (MAIL, "|$config{SENDMAIL} -f root -t");
				foreach my $line (@alert) {
					$line =~ s/\r//;
					$line =~ s/\[ip\]/$tip/ig;
					$line =~ s/\[app\]/$app/ig;
					$line =~ s/\[logins\]/$logins/ig;
					$line =~ s/\[account\]/$account/ig;
					$line =~ s/\[timeout\]/$logintimeout{$app}/ig;
					$line =~ s/\[time\]/$time/ig;
					$line =~ s/\[flush\]/$flush/ig;
					$line =~ s/\[rate\]/$loginproto{$app}/ig;
					print MAIL $line."\n";
				}
				close (MAIL);

				&logfile("tracking email sent for $account");
			}
		}

		if ($timing) {$timer = &timer("stop","logindisable",$timer)}
		$0 = "lfd - child closing";
		exit;
	}
}
# end logindisable
###############################################################################
# start csfcheck
sub csfcheck {
	unless (defined ($childpid = fork)) {
		&cleanup(__LINE__,"Error: cannot fork: $!");
	} 
	unless ($childpid) {
		my $timer = time;
		if ($timing) {$timer = &timer("start","csfcheck",$timer)}
		$0 = "lfd - (child) checking csf...";

		my @ipdata = `$config{IPTABLES} -L INPUT -n`;
		chomp @ipdata;

		if ($ipdata[0] !~ /Chain INPUT \(policy DROP\)/) {
			if ($config{TESTING}) {
				&logfile("iptables appears to have been flushed, in TESTING mode so *csf startup* ignored");
			} else {
				&logfile("iptables appears to have been flushed, running *csf startup*");
				system("perl /etc/csf/csf.pl -s");
			}
		}

		if ($timing) {$timer = &timer("stop","csfcheck",$timer)}
		$0 = "lfd - child closing";
		exit;
	}
}
# end csfcheck
###############################################################################
# start loadcheck
sub loadcheck {
	unless (defined ($childpid = fork)) {
		&cleanup(__LINE__,"Error: cannot fork: $!");
	} 
	unless ($childpid) {
		my $timer = time;
		if ($timing) {$timer = &timer("start","loadcheck",$timer)}
		$0 = "lfd - (child) checking load...";

		if (-e "/etc/csf/csf.load") {
			open (IN, "</etc/csf/csf.load");
			flock (IN, LOCK_SH);
			my $start = <IN>;
			close (IN);
			chomp $start;
			if (time - $start < $config{PT_LOAD_SKIP}) {
				exit;
			} else {
				unlink ("/etc/csf/csf.load");
			}
		}

		open (IN, "</proc/loadavg");
		my $loadavg = <IN>;
		close (IN);
		chomp $loadavg;
		my @load = split(/\s+/,$loadavg);

		my $reportload = $load[1];
		if ($config{PT_LOAD_AVG} == 1) {$reportload = $load[0]}
		elsif ($config{PT_LOAD_AVG} == 15) {$reportload = $load[2]}
		else {$config{PT_LOAD_AVG} = 5}

		if ($reportload >= $config{PT_LOAD_LEVEL}) {
			&logfile("*LOAD* $config{PT_LOAD_AVG} minute load average is $reportload, threshold is $config{PT_LOAD_LEVEL} - email sent");
			sysopen (OUT, "/etc/csf/csf.load", O_WRONLY | O_CREAT) or &cleanup(__LINE__,"Error: Can't write to file: $!");
			flock (OUT, LOCK_EX);
			print OUT time;
			close (OUT);

			my $proclist;
			eval {
				local $SIG{__DIE__} = undef;
				local $SIG{'ALRM'} = sub {die};
				alarm(15);
				$proclist = `$config{PS} axuf`;
				alarm(0);
			};
			alarm(0);
			if ($@) {$proclist = "Unable to obtain process output within 15 seconds - Timed out"}
			chomp $proclist;

			my $vmstat;
			eval {
				local $SIG{__DIE__} = undef;
				local $SIG{'ALRM'} = sub {die};
				alarm(10);
				$vmstat = `$config{VMSTAT}`;
				alarm(0);
			};
			alarm(0);
			if ($@) {$vmstat = "Unable to obtain vmstat output within 10 seconds - Timed out"}
			chomp $vmstat;

			open (IN, "</etc/csf/loadalert.txt");
			my @alert = <IN>;
			close (IN);
			chomp @alert;

			my $time = localtime(time);
			open (MAIL, "|$config{SENDMAIL} -f root -t");
			foreach my $line (@alert) {
				$line =~ s/\r//;
				$line =~ s/\[loadavg1\]/$load[0]/ig;
				$line =~ s/\[loadavg5\]/$load[1]/ig;
				$line =~ s/\[loadavg15\]/$load[2]/ig;
				$line =~ s/\[loadavg\]/$config{PT_LOAD_AVG}/ig;
				$line =~ s/\[reportload\]/$reportload/ig;
				$line =~ s/\[totprocs\]/$load[3]/ig;
				$line =~ s/\[processlist\]/$proclist/ig;
				$line =~ s/\[vmstat\]/$vmstat/ig;
				$line =~ s/\[time\]/$time/ig;
				print MAIL $line."\n";
			}
			close (MAIL);
		}

		if ($timing) {$timer = &timer("stop","loadcheck",$timer)}
		$0 = "lfd - child closing";
		exit;
	}
}
# end loadcheck
###############################################################################
# start connectiontracking
sub connectiontracking {

	unless (defined ($childpid = fork)) {
		&cleanup(__LINE__,"Error: cannot fork: $!");
	} 
	unless ($childpid) {
		my $timer = time;
		if ($timing) {$timer = &timer("start","connectiontracking",$timer)}
		$0 = "lfd - (child) connection tracking...";

		my @connections;
		my %ipcnt;
		my %iptext;
		my $alarm = int($config{CT_INTERVAL}/10) + 10;
		my $start = time;
		my $tfail = 0;

		open (IN, "</etc/csf/csf.allow") or &cleanup(__LINE__,"Error: Could not open /etc/csf/csf.allow: $!");
		flock (IN, LOCK_SH) or &cleanup(__LINE__,"Error: Could not lock /etc/csf/csf.allow: $!");
		my @allow = <IN>;
		close (IN) or &cleanup(__LINE__,"Error: Could not close /etc/csf/csf.allow: $!");
		chomp @allow;

		eval {
			local $SIG{__DIE__} = undef;
			local $SIG{'ALRM'} = sub {die};
			alarm($alarm);
			@connections = `$config{NETSTAT} -utn`;
			alarm(0);
		};
		alarm(0);
		if ($@) {
			&logfile("check failed - netstat timed out after $alarm seconds");
			$tfail = 1;
		} else {
			chomp @connections;
			foreach my $line (@connections) {
				$line =~ s/\s+/ /g;
				my (undef,undef,undef,undef,$ip,undef) = split (/\s/,$line);
				if ($ip =~ /(\d+\.\d+\.\d+\.\d+)/) {
					$ipcnt{$1}++;
					$iptext{$1} .= $line."\n";
				}
			}
			foreach my $ip (keys %ipcnt) {
				if (($ipcnt{$ip} > $config{CT_LIMIT}) and ($ip ne '127.0.0.1') and !&ignoreip($ip)) {
					if (grep {$_ =~ /^$ip$/} @allow) {
						&logfile("(CT) IP $ip found to have $ipcnt{$ip} connections - IP in allow file so not blocked");
					} else {
						&ipblock($config{CT_PERMANENT},"(CT) IP $ip found to have $ipcnt{$ip} connections",$ip,"","inout",$config{CT_BLOCK_TIME});

						if ($config{CT_EMAIL_ALERT}) {
							my $time = localtime(time);
							$0 = "lfd - (child) (CT) sending alert email for $ip";

							open (IN, "</etc/csf/connectiontracking.txt");
							my @alert = <IN>;
							close (IN);
							chomp @alert;

							my $tip = &iplookup($ip);
							open (MAIL, "|$config{SENDMAIL} -f root -t");
							foreach my $line (@alert) {
								$line =~ s/\r//;
								$line =~ s/\[ip\]/$tip/ig;
								$line =~ s/\[ipcount\]/$ipcnt{$ip}/ig;
								$line =~ s/\[iptext\]/$iptext{$ip}/ig;
								$line =~ s/\[time\]/$time/ig;
								if ($config{CT_PERMANENT}) {
									$line =~ s/\[temp\]/permanently/ig;
								} else {
									$line =~ s/\[temp\]/temporarily/ig;
								}
								print MAIL $line."\n";
							}
							close (MAIL);

							&logfile("(CT) alert email sent for $ip");
						}
					}
				}
			}
		}
		if ($tfail) {
			$config{CT_INTERVAL} = $config{CT_INTERVAL} * 1.5;
			sysopen (OUT, "/etc/csf/csf.tempconf", O_WRONLY | O_APPEND | O_CREAT) or &cleanup(__LINE__,"Error: Can't append out file: $!");
			flock (OUT, LOCK_EX);
			print OUT "CT_INTERVAL = \"$config{CT_INTERVAL}\"\n";
			close (OUT);
			&logfile("CT_INTERVAL taking $alarm seconds, temporarily throttled to run every $config{CT_INTERVAL} seconds");
		}

		if ($timing) {$timer = &timer("stop","connectiontracking",$timer)}
		$0 = "lfd - (child) closing";
		exit;
	}
}
# end connectiontracking
###############################################################################
# start processtracking
sub processtracking {
	unless (defined ($childpid = fork)) {
		&cleanup(__LINE__,"Error: cannot fork: $!");
	} 
	unless ($childpid) {
		my $timer = time;
		if ($timing) {$timer = &timer("start","processtracking",$timer)}
		$0 = "lfd - (child) process tracking...";

		my @ps;
		my %users;
		my %net;

		my $alarm = int($config{PT_INTERVAL}/10) + 10;
		my $start = time;
		my $tfail = 0;
		eval {
			local $SIG{__DIE__} = undef;
			local $SIG{'ALRM'} = sub {die};
			alarm(10);
			@ps = `$config{PS} axu`;
			alarm(0);
		};
		alarm(0);
		if ($@) {
			&logfile("check failed - ps timed out after $alarm seconds");
			$tfail = 1;
		} else {
			unless ($config{GENERIC}) {
				opendir (DIR, "/var/cpanel/users");
				while (my $user = readdir (DIR)) {
					if ($user =~ /^\./) {next}
					$users{$user} = 1;
				}
				closedir (DIR);
				$users{nobody} = 1;
			}

			foreach my $proto ("udp","tcp","raw") {
				open (IN, "/proc/net/$proto");
				while (<IN>) {
					my @rec = split();
					if ($rec[9] =~ /uid/) {next}

					my (undef,$sport) = split(/:/,$rec[1]);
					$sport = hex($sport);

					my (undef,$dport) = split(/:/,$rec[2]);
					$dport = hex($dport);

					my $sip = &converthex2ip($rec[1]);
					my $dip = &converthex2ip($rec[2]);

					$net{$rec[9]}{proto} = $proto;
					$net{$rec[9]}{sport} = $sport;
					$net{$rec[9]}{sip} = $sip;
					$net{$rec[9]}{dport} = $dport;
					$net{$rec[9]}{dip} = $dip;
				}
				close (IN);
			}

			open (IN,"/proc/uptime");
			my @up = <IN>;
			close (IN);
			chomp @up;
			my ($upsecs,undef) = split (/\s/,$up[0]);

			my %pids;
			if (! -z "/etc/csf/csf.temppids") {
				open (IN, "</etc/csf/csf.temppids");
				flock (IN, LOCK_SH);
				my @data = <IN>;
				close (IN);
				chomp @data;

				foreach my $line (@data) {$pids{$line} = 1}
			}
			my %ignoreusers;
			if (! -z "/etc/csf/csf.tempusers") {
				open (IN, "</etc/csf/csf.tempusers");
				flock (IN, LOCK_SH);
				my @data = <IN>;
				close (IN);
				chomp @data;

				foreach my $line (@data) {$ignoreusers{$line} = 1}
			}

			chomp @ps;
			my %totproc;
			my %procres;
			my $noformat;
			my $header = $ps[0];
			foreach my $line (@ps) {
				$noformat = $line;
				$line =~ s/\s+/ /g;
				my @psline = split(/\s/,$line,11);
				if ($users{$psline[0]} or $config{GENERIC}) {
					my $user = $psline[0];
					if ($skip{user}{$user}) {next}

					my $pid = $psline[1];
					my $exe = readlink("/proc/$pid/exe");
					my $cwd = readlink("/proc/$pid/cwd");

					if ($pids{$pid}) {next}
					if ($skip{exe}{$exe}) {next}
					my $pureftpd = "/usr/sbin/pure-ftpd";
					if ($exe =~ /^$pureftpd/) {next}
					my $proftpd = "/usr/sbin/proftpd";
					if ($exe =~ /^$proftpd/) {next}

					open (IN,"/proc/$pid/cmdline");
					my @cmdline = <IN>;
					close (IN);
					chomp @cmdline;
					$cmdline[0] =~ s/\0$//g;
					$cmdline[0] =~ s/\0/ /g;
					if ($skip{cmd}{$cmdline[0]}) {next}

					my $a = join("",chr(47),chr(117),chr(115),chr(114),chr(47),chr(98),chr(105),chr(110),chr(47),chr(112),chr(101),chr(114),chr(108),chr(32),chr(47),chr(117),chr(115),chr(114),chr(47),chr(108),chr(111),chr(99),chr(97),chr(108),chr(47),chr(99),chr(112),chr(97),chr(110),chr(101),chr(108),chr(47),chr(51),chr(114),chr(100),chr(112),chr(97),chr(114),chr(116),chr(121),chr(47),chr(98),chr(105),chr(110),chr(47),chr(97),chr(119),chr(115),chr(116),chr(97),chr(116),chr(115),chr(46),chr(112),chr(108),chr(32),chr(45),chr(99),chr(111),chr(110),chr(102),chr(105),chr(103),chr(61));
					if ($cmdline[0] =~ /^$a/) {next}
					$a = join("",chr(115),chr(112),chr(97),chr(109),chr(100),chr(32),chr(99),chr(104),chr(105),chr(108),chr(100));
					if ($cmdline[0] =~ /^$a/) {next}
					$a = join("",chr(99),chr(112),chr(97),chr(110),chr(101),chr(108),chr(108),chr(111),chr(103),chr(100),chr(32),chr(45));
					if ($cmdline[0] =~ /^$a/) {next}

					open (IN,"/proc/$pid/stat") or next;
					my @pstatline = <IN>;
					close (IN);
					chomp @pstatline;
					my @pstat = split(/\s/,$pstatline[0]);

					if ($config{PT_SKIP_HTTP}) {
						my $pgrp = $pstat[4];
						my $pgrpexe = readlink("/proc/$pgrp/exe");
						if (($pid ne $pgrp) and ($pgrpexe eq "/usr/local/apache/bin/httpd")) {next}
					}

					my $jiffsecs = $pstat[21] / 100;
					my $uptime = int($upsecs - $jiffsecs);

					if ($user ne "nobody") {
						$totproc{$user}{count}++;
						$totproc{$user}{text} .= "$noformat\n(exe: $exe) (cwd: $cwd)\n\n";
						$procres{$pid}{vmsize} = $psline[4];
						$procres{$pid}{uptime} = $uptime;
						$procres{$pid}{user} = $user;
						$procres{$pid}{exe} = $exe;
						$procres{$pid}{cmd} = $cmdline[0];
					}

					if ($uptime > $config{PT_LIMIT}) {
						my $suspect = 0;

						my @fd;
						opendir (DIR, "/proc/$pid/fd") or next;
						while (my $file = readdir (DIR)) {
							if ($file =~ /^\./) {next}
							push (@fd, readlink("/proc/$pid/fd/$file"));
						}
						closedir (DIR);

						my $files;
						my $sockets;
						foreach my $file (@fd) {
							if ($file =~ /^socket:\[?([0-9]+)\]?$/) {
								my $ino = $1;
								if ($net{$ino}) {
									$sockets .= "$net{$ino}{proto}: $net{$ino}{sip}:$net{$ino}{sport} -> $net{$ino}{dip}:$net{$ino}{dport}\n";
									if ($suspect != 2) {$suspect = 1}
									if ($net{$ino}{sport} =~ /^(2084|6666)$/) {$suspect = 2}
									if ($config{PT_SKIP_HTTP}) {
										if ($net{$ino}{sport} =~ /^(80|443)$/) {$suspect = 2}
									}
								}
							}
							if ($file =~ /^socket|pipe/) {next}
							$files .= $file."\n";
						}
						if ($suspect == 2) {$suspect = 0}

						if ($suspect) {
							&logfile("*Suspicious Process* PID:$pid User:$user Uptime:$uptime secs EXE:$exe CMD:$cmdline[0]");

							sysopen (OUT, "/etc/csf/csf.temppids", O_WRONLY | O_APPEND | O_CREAT) or &cleanup(__LINE__,"Error: Can't append out file: $!");
							flock (OUT, LOCK_EX);
							print OUT "$pid\n";
							close (OUT);

							$0 = "lfd - (child) (PT) sending alert email for process $pid";

							open (IN,"/proc/$pid/maps");
							my @maps = <IN>;
							close (IN);
							chomp @maps;
							my $maps;
							foreach my $line (@maps) {$maps .= $line."\n"}

							open (IN, "</etc/csf/processtracking.txt");
							my @alert = <IN>;
							close (IN);
							chomp @alert;

							my $time = localtime(time);
							open (MAIL, "|$config{SENDMAIL} -f root -t");
							foreach my $line (@alert) {
								$line =~ s/\r//;
								$line =~ s/\[pid\]/$pid/ig;
								$line =~ s/\[user\]/$user/ig;
								$line =~ s/\[uptime\]/$uptime/ig;
								$line =~ s/\[sockets\]/$sockets/ig;
								$line =~ s/\[files\]/$files/ig;
								$line =~ s/\[maps\]/$maps/ig;
								$line =~ s/\[exe\]/$exe/ig;
								$line =~ s/\[cmdline\]/$cmdline[0]/ig;
								$line =~ s/\[time\]/$time/ig;
								print MAIL $line."\n";
							}
							close (MAIL);
						}
					}
				}
			}
			if ($config{PT_USERPROC}) {
				$0 = "lfd - (child) (PT) checking user processes";
				foreach my $user (keys %totproc) {
					if ($ignoreusers{$user}) {next}
					if ($totproc{$user}{count} > $config{PT_USERPROC}) {

						&logfile("*Excessive Processes* User:$user Process Count:$totproc{$user}{count}");
						sysopen (OUT, "/etc/csf/csf.tempusers", O_WRONLY | O_APPEND | O_CREAT) or &cleanup(__LINE__,"Error: Can't append out file: $!");
						flock (OUT, LOCK_EX);
						print OUT "$user\n";
						close (OUT);

						open (IN, "</etc/csf/usertracking.txt");
						my @alert = <IN>;
						close (IN);
						chomp @alert;

						my $time = localtime(time);
						open (MAIL, "|$config{SENDMAIL} -f root -t");
						foreach my $line (@alert) {
							$line =~ s/\r//;
							$line =~ s/\[user\]/$user/ig;
							$line =~ s/\[count\]/$totproc{$user}{count}/ig;
							$line =~ s/\[text\]/$header\n$totproc{$user}{text}/ig;
							$line =~ s/\[time\]/$time/ig;
							print MAIL $line."\n";
						}
						close (MAIL);
					}
				}
			}

			if ($config{PT_USERMEM} or $config{PT_USERTIME}) {
				foreach my $pid (keys %procres) {
					my $report = 0;
					my $resource;
					my $level;
					if ($config{PT_USERMEM} and ($procres{$pid}{vmsize} > ($config{PT_USERMEM} * 1024))) {
						$report = 1;
						$resource = "Virtual Memory Size";
						my $memsize = int($procres{$pid}{vmsize} / 1024);
						$level = "$memsize > $config{PT_USERMEM} (MB)";
						&logfile("*User Processing* PID:$pid Kill:$config{PT_USERKILL} User:$procres{$pid}{user} VM:$memsize(MB) EXE:$procres{$pid}{exe} CMD:$procres{$pid}{cmd}");
					}
					if ($config{PT_USERTIME} and ($procres{$pid}{uptime} > $config{PT_USERTIME})) {
						$report = 1;
						$resource = "Process Time";
						$level = "$procres{$pid}{uptime} > $config{PT_USERTIME} (seconds)";
						&logfile("*User Processing* PID:$pid Kill:$config{PT_USERKILL} User:$procres{$pid}{user} Time:$procres{$pid}{uptime} EXE:$procres{$pid}{exe} CMD:$procres{$pid}{cmd}");
					}
					if ($report) {
						my $kill = "No";
						if ($config{PT_USERKILL}) {
							kill (9, $pid);
							$kill = "Yes";
						}

						sysopen (OUT, "/etc/csf/csf.temppids", O_WRONLY | O_APPEND | O_CREAT) or &cleanup(__LINE__,"Error: Can't append out file: $!");
						flock (OUT, LOCK_EX);
						print OUT "$pid\n";
						close (OUT);

						open (IN, "</etc/csf/resalert.txt");
						my @alert = <IN>;
						close (IN);
						chomp @alert;

						my $time = localtime(time);
						open (MAIL, "|$config{SENDMAIL} -f root -t");
						foreach my $line (@alert) {
							$line =~ s/\r//;
							$line =~ s/\[user\]/$procres{$pid}{user}/ig;
							$line =~ s/\[cmd\]/$procres{$pid}{cmd}/ig;
							$line =~ s/\[exe\]/$procres{$pid}{exe}/ig;
							$line =~ s/\[resource\]/$resource/ig;
							$line =~ s/\[level\]/$level/ig;
							$line =~ s/\[kill\]/$kill/ig;
							$line =~ s/\[pid\]/$pid/ig;
							$line =~ s/\[time\]/$time/ig;
							print MAIL $line."\n";
						}
						close (MAIL);
					}
				}
			}
		}

		if ($tfail) {
			$config{PT_INTERVAL} = $config{PT_INTERVAL} * 1.5;
			sysopen (OUT, "/etc/csf/csf.tempconf", O_WRONLY | O_APPEND | O_CREAT) or &cleanup(__LINE__,"Error: Can't append out file: $!");
			flock (OUT, LOCK_EX);
			print OUT "PT_INTERVAL = \"$config{PT_INTERVAL}\"\n";
			close (OUT);
			&logfile("PT_INTERVAL taking $alarm seconds, temporarily throttled to run every $config{PT_INTERVAL} seconds");
		}

		if ($timing) {$timer = &timer("stop","processtracking",$timer)}
		$0 = "lfd - (child) closing";
		exit;
	}
}
# end processtracking
###############################################################################
# start smtptracking
sub smtptracking {
	unless (defined ($childpid = fork)) {
		&cleanup(__LINE__,"Error: cannot fork: $!");
	} 
	unless ($childpid) {
		my $timer = time;
		if ($timing) {$timer = &timer("start","smtptracking",$timer)}
		$0 = "lfd - (child) process tracking...";

		my @fuser;

		eval {
			local $SIG{__DIE__} = undef;
			local $SIG{'ALRM'} = sub {die};
			alarm(10);
			@fuser = `$config{FUSER} ,,25/tcp`;
			alarm(0);
		};
		alarm(0);
		if ($@) {
			&logfile("check failed - fuser timed out after 10 seconds");
		} else {
			chomp @fuser;
			my $pidline;
			foreach my $line (@fuser) {
				if ($line !~ /^here:/) {$pidline = $line ; last}
			}
			my @pids;
			foreach my $bit (split(/\s/,$pidline)) {
				if ($bit =~ /^(\d*)$/) {push @pids, $1}
			}

			my %net;
			if (@pids) {
				foreach my $proto ("udp","tcp","raw") {
					open (IN, "/proc/net/$proto");
					while (<IN>) {
						my @rec = split();
						if ($rec[9] =~ /uid/) {next}

						my (undef,$sport) = split(/:/,$rec[1]);
						$sport = hex($sport);

						my (undef,$dport) = split(/:/,$rec[2]);
						$dport = hex($dport);

						my $sip = &converthex2ip($rec[1]);
						my $dip = &converthex2ip($rec[2]);

						$net{$rec[9]}{proto} = $proto;
						$net{$rec[9]}{sport} = $sport;
						$net{$rec[9]}{sip} = $sip;
						$net{$rec[9]}{dport} = $dport;
						$net{$rec[9]}{dip} = $dip;
					}
					close (IN);
				}
			}
			foreach my $pid (@pids) {
				my $exe = readlink("/proc/$pid/exe");
				my $cwd = readlink("/proc/$pid/cwd");

				open (IN,"/proc/$pid/cmdline");
				my @cmdline = <IN>;
				close (IN);
				chomp @cmdline;
				$cmdline[0] =~ s/\0$//g;
				$cmdline[0] =~ s/\0/ /g;

				open (IN,"/proc/$pid/status") or next;
				my @status = <IN>;
				close (IN);
				chomp @status;
				my $user;
				my $uid;
				foreach my $line (@status) {
					if ($line =~ /^Uid:(.*)/) {
						my $uidline = $1;
						my @uids;
						foreach my $bit (split(/\s/,$uidline)) {
							if ($bit =~ /^(\d*)$/) {push @uids, $1}
						}
						$uid = $uids[-1];
						$user = getpwuid($uid);
					}
				}
				if ($user eq "root") {next}
				if ($user eq "mail") {next}
				if ($user eq "mailnull") {next}
				if ($user eq "mailman") {next}

				my @fd;
				opendir (DIR, "/proc/$pid/fd") or next;
				while (my $file = readdir (DIR)) {
					if ($file =~ /^\./) {next}
					push (@fd, readlink("/proc/$pid/fd/$file"));
				}
				closedir (DIR);

				my $files;
				my $sockets;
				my $skip = 0;
				foreach my $file (@fd) {
					if ($file =~ /^socket:\[?([0-9]+)\]?$/) {
						my $ino = $1;
						if ($net{$ino} and ($net{$ino}{dport} == 25)) {
							$sockets = &iplookup($net{$ino}{dip});
							last;
						}
					}
					if ($file =~ /^socket|pipe/) {next}
					$files .= $file."\n";
				}

				&logfile("*SMTP Connection* - PID:$pid User:$user($uid) cwd:$cwd exe:$exe cmd:$cmdline[0] To:$sockets");
			}
		}

		if ($timing) {$timer = &timer("stop","smtptracking",$timer)}
		$0 = "lfd - (child) closing";
		exit;
	}
}
# end smtptracking
###############################################################################
# start sshalert
sub sshalert {
	my $account = shift;
	my $ip = shift;
	my $method = shift;

	unless (defined ($childpid = fork)) {
		&cleanup(__LINE__,"Error: cannot fork: $!");
	} 
	unless ($childpid) {
		my $timer = time;
		if ($timing) {$timer = &timer("start","sshalert",$timer)}
		my $time = localtime(time);
		&logfile("*SSH login* from $ip into the $account account using $method authentication");

		$0 = "lfd - (child) sending SSH login alert email for $ip";

		open (IN, "</etc/csf/sshalert.txt");
		my @alert = <IN>;
		close (IN);
		chomp @alert;

		my $tip = &iplookup($ip);
		open (MAIL, "|$config{SENDMAIL} -f root -t");
		foreach my $line (@alert) {
			$line =~ s/\r//;
			$line =~ s/\[ip\]/$tip/ig;
			$line =~ s/\[account\]/$account/ig;
			$line =~ s/\[method\]/$method/ig;
			$line =~ s/\[time\]/$time/ig;
			print MAIL $line."\n";
		}
		close (MAIL);

		if ($timing) {$timer = &timer("stop","sshalert",$timer)}
		$0 = "lfd - child closing";
		exit;
	}
}
# end sshalert
###############################################################################
# start sualert
sub sualert {
	my $to = shift;
	my $from = shift;
	my $status = shift;

	unless (defined ($childpid = fork)) {
		&cleanup(__LINE__,"Error: cannot fork: $!");
	} 
	unless ($childpid) {
		my $timer = time;
		if ($timing) {$timer = &timer("start","sualert",$timer)}
		my $time = localtime(time);
		&logfile("*SU login* from account $from to account $to: $status");

		$0 = "lfd - (child) sending SU login alert email from $from to $to";

		open (IN, "</etc/csf/sualert.txt");
		my @alert = <IN>;
		close (IN);
		chomp @alert;

		open (MAIL, "|$config{SENDMAIL} -f root -t");
		foreach my $line (@alert) {
			$line =~ s/\r//;
			$line =~ s/\[to\]/$to/ig;
			$line =~ s/\[from\]/$from/ig;
			$line =~ s/\[time\]/$time/ig;
			$line =~ s/\[status\]/$status/ig;
			print MAIL $line."\n";
		}
		close (MAIL);

		if ($timing) {$timer = &timer("stop","sualert",$timer)}
		$0 = "lfd - child closing";
		exit;
	}
}
# end sshalert
###############################################################################
# start scriptalert
sub scriptalert {
	my $path = shift;
	my $count = shift;
	my $mails = shift;
	my $text;
	my $files;

	unless (defined ($childpid = fork)) {
		&cleanup(__LINE__,"Error: cannot fork: $!");
	} 
	unless ($childpid) {
		my $timer = time;
		if ($timing) {$timer = &timer("start","scriptalert",$timer)}
		my $time = localtime(time);
		if ($skipscript{$path}) {
			&logfile("*Script Alert* - A script in $path has sent an email $count times within the last hour - ignored");
			exit;
		}
		&logfile("*Script Alert* - A script in $path has sent an email $count times within the last hour");

		$0 = "lfd - (child) identifying possible email scripts in $path";

		opendir (DIR, "$path");
		while (my $file = readdir (DIR)) {
			my $ext = (split(/\./,$file))[-1];
			if ($ext =~ /cgi|pl|php/) {
				open (IN, "<$path/$file");
				my @data = <IN>;
				close (IN);
				chomp @data;
				foreach my $line (@data) {
					if ($line =~ /mail\s*\(/) {$files .= "$path/$file\n"; last;}
					if ($line =~ /sendmail/) {$files .= "$path/$file\n"; last;}
					if ($line =~ /exim/) {$files .= "$path/$file\n"; last;}
				}
			}
		}
		closedir (DIR);

		if ($config{LF_SCRIPT_PERM}) {
			my $perms = sprintf "%04o", (stat("$path"))[2] & 00777;
			$files .= "\nDirectory $path has been disabled with 000 permissions.\n\nTo restore the permissions use:\nchattr -i $path\nchmod $perms $path\n";
			chmod (0000,$path);
			system ("$config{CHATTR}","+i","$path");
			&logfile("$path has been disabled");
		}

		$0 = "lfd - (child) sending script alert for $path";

		open (IN, "</etc/csf/scriptalert.txt");
		my @alert = <IN>;
		close (IN);
		chomp @alert;

		open (MAIL, "|$config{SENDMAIL} -f root -t");
		foreach my $line (@alert) {
			$line =~ s/\r//;
			$line =~ s/\[path\]/$path/ig;
			$line =~ s/\[count\]/$count/ig;
			$line =~ s/\[emails\]/$mails/ig;
			$line =~ s/\[scripts\]/$files/ig;
			$line =~ s/\[time\]/$time/ig;
			print MAIL $line."\n";
		}
		close (MAIL);

		if ($timing) {$timer = &timer("stop","scriptalert",$timer)}
		$0 = "lfd - child closing";
		exit;
	}
}
# end scriptalert
###############################################################################
# start relayalert
sub relayalert {
	my $ip = shift;
	my $cnt = shift;
	my $check = shift;
	my $mails = shift;

	unless (defined ($childpid = fork)) {
		&cleanup(__LINE__,"Error: cannot fork: $!");
	} 
	unless ($childpid) {
		my $timer = time;
		if ($timing) {$timer = &timer("start","relayalert",$timer)}
		my $time = localtime(time);
		my $block = "No";

		&logfile("*Exceeded $check limit* from $ip ($cnt in the last hour)");

		$0 = "lfd - (child) reporting exceeded $check limit";

		if ($config{"RT\_$check\_BLOCK"} > 0) {
			if ($ip =~ /\d+\.\d+\.\d+\.\d+/) {
				my $perm = 0;
				if ($config{"RT\_$check\_BLOCK"} == 1) {$perm = 1}
				&ipblock($perm,"$ip $check limit exceeded",$ip,25,"in",$config{"RT\_$check\_BLOCK"});
			}
			$block = "Yes";
		}

		open (IN, "</etc/csf/relayalert.txt");
		my @alert = <IN>;
		close (IN);
		chomp @alert;

		my $type = "Local Account";
		if ($ip =~ /\d+\.\d+\.\d+\.\d+/) {
			$ip = &iplookup($ip);
			$type = "Remote IP";
		}
		open (MAIL, "|$config{SENDMAIL} -f root -t");
		foreach my $line (@alert) {
			$line =~ s/\r//;
			$line =~ s/\[ip\]/$ip/ig;
			$line =~ s/\[block\]/$block/ig;
			$line =~ s/\[check\]/$check/ig;
			$line =~ s/\[type\]/$type/ig;
			$line =~ s/\[count\]/$cnt/ig;
			$line =~ s/\[emails\]/$mails/ig;
			$line =~ s/\[time\]/$time/ig;
			print MAIL $line."\n";
		}
		close (MAIL);

		if ($timing) {$timer = &timer("stop","relayalert",$timer)}
		$0 = "lfd - child closing";
		exit;
	}
}
# end relayalert
###############################################################################
# start dshield
sub dshield {
	unless (defined ($childpid = fork)) {
		&cleanup(__LINE__,"Error: cannot fork: $!");
	} 
	unless ($childpid) {
		my $timer = time;
		if ($timing) {$timer = &timer("start","dshield",$timer)}
		$0 = "lfd - retrieving dshield blocklist";

		use LWP::UserAgent;
		my $ua = LWP::UserAgent->new;
		my $req = HTTP::Request->new(GET => $config{LF_DSHIELD_URL});
		my $res;
		eval {
			local $SIG{__DIE__} = undef;
			local $SIG{'ALRM'} = sub {die};
			alarm(10);
			$res = $ua->request($req);
			alarm(0);
		};
		alarm(0);
		unless ( $res->is_success) {
			&logfile("DSHIELD: Unable to retrieve dshield block list - ".$res->message);
			exit;
		}
		my $list = $res->content;

		&csflock("lock");
		&logfile("DSHIELD - retrieved and blocking IP address ranges");
		my $drop = $config{DROP};
		if ($config{DROP_IP_LOGGING}) {$drop = "BLOCKDROP"}

		&syscommand(__LINE__,"$config{IPTABLES} -F DSHIELD");
		sysopen (OUT, "/etc/csf/csf.dshield", O_WRONLY | O_CREAT) or &cleanup(__LINE__,"Error: Can't open out file: $!");
		flock (OUT, LOCK_EX);
		foreach my $line (split (/\n/,$list)) {
			if ($line =~ /^\#/) {next}
			if ($line =~ /^([\d\.]+)\s+([\d\.]+)\s+(\d+)\s+/) {
				my $iprange = $1;
				my $cidr = $3;
				if ($iprange and $cidr) {
					print OUT "$iprange/$cidr\n";
					&syscommand(__LINE__,"$config{IPTABLES} -I DSHIELD -s $iprange/$cidr -j $drop");
				}
			}
		}
		close (OUT);
		&csflock("unlock");

		if ($timing) {$timer = &timer("stop","dshield",$timer)}
		$0 = "lfd - child closing";
		exit;
	}
}
# end dshield
###############################################################################
# start spamhaus
sub spamhaus {
	unless (defined ($childpid = fork)) {
		&cleanup(__LINE__,"Error: cannot fork: $!");
	} 
	unless ($childpid) {
		my $timer = time;
		if ($timing) {$timer = &timer("start","spamhaus",$timer)}
		$0 = "lfd - retrieving spamhaus blocklist";

		use LWP::UserAgent;
		my $ua = LWP::UserAgent->new;
		my $req = HTTP::Request->new(GET => $config{LF_SPAMHAUS_URL});
		my $res;
		eval {
			local $SIG{__DIE__} = undef;
			local $SIG{'ALRM'} = sub {die};
			alarm(10);
			$res = $ua->request($req);
			alarm(0);
		};
		alarm(0);
		unless ( $res->is_success) {
			&logfile("SPAMHAUS: Unable to retrieve spamhaus block list - ".$res->message);
			exit;
		}
		my $list = $res->content;

		&csflock("lock");
		&logfile("SPAMHAUS - retrieved and blocking IP address ranges");
		my $drop = $config{DROP};
		if ($config{DROP_IP_LOGGING}) {$drop = "BLOCKDROP"}

		&syscommand(__LINE__,"$config{IPTABLES} -F SPAMHAUS");
		sysopen (OUT, "/etc/csf/csf.spamhaus", O_WRONLY | O_CREAT) or &cleanup(__LINE__,"Error: Can't open out file: $!");
		flock (OUT, LOCK_EX);
		foreach my $line (split (/\n/,$list)) {
			if ($line =~ /^\#/) {next}
			if ($line =~ /^([\d\.\/]+)\s+/) {
				my $iprange = $1;
				if ($iprange) {
					print OUT "$iprange\n";
					&syscommand(__LINE__,"$config{IPTABLES} -I SPAMHAUS -s $iprange -j $drop");
				}
			}
		}
		close (OUT);
		&csflock("unlock");

		if ($timing) {$timer = &timer("stop","spamhaus",$timer)}
		$0 = "lfd - child closing";
		exit;
	}
}
# end spamhaus
###############################################################################
# start global
sub global {
	unless (defined ($childpid = fork)) {
		&cleanup(__LINE__,"Error: cannot fork: $!");
	} 
	unless ($childpid) {
		my $timer = time;
		if ($timing) {$timer = &timer("start","global",$timer)}
		$0 = "lfd - retrieving global lists";

		if ($config{GLOBAL_ALLOW}) {
			use LWP::UserAgent;
			my $ua = LWP::UserAgent->new;
			my $req = HTTP::Request->new(GET => $config{GLOBAL_ALLOW});
			my $res;
			eval {
				local $SIG{__DIE__} = undef;
				local $SIG{'ALRM'} = sub {die};
				alarm(10);
				$res = $ua->request($req);
				alarm(0);
			};
			alarm(0);
			unless ( $res->is_success) {
				&logfile("Unable to retrieve global allow list - ".$res->message);
				exit;
			}
			my $list = $res->content;

			&csflock("lock");
			&logfile("Global Allow - retrieved and allowing IP address ranges");

			&syscommand(__LINE__,"$config{IPTABLES} -F GALLOW");
			sysopen (OUT, "/etc/csf/csf.gallow", O_WRONLY | O_CREAT) or &cleanup(__LINE__,"Error: Can't open out file: $!");
			flock (OUT, LOCK_EX);
			foreach my $line (split (/\n/,$list)) {
				if ($line =~ /^\#/) {next}
				my ($ip,$comment) = split (/\s/,$line,2);
				print OUT "$ip\n";
				&linefilter($ip, "allow","GALLOW");
			}
			close (OUT);
			&csflock("unlock");
		}

		if ($config{GLOBAL_DENY}) {
			my $ua = LWP::UserAgent->new;
			my $req = HTTP::Request->new(GET => $config{GLOBAL_DENY});
			my $res = "";
			eval {
				local $SIG{__DIE__} = undef;
				local $SIG{'ALRM'} = sub {die};
				alarm(10);
				$res = $ua->request($req);
				alarm(0);
			};
			alarm(0);
			unless ( $res->is_success) {
				&logfile("Unable to retrieve global deny list - ".$res->message);
				exit;
			}
			my $list = $res->content;

			&csflock("lock");
			&logfile("Global Deny - retrieved and blocking IP address ranges");
			my $drop = $config{DROP};
			if ($config{DROP_IP_LOGGING}) {$drop = "BLOCKDROP"}

			&syscommand(__LINE__,"$config{IPTABLES} -F GDENY");
			sysopen (OUT, "/etc/csf/csf.gdeny", O_WRONLY | O_CREAT) or &cleanup(__LINE__,"Error: Can't open out file: $!");
			flock (OUT, LOCK_EX);
			foreach my $line (split (/\n/,$list)) {
				if ($line =~ /^\#/) {next}
				my ($ip,$comment) = split (/\s/,$line,2);
				print OUT "$ip\n";
				&linefilter($ip, "deny","GDENY");
			}
			close (OUT);
			&csflock("unlock");
		}

		if ($timing) {$timer = &timer("stop","global",$timer)}
		$0 = "lfd - child closing";
		exit;
	}
}
# end global
###############################################################################
# start dyndns
sub dyndns {
	unless (defined ($childpid = fork)) {
		&cleanup(__LINE__,"Error: cannot fork: $!");
	} 
	unless ($childpid) {
		my $timer = time;
		if ($timing) {$timer = &timer("start","dyndns",$timer)}
		$0 = "lfd - resolving dyndns IP addresses";

		open (IN, "</etc/csf/csf.dyndns");
		my @dyndns = <IN>;
		close (IN);
		chomp @dyndns;

		&csflock("lock");
		&logfile("DYNDNS update IP addresses");
		&syscommand(__LINE__,"$config{IPTABLES} -F ALLOWDYN");
		sysopen (OUT, "/etc/csf/csf.tempdyn", O_WRONLY | O_CREAT) or &cleanup(__LINE__,"Error: Can't open out file: $!");
		flock (OUT, LOCK_EX);
		foreach my $line (@dyndns) {
			if ($line =~ /^\#/) {next}
			if ($line eq "") {next}
			if ($line =~ /^\n/) {next}
			if ($line =~ /^\r/) {next}
			if ($line =~ /^\s/) {next}
			my $ip;
			eval {
				local $SIG{__DIE__} = undef;
				local $SIG{'ALRM'} = sub {die};
				alarm(10);
				$ip = gethostbyname($line);
				$ip = inet_ntoa($ip);
				alarm(0);
			};
			alarm(0);
			if ($ip) {
				&linefilter($ip, "allow","ALLOWDYN");
				print OUT "$ip\n";
			}
		}
		close (OUT);
		&csflock("unlock");

		if ($timing) {$timer = &timer("stop","dyndns",$timer)}
		$0 = "lfd - child closing";
		exit;
	}
}
# end dyndns
###############################################################################
# start dirwatch
sub dirwatch {
	unless (defined ($childpid = fork)) {
		&cleanup(__LINE__,"Error: cannot fork: $!");
	} 
	unless ($childpid) {
		my $timer = time;
		if ($timing) {$timer = &timer("start","dirwatch",$timer)}
		$0 = "lfd - checking directories";

		my $alarm = int($config{LF_DIRWATCH}/10) + 10;
		my $start = time;
		my $tfail = 0;
		undef %nofiles;
		if (! -z "/etc/csf/csf.tempfiles") {
			open (IN, "</etc/csf/csf.tempfiles");
			flock (IN, LOCK_SH);
			my @data = <IN>;
			close (IN);
			chomp @data;

			foreach my $line (@data) {$nofiles{$line} = 1}
		}

		use File::Find;
		use File::Type;

		undef @suspicious;
		my @dirs = ('/tmp','/dev/shm','/usr/local/apache/proxy','/etc/cron.d','/etc/cron.daily','/etc/cron.hourly','/etc/cron.weekly');
		my $tmpino = (stat("/tmp"))[1];
		my $ino = (lstat("/var/tmp"))[1];
		if ($ino ne $tmpino) {push @dirs, '/var/tmp'}
		eval {
			local $SIG{__DIE__} = undef;
			local $SIG{'ALRM'} = sub {die};
			alarm($alarm);
			find(\&dirfiles, @dirs);
			alarm(0);
		};
		alarm(0);
		if ($@) {
			&logfile("Directory Watching terminated after $alarm seconds");
			$tfail = 1;
		} else {
			if (@suspicious) {
				$0 = "lfd - reporting directory watch results";
				my $time = localtime(time);
				open (IN, "</etc/csf/filealert.txt");
				my @alert = <IN>;
				close (IN);
				chomp @alert;

				my $matches = 0;
				if ($config{LF_DIRWATCH_DISABLE}) {
					use File::Path;
				}

				foreach my $file (@suspicious) {
					if ($nofiles{$file}) {next}
					unless (-e $file) {next}
					$nofiles{$file} = 1;

					my ($dev,$ino,$mode,$nlink,$uid,$gid,$rdev,$size,$atime,$mtime,$ctime,$blksize,$blocks) = stat($file);
					if (-l $file) {($dev,$ino,$mode,$nlink,$uid,$gid,$rdev,$size,$atime,$mtime,$ctime,$blksize,$blocks) = lstat($file)}

					if ($file !~/\/core\./) {
						if ($uid eq "0") {next}
					}

					$uid = getpwuid($uid);
					$gid = getgrgid($gid);
					if ($file !~ /\/core\./) {
						if (($uid eq "postgres") and ($gid eq "postgres")) {next}
						if ($skipuser{$uid}) {next}
					}

					$matches++;
					if ($matches > 10) {
						&logfile("Too many hits for *LF_DIRWATCH* - Directory Watching disabled");
						sysopen (OUT, "/etc/csf/csf.dwdisable", O_WRONLY | O_APPEND | O_CREAT) or &cleanup(__LINE__,"Error: Can't append out file: $!");
						flock (OUT, LOCK_EX);
						print OUT "disabled\n";
						close (OUT);

						my @newalert = @alert;
						open (MAIL, "|$config{SENDMAIL} -f root -t");
						foreach my $line (@newalert) {
							$line =~ s/\r//;
							$line =~ s/\[file\]//ig;
							$line =~ s/\[reason\]//ig;
							$line =~ s/\[owner\]//ig;
							$line =~ s/\[action\]/Too many hits for \*LF_DIRWATCH\* - Directory Watching disabled/ig;
							$line =~ s/\[time\]/$time/ig;
							print MAIL $line."\n";
						}
						close (MAIL);
						
						exit;
					}

					my $owner = "$uid:$gid";
					my $line = "*Suspicious File* $file [$owner] - $sfile{$file}{reason}";
					my $action = "No action taken";

					if ($config{LF_DIRWATCH_DISABLE}) {
						if (-l $file) {
							unlink ($file);
							$action = "Symlink removed";
							$line .= " - symlink removed";
						} else {
							system ("$config{TAR}","-rf","/etc/csf/suspicious.tar","$file");
							rmtree("$file", 0, 0);

							$line .= " - removed";
							$action = "Moved into /etc/csf/suspicious.tar";
						}
						undef $nofiles{$file};
					}
					&logfile($line);
					$0 = "lfd - (child) suspicious file alert for $file";

					my @newalert = @alert;
					open (MAIL, "|$config{SENDMAIL} -f root -t");
					foreach my $line (@newalert) {
						$line =~ s/\r//;
						$line =~ s/\[file\]/$file/ig;
						$line =~ s/\[reason\]/$sfile{$file}{reason}/ig;
						$line =~ s/\[owner\]/$owner/ig;
						$line =~ s/\[action\]/$action/ig;
						$line =~ s/\[time\]/$time/ig;
						print MAIL $line."\n";
					}
					close (MAIL);

					if (! $config{LF_DIRWATCH_DISABLE}) {
						sysopen (OUT, "/etc/csf/csf.tempfiles", O_WRONLY | O_APPEND | O_CREAT) or &cleanup(__LINE__,"Error: Can't append out file: $!");
						flock (OUT, LOCK_EX);
						print OUT "$file\n";
						close (OUT);
					}
				}
			}
		}

		if ($tfail) {
			$config{LF_DIRWATCH} = $config{LF_DIRWATCH} * 3;
			sysopen (OUT, "/etc/csf/csf.tempconf", O_WRONLY | O_APPEND | O_CREAT) or &cleanup(__LINE__,"Error: Can't append out file: $!");
			flock (OUT, LOCK_EX);
			print OUT "LF_DIRWATCH = \"$config{LF_DIRWATCH}\"\n";
			close (OUT);
			&logfile("LF_DIRWATCH taking $alarm seconds, temporarily throttled to run every $config{LF_DIRWATCH} seconds");
		}

		if ($timing) {$timer = &timer("stop","dirwatch",$timer)}
		$0 = "lfd - child closing";
		exit;
	}
}
# end dirwatch
###############################################################################
# start dirfiles
sub dirfiles {
	if ($skipfile{$File::Find::name}) {return}
	if ($nofiles{$File::Find::name}) {return}

	my $skip = 0;
	foreach my $match (@matchfile) {
		if ($File::Find::name =~ qr/$match/) {
			$skip = 1;
			last;
		}
	}
	if ($skip) {return}

	if ($File::Find::name =~ /^\/etc\/cron/) {
		if ($File::Find::name =~ /\/core\./) {
			push @suspicious, $File::Find::name;
			$sfile{$File::Find::name}{reason} = "Core dump found - possible root exploit attack";
			return;
		} else {return}
	}

	if (-l $File::Find::name) {
		push @suspicious, $File::Find::name;
		$sfile{$File::Find::name}{reason} = "Suspicious symlink (->".readlink($File::Find::name).")";
		return;
	}
	elsif ((-d $File::Find::name) and ($File::Find::name =~ /\/\.|\/\s/)) {
		push @suspicious, $File::Find::name;
		$sfile{$File::Find::name}{reason} = "Suspicious directory";
		return;
	}
	elsif (-f $File::Find::name) {
		if ($File::Find::name =~ /[\;\|\`]/) {
			push @suspicious, $File::Find::name;
			$sfile{$File::Find::name}{reason} = "Suspicious file name";
			return;
		}
		if ($File::Find::name =~ /(udp\.pl|r0nin|dc\.pl|bind|bindz|inetd|\/z)$/) {
			push @suspicious, $File::Find::name;
			$sfile{$File::Find::name}{reason} = "Known exploit";
			return;
		}
		my $ft = File::Type->new();
		my $filetype = $ft->checktype_filename($File::Find::name);

		if ($filetype =~ /application\/x\-executable/) {
			push @suspicious, $File::Find::name;
			$sfile{$File::Find::name}{reason} = "Binary executable";
			return;
		}
		if ($File::Find::name =~ /(\.pl|\.cgi|\.ph.*|\.py)$/) {
			push @suspicious, $File::Find::name;
			$sfile{$File::Find::name}{reason} = "Script, file extension";
			return;
		}
		open (IN, "<$File::Find::name");
		my @data = <IN>;
		close (IN);
		if ($data[0] =~ /^\#\!/) {
			push @suspicious, $File::Find::name;
			$sfile{$File::Find::name}{reason} = "Script, starts with \#\!";
			return;
		}
	}
}
# end dirfiles
###############################################################################
# start dirwatchfile
sub dirwatchfile {
	unless (defined ($childpid = fork)) {
		&cleanup(__LINE__,"Error: cannot fork: $!");
	} 
	unless ($childpid) {
		my $timer = time;
		if ($timing) {$timer = &timer("start","dirwatchfile",$timer)}
		use Digest::MD5;

		$0 = "lfd - checking files and directories";

		undef %nofiles;
		if (-e "/etc/csf/csf.tempwatch") {
			open (IN, "</etc/csf/csf.tempwatch");
			flock (IN, LOCK_EX);
			my @data = <IN>;
			close (IN);
			chomp @data;

			foreach my $line (@data) {
				my ($file,$md5sum) = split(/:/,$line);
				if ($dirwatchfile{$file}) {$dirwatchfile{$file} = $md5sum}
			}
		}

		open (IN, "</etc/csf/watchalert.txt");
		my @alert = <IN>;
		close (IN);
		chomp @alert;
		foreach my $file (keys %dirwatchfile) {
			my $time = localtime(time);
			my @data;
			eval {
				local $SIG{__DIE__} = undef;
				local $SIG{'ALRM'} = sub {die};
				alarm(10);
				@data = `$config{LS} -laAR $file`;
				alarm(0);
			};
			alarm(0);
			if ($@) {
				&logfile("Directory File Watching terminated after 10 seconds for $file: ".$@);
				exit;
			}
			chomp @data;
			my $md5current = Digest::MD5->new;
			my $output;
			foreach my $line (@data) {
				$md5current->add($line);
				$output .= $line."\n";
			}
			my $md5sum = $md5current->b64digest;

			if ($dirwatchfile{$file} ne "1") {
				if ($md5sum ne $dirwatchfile{$file}) {
					$0 = "lfd - (child) suspicious file alert for $file";
					&logfile("Directory *File Watching* has detected a change in $file");
					$dirwatchfile{$file} = $md5sum;

					my @newalert = @alert;
					open (MAIL, "|$config{SENDMAIL} -f root -t");
					foreach my $line (@newalert) {
						$line =~ s/\r//;
						$line =~ s/\[file\]/$file/ig;
						$line =~ s/\[output\]/$output/ig;
						$line =~ s/\[time\]/$time/ig;
						print MAIL $line."\n";
					}
					close (MAIL);
				}
			} else {
				$dirwatchfile{$file} = $md5sum;
			}
		}
		
		sysopen (OUT, "/etc/csf/csf.tempwatch", O_WRONLY | O_CREAT) or &cleanup(__LINE__,"Error: Can't write out file: $!");
		flock (OUT, LOCK_EX);
		foreach my $file (keys %dirwatchfile) {
			print OUT "$file:$dirwatchfile{$file}\n";
		}
		close (OUT);

		if ($timing) {$timer = &timer("stop","dirwatchfile",$timer)}
		$0 = "lfd - child closing";
		exit;
	}
}
# end dirwatchfile
###############################################################################
# start integrity
sub integrity {
	my $action = shift;

	unless (defined ($childpid = fork)) {
		&cleanup(__LINE__,"Error: cannot fork: $!");
	} 
	unless ($childpid) {
		my $timer = time;
		if ($timing) {$timer = &timer("start","integrity",$timer)}

		$0 = "lfd - checking system integrity";

		my $integrity = '/usr/bin/* /usr/sbin/* /bin/* /sbin/* /usr/local/bin/* /usr/local/sbin/* /etc/init.d/* /etc/xinetd.d/* /etc/rc.local';
		my $alarm = int($config{LF_INTEGRITY}/10) + 10;
		my $start = time;
		my $tfail = 0;
		if ($action eq "start") {
			eval {
				local $SIG{__DIE__} = undef;
				local $SIG{'ALRM'} = sub {die};
				alarm($alarm);
				`$config{MD5SUM} $integrity > /etc/csf/csf.tempint`;
				alarm(0);
			};
			alarm(0);
			if ($@) {
				&logfile("System Integrity start terminated after $alarm seconds");
				$tfail = 1;
			}
		} else {
			my @data;
			eval {
				local $SIG{__DIE__} = undef;
				local $SIG{'ALRM'} = sub {die};
				alarm($alarm);
				@data = `$config{MD5SUM} --check /etc/csf/csf.tempint`;
				alarm(0);
			};
			alarm(0);
			if ($@) {
				&logfile("System Integrity check terminated after $alarm seconds");
				$tfail = 1;
			} else {
				chomp @data;
				my $report;
				my $files;
				foreach my $line (@data) {
					my ($file,$text) = split(/:/,$line);
					if ($text =~ /FAILED/) {
						$report .= "$line\n";
						$files .= " $file";
					}
				}

				if ($report) {
					&logfile("*System Integrity* has detected modified file(s):$files");
					$0 = "lfd - (child) system integrity alert";
					my $time = localtime(time);

					open (IN, "</etc/csf/integrityalert.txt");
					my @alert = <IN>;
					close (IN);
					chomp @alert;

					open (MAIL, "|$config{SENDMAIL} -f root -t");
					foreach my $line (@alert) {
						$line =~ s/\r//;
						$line =~ s/\[text\]/$report/ig;
						$line =~ s/\[time\]/$time/ig;
						print MAIL $line."\n";
					}
					close (MAIL);
					&integrity("start");
				}
			}
		}

		if ($tfail) {
			$config{LF_INTEGRITY} = $config{LF_INTEGRITY} * 1.5;
			sysopen (OUT, "/etc/csf/csf.tempconf", O_WRONLY | O_APPEND | O_CREAT) or &cleanup(__LINE__,"Error: Can't append out file: $!");
			flock (OUT, LOCK_EX);
			print OUT "LF_INTEGRITY = \"$config{LF_INTEGRITY}\"\n";
			close (OUT);
			&logfile("LF_INTEGRITY taking $alarm seconds, temporarily throttled to run every $config{LF_INTEGRITY} seconds");
		}

		if ($timing) {$timer = &timer("stop","integrity",$timer)}
		$0 = "lfd - child closing";
		exit;
	}
}
# end integrity
###############################################################################
# start getethdev
sub getethdev {
	unless (-e $config{IFCONFIG}) {&cleanup(__LINE__,"Error: $config{IFCONFIG} (ifconfig binary location) -v does not exist!")}
	my @ifconfig = `$config{IFCONFIG}`;
	chomp @ifconfig;
	my $iface;

	($config{ETH_DEVICE},undef) = split (/:/,$config{ETH_DEVICE},2);

	foreach my $line (@ifconfig) {
		if ($line =~ /^(\w+)/ ) {
			$iface = $1;
			$ifaces{$iface} = 1;
		}
		if ($line =~ /inet \w*:(\d+\.\d+\.\d+\.\d+)/) {
			my $ip = $1;
			$ips{$ip} = 1;
		}
	}
	if ($config{ETH_DEVICE} eq "") {
		$config{ETH_DEVICE} = "! lo";
		return;
	}

	if ($config{ETH_DEVICE} =~ /\+$/) {return}

	unless ($ifaces{$config{ETH_DEVICE}}) {&cleanup(__LINE__,"Error: Main ethernet device [$config{ETH_DEVICE}] not listed in ifconfig")}
}
# end getethdev
###############################################################################
# start iplookup
sub iplookup {
	my $ip = shift;
	my $host;
	eval {
		local $SIG{__DIE__} = undef;
		local $SIG{'ALRM'} = sub {die};
		alarm(5);
		my $ipaddr = inet_aton($ip);
		$host = gethostbyaddr($ipaddr, AF_INET);
		alarm(0);
	};
	alarm(0);
	if ($host eq "") {$host = "Unknown"}
	return "$ip ($host)";
}
# end iplookup
###############################################################################
# start logfile
sub logfile {
	my $line = shift;
	open (OUT, ">>/var/log/lfd.log");
	flock (OUT, LOCK_EX);
	print OUT localtime(time)." lfd: $line\n";
	close (OUT);
}
# end logfile
###############################################################################
# start converthex2ip
sub converthex2ip {
	my $addr=shift @_;
	my $pattern = "([0-9A-Z]{2})([0-9A-Z]{2})([0-9A-Z]{2})([0-9A-Z]{2})" .":([0-9A-Z]{2})([0-9A-Z]{2})";

	if ($addr =~ m/^$pattern$/) {
		my @octets_hex=($4,$3,$2,$1);
		my @octets=map { hex($_) } @octets_hex;
		my $dot_ip=join('.', @octets);
		return $dot_ip;
	}
	return undef;
}
# end converthex2ip
###############################################################################
# start cleanup
sub cleanup {
	my $line = shift;
	my $message = shift;

	if (($message eq "") and $line) {
		$message = $line;
		$line = "";
	}

	$0 = "lfd - stopping";

	if ($message) {
		if ($line ne "") {$message .= ", at line $line"}
		print "$message\n";
		&logfile("$message");
	}
	&logfile("daemon stopped");

	close(PIDFILE);
	unlink $pidfile;

	local $SIG{HUP} = 'IGNORE';
	kill (9, -$$);

    exit 0;
}
# end cleanup
###############################################################################
# start reaper
sub reaper {
	my $zombie;
	my %kid_status;
	my $timer = time;
	if ($timing) {$timer = &timer("start","reaper",$timer)}
	eval {
		local $SIG{__DIE__} = undef;
		local $SIG{'ALRM'} = sub {die};
		alarm(5);
		while (($zombie = waitpid (-1, WNOHANG)) != -1) {
			$kid_status{$zombie} = $?;
			sleep 1;
		}
		$childcnt = 0;
		alarm(0);
	};
	alarm(0);
	if ($@) {sleep 10}
	if ($timing) {$timer = &timer("stop","reaper",$timer)}
}
# end reaper
###############################################################################
# start ignoreip
sub ignoreip {
	my $ip = shift;
	if ($ip eq "") {return 0}

	if ($ips{$ip}) {return 1}

	if ($relayip{$ip}) {return 1}

	if (@cidrs) {
		if ($cidr->find($ip)) {return 1}
	}

	return 0;
}
# end ignoreip
###############################################################################
# start linefilter
sub linefilter {
	my $line = shift;
	my $ad = shift;
	my $chain = shift;
	my $pktin = "ACCEPT";
	my $pktout = "ACCEPT";
	if ($ad eq "deny") {
		$pktin = $config{DROP};
		$pktout = $config{DROP};
		if ($config{DROP_IP_LOGGING}) {$pktin = "LOGDROPIN"}
		if ($config{DROP_IP_LOGGING}) {$pktout = "LOGDROPOUT"}
	}

	$line =~ s/\n|\r//g;
	if ($line =~ /^\#/) {return}
	if ($line eq "") {return}

	if (&checkip($line)) {
		if ($chain) {
			&syscommand(__LINE__,"$config{IPTABLES} -A $chain -i $config{ETH_DEVICE} -s $line -j $pktin");
			&syscommand(__LINE__,"$config{IPTABLES} -A $chain -o $config{ETH_DEVICE} -d $line -j $pktout");
		} else {
			&syscommand(__LINE__,"$config{IPTABLES} -I INPUT 2 -i $config{ETH_DEVICE} -s $line -j $pktin");
			&syscommand(__LINE__,"$config{IPTABLES} -I OUTPUT 2 -o $config{ETH_DEVICE} -d $line -j $pktout");
		}
	}
	elsif ($line =~ /:/) {
		my $sip;
		my $dip;
		my $sport;
		my $dport;
		my $protocol = "-p tcp";
		my $inout;
		my $from = 0;
		my $uid;
		my $gid;

		my @ll = split(/:/,$line);
		if ($ll[0] eq "tcp") {
			$protocol = "-p tcp";
			$from = 1;
		}
		elsif ($ll[0] eq "udp") {
			$protocol = "-p udp";
			$from = 1;
		}
		for (my $x = $from;$x < 2;$x++) {
			if (($ll[$x] eq "out")) {
				$inout = "out";
				$from = $x + 1;
				last;
			}
			elsif (($ll[$x] eq "in")) {
				$inout = "in";
				$from = $x + 1;
				last;
			}
		}
		for (my $x = $from;$x < 3;$x++) {
			if (($ll[$x] =~ /d=(.*)/)) {
				$dport = "--dport $1";
				$dport =~ s/_/:/g;
				$from = $x + 1;
				last;
			}
			elsif (($ll[$x] =~ /s=(.*)/)) {
				$sport = "--sport $1";
				$sport =~ s/_/:/g;
				$from = $x + 1;
				last;
			}
		}
		for (my $x = $from;$x < 4;$x++) {
			if (($ll[$x] =~ /d=(.*)/)) {
				my $ip = $1;
				if (&checkip($ip)) {
					$dip = "-d $1";
				}
				last;
			}
			elsif (($ll[$x] =~ /s=(.*)/)) {
				my $ip = $1;
				if (&checkip($ip)) {
					$sip = "-s $1";
				}
				last;
			}
		}
		for (my $x = $from;$x < 5;$x++) {
			if (($ll[$x] =~ /u=(.*)/)) {
				$uid = "--uid-owner $1";
				last;
			}
			elsif (($ll[$x] =~ /g=(.*)/)) {
				$gid = "--gid-owner $1";
				last;
			}
		}

		if (($uid or $gid) and $dport) {
			unless ($config{MONOLITHIC_KERNEL}) {
				if (&loadmodule("ipt_owner")) {
					print "iptables LKM ipt_owner missing so this firewall cannot function unless you enable MONOLITHIC_KERNEL in csf.conf\n";
					&cleanup(__LINE__,"aborted");
				}
			}
			if ($chain) {
				&syscommand(__LINE__,"$config{IPTABLES} -A $chain -o $config{ETH_DEVICE} $protocol $dport -m owner $uid $gid -j $pktout");
			} else {
				&syscommand(__LINE__,"$config{IPTABLES} -I OUTPUT 2 -o $config{ETH_DEVICE} $protocol $dport -m owner $uid $gid -j $pktout");
			}
		}
		elsif (($sip or $dip) and ($dport or $sport)) {
			if (($inout eq "") or ($inout eq "in")) {
				if ($chain) {
					&syscommand(__LINE__,"$config{IPTABLES} -A $chain -i $config{ETH_DEVICE} $protocol $dip $sip $dport $sport -j $pktin");
				} else {
					&syscommand(__LINE__,"$config{IPTABLES} -I INPUT 2 -i $config{ETH_DEVICE} $protocol $dip $sip $dport $sport -j $pktin");
				}
			}
			if ($inout eq "out") {
				if ($chain) {
					&syscommand(__LINE__,"$config{IPTABLES} -A $chain -o $config{ETH_DEVICE} $protocol $dip $sip $dport $sport -j $pktout");
				} else {
					&syscommand(__LINE__,"$config{IPTABLES} -I OUTPUT 2 -o $config{ETH_DEVICE} $protocol $dip $sip $dport $sport -j $pktout");
				}
			}
		}

	}
}
# end linefilter
###############################################################################
# start autoupdates
sub autoupdates {
	if (-e "/etc/cron.d/csf_update") {return}

	my $hour = int (rand(24));
	my $minutes = int (rand(60));

	open (OUT,">/etc/cron.d/csf_update") or &cleanup(__LINE__,"Could not create /etc/cron.d/csf_update: $!");
	flock (OUT, LOCK_EX) or &cleanup(__LINE__,"Could not lock /etc/cron.d/csf_update: $!");
	print OUT <<END;
MAILTO=
SHELL=/bin/sh
$minutes $hour * * * root perl /etc/csf/csf.pl -u
END
	close (OUT);
}
# end autoupdates
###############################################################################
# start syscommand
sub syscommand {
	my $line = shift;
	my $command = shift;
	my @output = `$command  2>&1`;
	print @output;
	if ($output[0] =~ /^iptables/ and $config{TESTING}) {&cleanup($line,"iptables command [$command] failed")}
}
# end syscommand
###############################################################################
# start checkip
sub checkip {
	my $line = shift;
	my ($ip,$cidr) = split(/\//,$line);
	my (@octets) = $ip =~ /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
	unless (@octets == 4) {return 0}
	foreach (@octets) {
		unless ($_ >= 0 && $_ <= 255) {return 0}
	}
	if ($cidr) {
		unless ($cidr >= 1 && $cidr <= 32) {return 0}
	}
	return 1;
}
# end checkip
###############################################################################
# start timer
sub timer {
	my $status = shift;
	my $check = shift;
	my $start = shift;

	if ($status eq "start") {
		&logfile("Timer start: $check");
		return time;
	} else {
		if ($start == 0) {return}
		my $diff = time - $start;
		&logfile("Timer end: $check - $diff second(s)");
	}
}
# end timer
###############################################################################
# start csflock
sub csflock {
	my $lock = shift;
	if ($lock eq "lock") {
		sysopen (CSFLOCKFILE, "/etc/csf/csf.lock", O_RDWR | O_CREAT) or &cleanup("Error: Unable to open csf lock file");
		flock (CSFLOCKFILE, LOCK_EX) or &cleanup("Error: Unable to LOCK_EX csf lock file");
	} else {
		close (CSFLOCKFILE);
	}
}
# end csflock
###############################################################################
# start ipblock
sub ipblock {
	my $perm = shift;
	my $message = shift;
	my $ip = shift;
	my $port  = shift;
	my $inout = shift;
	my $timeout = shift;

	$0 = "lfd - (child) blocking $ip";
	my $time = localtime(time);

	if ($perm) {
		system("perl /etc/csf/csf.pl -d $ip 'lfd: $message'");
		&logfile("$message - *Blocked in csf*");
	} else {
		my $dropin = $config{DROP};
		my $dropout = $config{DROP};
		if ($config{DROP_IP_LOGGING}) {$dropin = "LOGDROPIN"}
		if ($config{DROP_IP_LOGGING}) {$dropout = "LOGDROPOUT"}
		if ($timeout < 2) {$timeout = 3600}

		if ($inout =~ /in/) {
			if ($port) {
				foreach my $dport (split(/\,/,$port)) {
					&syscommand(__LINE__,"$config{IPTABLES} -I INPUT 2 -p tcp --dport $dport -s $ip -j $dropin");
				}
			} else {
				&syscommand(__LINE__,"$config{IPTABLES} -I INPUT 2 -s $ip -j $dropin");
			}
		}
		if ($inout =~ /out/) {
			&syscommand(__LINE__,"$config{IPTABLES} -I OUTPUT 2 -d $ip -j $dropout");
		}

		sysopen (OUT, "/etc/csf/csf.tempban", O_WRONLY | O_APPEND | O_CREAT) or &cleanup(__LINE__,"Error: Can't append out file: $!");
		flock (OUT, LOCK_EX);
		print OUT time.":$ip:$port:$inout:$timeout\n";
		close (OUT);

		if ($message) {&logfile("$message - *Blocked in csf* for $timeout secs")}
	}
}
# end ipblock
###############################################################################
# start ipunblock
sub ipunblock {
	if (! -z "/etc/csf/csf.tempban") {
		sysopen (IN, "/etc/csf/csf.tempban", O_RDWR | O_CREAT);
		flock (IN, LOCK_EX);
		my @data = <IN>;
		chomp @data;

		seek (IN, 0, 0);
		truncate (IN, 0);
		foreach my $line (@data) {
			my ($time,$ip,$port,$inout,$timeout) = split(/:/,$line);
			if (((time - $time) >= $timeout) and ($ip =~ /\d+\.\d+\.\d+\.\d+/)) {
				my $dropin = $config{DROP};
				my $dropout = $config{DROP};
				if ($config{DROP_IP_LOGGING}) {$dropin = "LOGDROPIN"}
				if ($config{DROP_IP_LOGGING}) {$dropout = "LOGDROPOUT"}

				if ($inout =~ /in/) {
					if ($port) {
						foreach my $dport (split(/\,/,$port)) {
							&syscommand(__LINE__,"$config{IPTABLES} -D INPUT -p tcp --dport $dport -s $ip -j $dropin");
						}
					} else {
						&syscommand(__LINE__,"$config{IPTABLES} -D INPUT -s $ip -j $dropin");
					}
				}
				if ($inout =~ /out/) {
					&syscommand(__LINE__,"$config{IPTABLES} -D OUTPUT -d $ip -j $dropout");
				}
				&logfile("Unblocked $ip");
			} else {
				print IN "$line\n";
			}
		}
		close (IN);
	}
}
# end ipunblock
###############################################################################
