#!/usr/bin/perl
###############################################################################
# Copyright 2006, Way to the Web Limited
# URL: http://www.waytotheweb.com
# Email: sales@waytotheweb.com
###############################################################################
# start main
use Fcntl qw(:DEFAULT :flock);
use strict;
use POSIX;

use vars qw ($debug $failure_threshold $failure_interval %logins
			 $log_wait_interval $pidfile $outfile $pid @lffd @lfino @lfbuf
			 $lasttimeout %db $count %blockedips %config @logfiles @childpids
			 $childcnt %logintimeout %loginproto);

$debug = 0;
$childcnt = 0;
$failure_threshold = 5;
$failure_interval = 300;
$log_wait_interval = 10;

$pidfile = "/var/run/lfd.pid";
$outfile = "/var/log/lfd.log";

$0 = "lfd - starting";
$| = 1;

sysopen(PIDFILE, "$pidfile", O_WRONLY | O_CREAT) or die "Another instance of lfd is running\n";
flock (PIDFILE, LOCK_EX | LOCK_NB) or die "Another instance of lfd is running\n";
close(PIDFILE);

unless ($debug) {
	if ($pid = fork)  {
		exit 0;
	} elsif (defined($pid)) {
		$pid = getpid;
	} else {
		die "Can't fork: $!\n";
	}
	setpgrp(0, 0);
	close(STDIN); close(STDOUT); close(STDERR);
	chdir("/");
}

$SIG{INT} = \&cleanup;
$SIG{TERM} = \&cleanup;
$SIG{HUP} = \&cleanup;
$SIG{'CHLD'} = 'IGNORE';

sysopen(PIDFILE, "$pidfile", O_WRONLY | O_CREAT) or die "Another instance of lfd is running\n";
flock (PIDFILE, LOCK_EX | LOCK_NB) or die "Another instance of lfd is running\n";
print PIDFILE "$pid\n";
close(PIDFILE);
sysopen(PIDFILE, "$pidfile", O_WRONLY | O_CREAT) or die "Another instance of lfd is running\n";
flock (PIDFILE, LOCK_EX | LOCK_NB) or die "Another instance of lfd is running\n";

open (IN, "</etc/csf/csf.conf") or die $!;
my @config = <IN>;
close (IN) or die $!;
chomp @config;

foreach my $line (@config) {
	if ($line =~ /^\#/) {next}
	if ($line !~ /=/) {next}
	my ($name,$value) = split (/=/,$line);
	$name =~ s/\s//g;
	if ($value =~ /\"(.*)\"/) {
		$value = $1;
	} else {
		die "Invalid configuration line\n";
	}
	$config{$name} = $value;
}

unless ($config{LF_DAEMON}) {die "LF_DAEMON not enabled in /etc/csf/csf.config"}
if ($config{LF_SSHD}) {push @logfiles, "/var/log/secure"}
if (($config{LF_FTPD}) or ($config{LF_SSHD})) {push @logfiles, "/var/log/messages"}
if ($config{LF_HTACCESS} or $config{LF_MODSEC}) {push @logfiles, "/usr/local/apache/logs/error_log"}
if (($config{LF_POP3D}) or ($config{LF_IMAPD}) or $config{LT_POP3D} or $config{LT_IMAPD}) {push @logfiles, "/var/log/maillog"}
if (@logfiles == 0) {die "No LF options enabled"}
if ($config{LF_TRIGGER}) {$failure_threshold = $config{LF_TRIGGER}}
if ($config{LF_INTERVAL}) {$failure_interval = $config{LF_INTERVAL}}
if ($config{LF_PARSE}) {$log_wait_interval = $config{LF_PARSE}}
if ($config{LT_IMAPD}) {$loginproto{imapd} = $config{LT_IMAPD}}
if ($config{LT_POP3D}) {$loginproto{pop3d} = $config{LT_POP3D}}

open (OUT, ">>$outfile") || die "Can't append out file: $!\n";
flock (OUT, LOCK_EX);
print OUT localtime(time)." lfd: daemon started\n";
close (OUT);

$lasttimeout = 0;
my $lastline = "";
while (1)  {
	$count = 0;
	$0 = "lfd - scanning log files";
	foreach my $lgfile (@logfiles) {
		while (my $line = &getlogline($lgfile,$count))  {
			if (($lastline ne "") and ($line =~ /last message repeated (\d+) times/)) {
				for (my $x = 0;$x <$1 ;$x++) {
					&dochecks($lastline);
				}
			} else {
				&dochecks($line);
				$lastline = $line;
			}
		}
		$lastline = "";
		$count++;
	}
	$0 = "lfd - sleeping";
	sleep $log_wait_interval;
	$lasttimeout+=$log_wait_interval;
	if ($lasttimeout >= $failure_interval) {
		$lasttimeout = 0;
		undef %db;
	}
	if ($config{LT_POP3D}) {
		$logintimeout{pop3d}+=$log_wait_interval;
		if ($logintimeout{pop3d} >= 3600) {
			$logintimeout{pop3d} = 0;
			undef $logins{pop3d};
			&loginclean("pop3d");
		}
	}
	if ($config{LT_IMAPD}) {
		$logintimeout{imapd}+=$log_wait_interval;
		if ($logintimeout{imapd} >= 3600) {
			$logintimeout{imapd} = 0;
			undef $logins{imapd};
			&loginclean("imapd");
		}
	}
}

exit;

# end main
###############################################################################
# start dochecks
sub dochecks {
	my $line = shift;
	my ($app, $ip) = &processline ($line);
	if (($ip) and ($ip ne '127.0.0.1') and (!$blockedips{$ip})) {
		$db{$ip}{count}++;
		$db{$ip}{text} .= "$line\n";
		open (OUT, ">>$outfile") || die "Can't append out file: $!\n";
		flock (OUT, LOCK_EX);
		print OUT localtime(time)." lfd: $app - IP $ip failed login. $db{$ip}{count} failures from $ip\n";;
		close (OUT);
		if ($db{$ip}{count} >= $failure_threshold) {
			$0 = "lfd - blocking $ip";
			&block ($ip,$db{$ip}{count},$lasttimeout,$db{$ip}{text});
			$blockedips{$ip} = 1;
			$db{$ip} = 0;
			$0 = "lfd - scanning log files";
		}
	}
	if ($config{LT_POP3D} or $config{LT_IMAPD}) {
		my ($app, $account, $ip) = &processloginline ($line);
		if ($account and $loginproto{$app} and ($ip ne '127.0.0.1')) {
			$logins{$app}{$account}{$ip}++;
			if ($logins{$app}{$account}{$ip} > $loginproto{$app}) {
				$0 = "lfd - disabling $app logins for $account";
				&logindisable($app,$ip,$logins{$app}{$account}{$ip},$account);
				undef $logins{$app}{$account}{$ip};
				$0 = "lfd - scanning log files";
			}
		}
	}
}
# end dochecks
###############################################################################
# start getlogline
sub getlogline {
	my $logfile = shift;
	my $lfn = shift;
    my $junk;
    my $ino;
    my $buf;
	my $count;

    if (!defined($lffd[$lfn]))  {
		$lffd[$lfn] = POSIX::open($logfile, O_RDONLY|O_NONBLOCK, 0);
		if (!defined($lffd[$lfn]))  {
		    die "Can't open $logfile\n";
		}
		if (POSIX::lseek($lffd[$lfn], 0, &POSIX::SEEK_END) == -1)  {
		    die "Can't seek to end of $logfile\n";
		}
		($junk, $lfino[$lfn], $junk) = POSIX::fstat($lffd[$lfn]);
		open (OUT, ">>$outfile") || die "Can't append out file: $!\n";
		flock (OUT, LOCK_EX);
		print OUT localtime(time)." lfd: Watching $logfile...\n";
		close (OUT);
    }

    $count = POSIX::read($lffd[$lfn], $buf, 1024);
    if ($count)  {
		$lfbuf[$lfn] = $lfbuf[$lfn] . $buf;
    }

    if ($lfbuf[$lfn] =~ m/\n/m)  {
		($buf, $lfbuf[$lfn]) = split(/\n/m, $lfbuf[$lfn], 2);
		return $buf;
    }

    ($junk, $ino, $junk) = POSIX::stat($logfile);
    if ($ino != $lfino[$lfn])  {
		POSIX::close($lffd[$lfn]);
		undef($lffd[$lfn]);
		$lffd[$lfn] = POSIX::open($logfile, O_RDONLY|O_NONBLOCK, 0);
		if (!defined($lffd[$lfn]))  {
		    die "Can't open $logfile\n";
		}
		($junk, $lfino[$lfn], $junk) = POSIX::fstat($lffd[$lfn]);
		open (OUT, ">>$outfile") || die "Can't append out file: $!\n";
		flock (OUT, LOCK_EX);
		print OUT localtime(time)." lfd: Watching (new!) $logfile...\n";
		close (OUT);
    }

    return undef;
}
# end getlogline
###############################################################################
# start cleanup
sub cleanup {
	$0 = "lfd - stopping";

	open (OUT, ">>$outfile");
	print OUT localtime(time)." lfd: daemon stopped\n";
	close (OUT);

	close(PIDFILE);
	unlink $pidfile;
    exit 0;
}
# end cleanup
###############################################################################
# start processline
sub processline {
	my $line = shift;

    if (($config{LF_SSHD}) and ($line =~ /sshd.*Illegal user.*from.* (\d+\.\d+\.\d+\.\d+)/)) {
		return ("sshd",$1);
	}

	if (($config{LF_SSHD}) and ($line =~ /sshd.*Failed password.* (\d+\.\d+\.\d+\.\d+)/)) {
		return ("sshd",$1);
	}

	if (($config{LF_SSHD}) and ($line =~ /sshd.*Illegal user.*from.*:(\d+\.\d+\.\d+\.\d+)/)) {
		return ("sshd",$1);
	}

	if (($config{LF_SSHD}) and ($line =~ /sshd.*Failed password.*:(\d+\.\d+\.\d+\.\d+)/)) {
		return ("sshd",$1);
	}

	if (($config{LF_POP3D}) and ($line =~ /pop3d: LOGIN FAILED.*ip=.*:(\d+\.\d+\.\d+\.\d+)/)) {
		return ("pop3d",$1);
	}

	if (($config{LF_IMAPD}) and ($line =~ /imapd: LOGIN FAILED.*ip=.*:(\d+\.\d+\.\d+\.\d+)/)) {
		return ("imapd",$1);
	}

	if (($config{LF_FTPD}) and ($line =~ /pure-ftpd.*\@(\d+\.\d+\.\d+\.\d+).*Authentication failed for user/)) {
		return ("pure-ftpd",$1);
	}

	if (($config{LF_HTACCESS}) and ($line =~ /\[client (.*)\] user .* not found:/)) {
		return ("httpd",$1);
	}

	if (($config{LF_HTACCESS}) and ($line =~ /\[client (.*)\] user .*: authentication failure/)) {
		return ("httpd",$1);
	}

	if (($config{LF_MODSEC}) and ($line =~ /\[client (.*)\] mod_security: Access denied with code/)) {
		return ("httpd",$1);
	}

}
# end processline
###############################################################################
# start processloginline
sub processloginline {
	my $line = shift;

	if (($config{LT_POP3D}) and ($line =~ /pop3d: LOGIN, user=([\w\@\-\_\.\&]*),.*:(\d+\.\d+\.\d+\.\d+)/)) {
		return ("pop3d",$1,$2);
	}

	if (($config{LT_IMAPD}) and ($line =~ /imapd: LOGIN, user=([\w\@\-\_\.\&]*),.*:(\d+\.\d+\.\d+\.\d+)/)) {
		return ("imapd",$1,$2);
	}
}
# end processloginline
###############################################################################
# start block
sub block {
	my $ip = shift;
	my $ipcount = shift;
	my $iptick = shift;
	my $text = shift;

	unless (defined ($childpids[$childcnt] = fork)) {
		die "cannot fork: $!";
	} 
	unless ($childpids[$childcnt]) {
		$0 = "lfd - (child) blocking $ip";
		system("perl /etc/csf/csf.pl -d $ip");
		my $time = localtime(time);

		$0 = "lfd - (child) logging $ip";
		open (OUT, ">>$outfile") || die "Can't append out file: $!\n";
		flock (OUT, LOCK_EX);
		print OUT localtime(time)." lfd: $ipcount failures from $ip within the last $iptick seconds - *Blocked in csf*\n";

		if ($config{LF_EMAIL_ALERT}) {
			$0 = "lfd - (child) sending alert email for $ip";

			open (IN, "</etc/csf/alert.txt");
			my @alert = <IN>;
			close (IN);
			chomp @alert;

			open (MAIL, "|$config{SENDMAIL} -f root -t");
			foreach my $line (@alert) {
				$line =~ s/\r//;
				$line =~ s/\[ip\]/$ip/ig;
				$line =~ s/\[ipcount\]/$ipcount/ig;
				$line =~ s/\[iptick\]/$iptick/ig;
				$line =~ s/\[time\]/$time/ig;
				$line =~ s/\[text\]/$text/ig;
				print MAIL $line."\n";
			}
			close (MAIL);

			print OUT localtime(time)." lfd: alert email sent for $ip\n";
		}
		close (OUT);

		$0 = "lfd - child closing";
		exit;
	}

	$childcnt++;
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

	unless (defined ($childpids[$childcnt] = fork)) {
		die "cannot fork: $!";
	} 
	unless ($childpids[$childcnt]) {
		my $time = localtime(time);
		my $flush = (3600-$logintimeout{$app});

		open (IN, "</etc/csf/csf.allow") or &error(__LINE__,"Could not open /etc/csf/csf.allow: $!");
		flock (IN, LOCK_SH) or &error(__LINE__,"Could not lock /etc/csf/csf.allow: $!");
		my @allow = <IN>;
		close (IN) or &error(__LINE__,"Could not close /etc/csf/csf.allow: $!");
		chomp @allow;

		if (grep {$_ =~ /^$ip$/} @allow) {
			open (OUT, ">>$outfile") || die "Can't append out file: $!\n";
			flock (OUT, LOCK_EX);
			print OUT $time." lfd: $app - $logins logins in $logintimeout{$app} secs from $ip for $account exceeds $loginproto{$app}/hour - IP in allow file so no block\n";;
			close (OUT);
		} else {
			system ("$config{IPTABLES} -I INPUT 2 -p tcp --dport $sport -s $ip -j REJECT");
			system ("$config{IPTABLES} -I INPUT 2 -p tcp --dport $port -s $ip -j REJECT");

			$0 = "lfd - (child) logging $ip";
			open (OUT, ">>$outfile") || die "Can't append out file: $!\n";
			flock (OUT, LOCK_EX);
			print OUT $time." lfd: $app - $logins logins in $logintimeout{$app} secs from $ip for $account exceeds $loginproto{$app}/hour - *Blocked in csf* (flush in $flush secs)\n";;

			if ($config{LT_EMAIL_ALERT}) {
				$0 = "lfd - (child) sending alert email for $account";

				open (IN, "</etc/csf/tracking.txt");
				my @alert = <IN>;
				close (IN);
				chomp @alert;

				open (MAIL, "|$config{SENDMAIL} -f root -t");
				foreach my $line (@alert) {
					$line =~ s/\r//;
					$line =~ s/\[ip\]/$ip/ig;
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

				print OUT localtime(time)." lfd: tracking email sent for $account\n";
			}
		}
		close (OUT);

		$0 = "lfd - child closing";
		exit;
	}

	$childcnt++;
}
# end logindisable
###############################################################################
# start loginclean
sub loginclean {
	my $app = shift;

	my $port = "110";
	my $sport = "995";
	if ($app eq "imapd") {$port = "143"; $sport = "993"}

	unless (defined ($childpids[$childcnt] = fork)) {
		die "cannot fork: $!";
	} 
	unless ($childpids[$childcnt]) {
		$0 = "lfd - (child) cleaning POP3D/IMAPD blocks...";

		my @ipdata = `$config{IPTABLES} -L INPUT -n`;
		chomp @ipdata;

		foreach my $line (@ipdata) {
			$line =~ s/\s+/ /g;
			if ($line =~ /^REJECT tcp -- (\d+\.\d+\.\d+\.\d+) 0\.0\.0\.0\/0 tcp dpt:$port reject-with icmp-port-unreachable/ ) {
				system ("$config{IPTABLES} -D INPUT -p tcp --dport $port -s $1 -j REJECT");
			}
			elsif ($line =~ /^REJECT tcp -- (\d+\.\d+\.\d+\.\d+) 0\.0\.0\.0\/0 tcp dpt:$sport reject-with icmp-port-unreachable/ ) {
				system ("$config{IPTABLES} -D INPUT -p tcp --dport $sport -s $1 -j REJECT");
			}
		}

		$0 = "lfd - child closing";
		exit;
	}

	$childcnt++;
}
# end loginclean
###############################################################################
