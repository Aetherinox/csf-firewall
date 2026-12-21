#!/usr/bin/perl
#WHMADDON:addonupdates:ConfigServer Firewall
###############################################################################
# Copyright 2006, Way to the Web Limited
# URL: http://www.waytotheweb.com
# Email: sales@waytotheweb.com
###############################################################################
BEGIN {
   push(@INC,"/usr/local/cpanel");
   push(@INC,"/usr/local/cpanel/whostmgr/docroot/cgi");
}

use whmlib;
use Cpanel::PwCache qw(pwcheckos pwclearcache getpwent endpwent);
use Sys::Hostname qw(hostname);
use Cpanel;
use Cpanel::Carp;
pwcheckos();

require 'parseform.pl';

###############################################################################
# start main
use SafeFile;

my %FORM = parseform();

print "Content-type: text/html\r\n\r\n";

defheader("ConfigServer Firewall (csf)");

if (!$ACL{all}) {
        print "You do not have access to modify ConfigServer Firewall.\n";
        exit();
}

my @myversion = `cat /etc/csf/version.txt`;
chomp @myversion;
my $myv = $myversion[0];

if ($FORM{action} eq "lfdstatus") {
	print "<p>Show lfd status...</p>\n<p><pre style='font-family:Courier New, Courier, mono'>\n";
	system ("service lfd status");
	print "</p>\n<p>...<b>Done</b>.</p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "lfdstart") {
	print "<p>Starting lfd...</p>\n<p><pre style='font-family:Courier New, Courier, mono'>\n";
	system ("service lfd start");
	print "</p>\n<p>...<b>Done</b>.</p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "lfdrestart") {
	print "<p>Restarting lfd...</p>\n<p><pre style='font-family:Courier New, Courier, mono'>\n";
	system ("service lfd restart");
	print "</p>\n<p>...<b>Done</b>.</p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "lfdstop") {
	print "<p>Stopping lfd...</p>\n<p><pre style='font-family:Courier New, Courier, mono'>\n";
	system ("service lfd stop");
	print "</p>\n<p>...<b>Done</b>.</p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "status") {
	print "<p>Show csf status...</p>\n<p><pre style='font-family:Courier New, Courier, mono'>\n";
	system ("perl /etc/csf/csf.pl -l");
	print "</pre></p>\n<p>...<b>Done</b>.</p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "start") {
	print "<p>Starting csf...</p>\n<p><pre style='font-family:Courier New, Courier, mono'>\n";
	system ("perl /etc/csf/csf.pl -s");
	print "</p>\n<p>...<b>Done</b>.</p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "restart") {
	print "<p>Restarting csf...</p>\n<p><pre style='font-family:Courier New, Courier, mono'>\n";
	system ("perl /etc/csf/csf.pl -r");
	print "</p>\n<p>...<b>Done</b>.</p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "stop") {
	print "<p>Stopping csf...</p>\n<p><pre style='font-family:Courier New, Courier, mono'>\n";
	system ("perl /etc/csf/csf.pl -f");
	print "</p>\n<p>...<b>Done</b>.</p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "tail") {
	print "<p>Displaying the last $FORM{lines} lines of /var/log/lfd.log...</p>\n<p><pre style='font-family:Courier New, Courier, mono'>\n";
	system ("tail -$FORM{lines} /var/log/lfd.log");
	print "</p>\n<p>...<b>Done</b>.</p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "readme") {
	print "<pre style='font-family:Courier New, Courier, mono'>\n";
	system ("cat /etc/csf/readme.txt");
	print "</pre>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "restartboth") {
	print "<p>Restarting lfd...</p>\n<p><pre style='font-family:Courier New, Courier, mono'>\n";
	system ("service lfd restart");
	print "</p>\n<p>...<b>Done</b>.</p>\n";
	print "<p>Restarting csf...</p>\n<p><pre style='font-family:Courier New, Courier, mono'>\n";
	system ("perl /etc/csf/csf.pl -r");
	print "</p>\n<p>...<b>Done</b>.</p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "remapf") {
	print "<p>Removing APF...</p>\n<p><pre style='font-family:Courier New, Courier, mono'>\n";
	system ("rm -fv /etc/cron.daily/fw ; /sbin/chkconfig apf off ; /sbin/chkconfig apf --del ; rm -Rfv /etc/apf*");
	print "</p>\n<p>...<b>Done</b>.</p>\n";
	print "<p><b>Note: You should check the root cron and /etc/crontab to ensure that there are no apf related cron jobs remaining</b></p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "rembfd") {
	print "<p>Removing APF...</p>\n<p><pre style='font-family:Courier New, Courier, mono'>\n";
	system ("rm -fv rm -fv /etc/cron.d/bfd ; rm -Rfv /usr/local/bfd*");
	print "</p>\n<p>...<b>Done</b>.</p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "qallow") {
	print "<p>Allowing $FORM{ip}...</p>\n<p><pre style='font-family:Courier New, Courier, mono'>\n";
	system ("perl /etc/csf/csf.pl -a $FORM{ip}");
	print "</p>\n<p>...<b>Done</b>.</p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "qdeny") {
	print "<p>Blocking $FORM{ip}...</p>\n<p><pre style='font-family:Courier New, Courier, mono'>\n";
	system ("perl /etc/csf/csf.pl -d $FORM{ip}");
	print "</p>\n<p>...<b>Done</b>.</p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "allow") {
	my $inlock = SafeFile::safeopen(\*IN,"<","/etc/csf/csf.allow");
	my @confdata = <IN>;
	SafeFile::safeclose(\*IN,$inlock);
	chomp @confdata;

	print "<form action='addon_csf.cgi' method='post'>\n";
	print "<input type='hidden' name='action' value='saveallow'>\n";
	print "<fieldset><legend><b>Edit csf.allow</b></legend>\n";
	print "<table style='border: 1px black solid' align='center'>\n";
	print "<tr><td><textarea name='formdata' cols='120' rows='40'>\n";
	foreach my $line (@confdata) {
		print $line."\n";;
	}
	print "</textarea></td></tr></table></fieldset>\n";
	print "<p align='center'><input type='submit' value='Change'></p>\n";
	print "</form>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "saveallow") {
	$FORM{formdata} =~ s/\r//g;
	my $outlock = SafeFile::safeopen(\*OUT,">","/etc/csf/csf.allow");
	print OUT $FORM{formdata};
	SafeFile::safeclose(\*OUT,$outlock);

	print "<p>Changes saved. You should restart csf.</p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='hidden' name='action' value='restartboth'><input type='submit' value='Restart csf+lfd'></form></p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "deny") {
	my $inlock = SafeFile::safeopen(\*IN,"<","/etc/csf/csf.deny");
	my @confdata = <IN>;
	SafeFile::safeclose(\*IN,$inlock);
	chomp @confdata;

	print "<form action='addon_csf.cgi' method='post'>\n";
	print "<input type='hidden' name='action' value='savedeny'>\n";
	print "<fieldset><legend><b>Edit csf.deny</b></legend>\n";
	print "<table style='border: 1px black solid' align='center'>\n";
	print "<tr><td><textarea name='formdata' cols='120' rows='40'>\n";
	foreach my $line (@confdata) {
		print $line."\n";;
	}
	print "</textarea></td></tr></table></fieldset>\n";
	print "<p align='center'><input type='submit' value='Change'></p>\n";
	print "</form>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "savedeny") {
	$FORM{formdata} =~ s/\r//g;
	my $outlock = SafeFile::safeopen(\*OUT,">","/etc/csf/csf.deny");
	print OUT $FORM{formdata};
	SafeFile::safeclose(\*OUT,$outlock);

	print "<p>Changes saved. You should restart csf.</p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='hidden' name='action' value='restartboth'><input type='submit' value='Restart csf+lfd'></form></p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "conf") {
	my $inlock = SafeFile::safeopen(\*IN,"<","/etc/csf/csf.conf");
	my @confdata = <IN>;
	SafeFile::safeclose(\*IN,$inlock);
	chomp @confdata;

	print "<form action='addon_csf.cgi' method='post'>\n";
	print "<input type='hidden' name='action' value='saveconf'>\n";
	print "<table style='border: 1px black solid' align='center'>\n";
	foreach my $line (@confdata) {
		if (($line !~ /^\#/) and ($line =~ /=/)) {
			my ($start,$end) = split (/=/,$line);
			my $name = $start;
			$name =~ s/\s/\_/g;
			if ($end =~ /\"(.*)\"/) {$end = $1}
			my $size = length($end) + 4;
			print "<tr><td><b>$start</b> = <input type='text' name='$name' value='$end' size='$size'></td></tr>\n";
		} else {
			$line =~ s/</&lt;/g;
			$line =~ s/>/&gt;/g;
			$line =~ s/\n/<br>\n/g;
			print "<tr><td>$line</td></tr>\n";
		}
	}
	print "</table>\n";
	print "<p align='center'><input type='submit' value='Change'></p>\n";
	print "</form>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "saveconf") {
	my $inlock = SafeFile::safeopen(\*IN,"<","/etc/csf/csf.conf");
	my @confdata = <IN>;
	SafeFile::safeclose(\*IN,$inlock);
	chomp @confdata;

	my $outlock = SafeFile::safeopen(\*OUT,">","/etc/csf/csf.conf");
	for (my $x = 0; $x < @confdata;$x++) {
		if (($confdata[$x] !~ /^\#/) and ($confdata[$x] =~ /=/)) {
			my ($start,$end) = split (/=/,$confdata[$x]);
			my $name = $start;
			$name =~ s/\s/\_/g;
			print OUT "$start= \"$FORM{$name}\"\n";
		} else {
			print OUT "$confdata[$x]\n";
		}
	}
	SafeFile::safeclose(\*OUT,$outlock);

	print "<p>Changes saved. You should restart both csf and lfd.</p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='hidden' name='action' value='restartboth'><input type='submit' value='Restart csf+lfd'></form></p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "viewlogs") {
	$| = 1;
	print "Processing logs...\n";

	my $lookups = "";
	if ($FORM{lookups}) {$lookups = "-n"}

	system("/usr/local/cpanel/whostmgr/docroot/cgi/fw/fwlogwatch-1.1/fwlogwatch -w -o /usr/local/cpanel/whostmgr/docroot/cgi/fw/log.html -l 1d -t -e -z -p -s -d -y -P n -O td $lookups");

	print "...Done<p>Click <b><a href='fw/log.html'>here</a></b> to view the report.";
}
elsif ($FORM{action} eq "upgrade") {
	$| = 1;

	print "Retrieving new csf package...\n";
	print "<pre style='font-family:Courier New, Courier, mono'>";
	system ("rm -fv /tmp/csf.tgz ; cd /tmp ; wget -q http://www.configserver.com/free/csf.tgz");
	print "</pre>";
	if (! -z "/tmp/csf/csf.tgz") {
		print "Unpacking new csf package...\n";
		print "<pre style='font-family:Courier New, Courier, mono'>";
		system ("cd /tmp ; tar -xzf csf.tgz ; cd csf ; sh install.sh");
		print "</pre>";
		print "Tidying up...\n";
		print "<pre style='font-family:Courier New, Courier, mono'>";
		system ("rm -Rfv /tmp/csf*");
		print "</pre>";
		print "...All done.\n";
	}

	@myversion = `cat /etc/csf/version.txt`;
	chomp @myversion;
	$myv = $myversion[0];

	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='hidden' name='action' value='restartboth'><input type='submit' value='Restart csf+lfd'></form></p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
else {
	@iptstatus = `iptables -L INPUT -n`;
	chomp @iptstatus;
	$status = "Running";
	if ($iptstatus[0] =~ /policy ACCEPT/) {$status = "<b><font color='red'>Stopped!</font></b>"}


	print "<table align='center' width='95%' cellpadding='4'>\n";
	print "<tr><td>&nbsp;</td><td width='100%'>&nbsp;</td></tr>\n";
	print "<tr><td colspan='2' align='center'>Firewall Status: $status</td></tr>\n";
	print "<tr class='scellheader'><td colspan='2'>csf</td></tr>\n";
	print "<tr class='tdshade1'><form action='addon_csf.cgi' method='post'><td><input type='hidden' name='action' value='conf'><input type='submit' value='Firewall Configuration'></td><td width='100%'>Edit the configuration file for the csf firewall and lfd</td></form></tr>\n";
	print "<tr class='tdshade2'><form action='addon_csf.cgi' method='post'><td><input type='hidden' name='action' value='allow'><input type='submit' value='Firewall Allow IPs'></td><td width='100%'>Edit the IP address allow file. Saving changes will automatically restart the firewall</td></form></tr>\n";
	print "<tr class='tdshade1'><form action='addon_csf.cgi' method='post'><td><input type='hidden' name='action' value='deny'><input type='submit' value='Firewall Deny IPs'></td><td width='100%'>Edit the IP address deny file. Saving changes will automatically restart the firewall</td></form></tr>\n";
	print "<tr class='tdshade2'><form action='addon_csf.cgi' method='post'><td><input type='hidden' name='action' value='status'><input type='submit' value='Firewall Rules'></td><td width='100%'>Display the active iptables rules</td></form></tr>\n";
	print "<tr class='tdshade1'><form action='addon_csf.cgi' method='post'><td><input type='hidden' name='action' value='start'><input type='submit' value='Firewall Start'></td><td width='100%'>Start the csf iptables firewall</td></form></tr>\n";
	print "<tr class='tdshade2'><form action='addon_csf.cgi' method='post'><td><input type='hidden' name='action' value='restart'><input type='submit' value='Firewall Restart'></td><td width='100%'>Restart the csf iptables firewall</td></form></tr>\n";
	print "<tr class='tdshade1'><form action='addon_csf.cgi' method='post'><td><input type='hidden' name='action' value='stop'><input type='submit' value='Firewall Stop'></td><td width='100%'>Stop the iptables firewall</td></form></tr>\n";
	print "<tr class='tdshade2'><form action='addon_csf.cgi' method='post'><td><input type='hidden' name='action' value='readme'><input type='submit' value='Firewall Information'></td><td width='100%'>View the csf+lfd readme.txt file</td></form></tr>\n";
	print "<tr class='tdshade1'><form action='addon_csf.cgi' method='post'><td><input type='hidden' name='action' value='qallow'><input type='submit' value='Quick Allow'></td><td width='100%'>Allow IP address <input name='ip' value='' size='18'> through the firewall and add to the allow file</td></form></tr>\n";
	print "<tr class='tdshade2'><form action='addon_csf.cgi' method='post'><td><input type='hidden' name='action' value='qdeny'><input type='submit' value='Quick Deny'></td><td width='100%'>Block IP address <input name='ip' value='' size='18'> in the firewall and the deny file</td></form></tr>\n";
	print "<tr><td>&nbsp;</td><td width='100%'>&nbsp;</td></tr>\n";
	print "<tr class='scellheader'><td colspan='2'>lfd</td></tr>\n";
	print "<tr class='tdshade1'><form action='addon_csf.cgi' method='post'><td><input type='hidden' name='action' value='tail'><input type='submit' value='lfd Log'></td><td width='100%'>View the last <input type='text' name='lines' value='30' size='5'> lines of the Login Failure Daemon (lfd) log file</td></form></tr>\n";
	print "<tr class='tdshade2'><form action='addon_csf.cgi' method='post'><td><input type='hidden' name='action' value='lfdstatus'><input type='submit' value='lfd Status'></td><td width='100%'>Display lfd status</td></form></tr>\n";
	print "<tr class='tdshade1'><form action='addon_csf.cgi' method='post'><td><input type='hidden' name='action' value='lfdstart'><input type='submit' value='lfd Start'></td><td width='100%'>Start lfd</td></form></tr>\n";
	print "<tr class='tdshade2'><form action='addon_csf.cgi' method='post'><td><input type='hidden' name='action' value='lfdrestart'><input type='submit' value='lfd Restart'></td><td width='100%'>Restart lfd</td></form></tr>\n";
	print "<tr class='tdshade1'><form action='addon_csf.cgi' method='post'><td><input type='hidden' name='action' value='lfdstop'><input type='submit' value='lfd Stop'></td><td width='100%'>Stop lfd</td></form></tr>\n";
	print "<tr><td>&nbsp;</td><td width='100%'>&nbsp;</td></tr>\n";

	my @actversion = `wget -qO - -T 4 http://www.configserver.com/free/csf/version.txt`;
	chomp @actversion;
	my $actv = $actversion[0];
	my $up = 0;

	print "<tr class='scellheader'><td colspan='2'>Upgrade</td></tr>\n";
	if ($actv ne "") {
		if ($actv =~ /^[\d\.]*$/) {
			if ($actv > $myv) {
				print "<tr class='tdshade1'><form action='addon_csf.cgi' method='post'><td><input type='hidden' name='action' value='upgrade'><input type='submit' value='Upgrade csf'></td><td width='100%'><b>A new version of csf (v$actv) is available. Upgrading will retain your settings<br><a href='http://www.configserver.com/free/csf/changelog.txt' target='_blank'>View ChangeLog</a></b></td></form></tr>\n";
			} else {
				print "<tr class='tdshade1'><td colspan='2'>You appear to be running the latest version of csf. An Upgrade button will appear here if a new version becomes available</td></tr>\n";
			}
			$up = 1;
		}
	}
	unless ($up) {
		print "<tr class='tdshade1'><td colspan='2'>Failed to determine the latest version of csf. An Upgrade button will appear here if new version is detected</td></tr>\n";
	}
	if (-e "/etc/apf") {
		print "<tr class='tdshade2'><form action='addon_csf.cgi' method='post'><td><input type='hidden' name='action' value='remapf'><input type='submit' value='Remove APF'></td><td width='100%'>Remove APF from the server. You must not run both APF with csf on the same server</td></form></tr>\n";
	}
	if (-e "/usr/local/bfd") {
		print "<tr class='tdshade1'><form action='addon_csf.cgi' method='post'><td><input type='hidden' name='action' value='rembfd'><input type='submit' value='Remove BFD'></td><td width='100%'>Remove BFD from the server. You must not run both BFD with lfd on the same server</td></form></tr>\n";
	}
	print "<tr><td>&nbsp;</td><td width='100%'>&nbsp;</td></tr>\n";
	print "<tr class='scellheader'><td colspan='2'>Reports</td></tr>\n";
	print "<tr class='tdshade1'><form action='addon_csf.cgi' method='post'><td><input type='hidden' name='action' value='viewlogs'><input type='submit' value='Process and View Firewall Report'></td><td width='100%'>This can take some time and could put a high load on the server as /var/log/messages is processed<br>Note: This reporting will only work if iptables is actually logging drops to the message log<br><input type='checkbox' name='lookups' value='1'> Enable IP DNS lookups (can cause cause serious delays in report processing)</td></form></tr>\n";
	if (-e "/usr/local/cpanel/whostmgr/docroot/cgi/fw/log.html") {
		print "<tr class='tdshade2'><form action='fw/log.html' method='get'><td><input type='submit' value='View Previous Firewall Report'></td><td width='100%'>Views the report made the last time the option above was run</td></form></tr>\n";
	}
	print "</table>\n";
}

print "<pre style='font-family:Courier New, Courier, mono'>csf: v$myv</pre>";
print "<p>&copy;2006, <a href='http://www.configserver.com' target='_blank'>ConfigServer Services</a> (Way to the Web Limited)</p>\n";
# end main
###############################################################################

1;
