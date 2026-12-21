#!/usr/bin/perl
###############################################################################
# Copyright 2006, Way to the Web Limited
# URL: http://www.waytotheweb.com
# Email: sales@waytotheweb.com
###############################################################################

###############################################################################
# start processline
sub processline {
	my $line = shift;
	my @bits =split(/\s+/,$line);
	my $lgfile = shift;

#openSSH
#RH
	if (($config{LF_SSHD}) and ($lgfile eq $config{SSHD_LOG}) and ($bits[4] =~ /^sshd/) and ($line =~ /sshd.*: Failed password.*(\s|:)(\d+\.\d+\.\d+\.\d+) port \d* ssh\d$/)) {
		return ("Failed SSH login from",$2,"sshd");
	}

#SuSE
# Jan 18 11:33:01 e82-103-137-60s sshd[13572]: error: PAM: Authentication failure for root from chirpy.configserver.com

#Debian/Ubuntu
# Jan 18 12:58:31 e82-103-137-60s sshd[3179]: error: PAM: Authentication failure for root from chirpy.configserver.com

#courier-imap
	if (($config{LF_POP3D}) and ($lgfile eq $config{POP3D_LOG}) and ($bits[4] =~ /^pop3d/) and ($line =~ /pop3d: LOGIN FAILED.*ip=.*:(\d+\.\d+\.\d+\.\d+)/)) {
		return ("Failed POP3 login from",$1,"pop3d");
	}
	if (($config{LF_IMAPD}) and ($lgfile eq $config{IMAPD_LOG}) and ($bits[4] =~ /^imapd/) and ($line =~ /imapd: LOGIN FAILED.*ip=.*:(\d+\.\d+\.\d+\.\d+)/)) {
		return ("Failed IMAP login from",$1,"imapd");
	}

#uw-imap
	if (($config{LF_POP3D}) and ($lgfile eq $config{POP3D_LOG}) and ($bits[4] =~ /^pop3d/) and ($line =~ /pop3d.* Login failed.*\[(\d+\.\d+\.\d+\.\d+)\]/)) {
		return ("Failed POP3 login from",$1,"pop3d");
	}
	if (($config{LF_IMAPD}) and ($lgfile eq $config{IMAPD_LOG}) and ($bits[4] =~ /^imapd/) and ($line =~ /imapd.*: Login failed.*\[(\d+\.\d+\.\d+\.\d+)\]/)) {
		return ("Failed IMAP login from",$1,"imapd");
	}

#pure-ftpd
	if (($config{LF_FTPD}) and ($lgfile eq $config{FTPD_LOG}) and ($bits[4] =~ /^pure-ftpd/) and ($line =~ /Authentication failed for user/) and ($bits[5] =~ /\@(\d+\.\d+\.\d+\.\d+)/)) {
		return ("Failed FTP login from",$1,"ftpd");
	}

#proftpd
	if (($config{LF_FTPD}) and ($lgfile eq $config{FTPD_LOG}) and ($bits[4] =~ /^proftpd/) and ($line =~ /no such user/) and ($bits[6] =~ /(\d+\.\d+\.\d+\.\d+)/)) {
		return ("Failed FTP login from",$1,"ftpd");
	}
	if (($config{LF_FTPD}) and ($lgfile eq $config{FTPD_LOG}) and ($bits[4] =~ /^proftpd/) and ($line =~ /Authentication failure/) and ($bits[6] =~ /(\d+\.\d+\.\d+\.\d+)/)) {
		return ("Failed FTP login from",$1,"ftpd");
	}

#apache v1
	if (($config{LF_HTACCESS}) and ($lgfile eq $config{HTACCESS_LOG}) and ($line =~ /\[client (\d+\.\d+\.\d+\.\d+)\] user .* not found:/)) {
		return ("Failed web page login from",$1,"htpasswd");
	}
	if (($config{LF_HTACCESS}) and ($lgfile eq $config{HTACCESS_LOG}) and ($line =~ /\[client (\d+\.\d+\.\d+\.\d+)\] user .*: authentication failure/)) {
		return ("Failed web page login from from",$1,"htpasswd");
	}

#mod_security v1
	if (($config{LF_MODSEC}) and ($lgfile eq $config{MODSEC_LOG}) and ($line =~ /\[client (\d+\.\d+\.\d+\.\d+)\] mod_security: Access denied with code/)) {
		return ("mod_security triggered by",$1,"mod_security");
	}

#mod_security v2
	if (($config{LF_MODSEC}) and ($lgfile eq $config{MODSEC_LOG}) and ($line =~ /\[client (\d+\.\d+\.\d+\.\d+)\] ModSecurity:/)) {
		return ("mod_security triggered by",$1,"mod_security");
	}

#cPanel/WHM
	if (($config{LF_CPANEL}) and ($lgfile eq $config{CPANEL_LOG}) and ($line =~ /^(\d+\.\d+\.\d+\.\d+) .* cpanel: access denied/)) {
		return ("Failed cPanel login from",$1,"cpanel");
	}
	if (($config{LF_CPANEL}) and ($lgfile eq $config{CPANEL_LOG}) and ($line =~ /^(\d+\.\d+\.\d+\.\d+) .* cpanel: .* password hash is missing from/)) {
		return ("Failed cPanel login from",$1,"cpanel");
	}
	if (($config{LF_CPANEL}) and ($lgfile eq $config{CPANEL_LOG}) and ($line =~ /^(\d+\.\d+\.\d+\.\d+) .* whm: user password incorrect/)) {
		return ("Failed WHM login from",$1,"whm");
	}
	if (($config{LF_CPANEL}) and ($lgfile eq $config{CPANEL_LOG}) and ($line =~ /^(\d+\.\d+\.\d+\.\d+) .* whm: user password not given/)) {
		return ("Failed WHM login from",$1,"whm");
	}
	if (($config{LF_CPANEL}) and ($lgfile eq $config{CPANEL_LOG}) and ($line =~ /^(\d+\.\d+\.\d+\.\d+) .* whm: login attempt to whm by a non-reseller/)) {
		return ("Failed WHM login from",$1,"whm");
	}
	if (($config{LF_CPANEL}) and ($lgfile eq $config{CPANEL_LOG}) and ($line =~ /(\d+\.\d+\.\d+\.\d+) .* whm: .* password hash is missing from/)) {
		return ("Failed WHM login from",$1,"whm");
	}
	if (($config{LF_CPANEL}) and ($lgfile eq $config{CPANEL_LOG}) and ($line =~ /^(\d+\.\d+\.\d+\.\d+) .* webmail: user password incorrect/)) {
		return ("Failed cPanel webmail login from",$1,"webmail");
	}
	if (($config{LF_CPANEL}) and ($lgfile eq $config{CPANEL_LOG}) and ($line =~ /^(\d+\.\d+\.\d+\.\d+) .* webmail: user password not given/)) {
		return ("Failed cpanel webmail login from",$1,"webmail");
	}
	if (($config{LF_CPANEL}) and ($lgfile eq $config{CPANEL_LOG}) and ($line =~ /^(\d+\.\d+\.\d+\.\d+) .* webmail: .* password hash is missing from/)) {
		return ("Failed cpanel webmail login from",$1,"webmail");
	}

#SMTP_AUTH
	if (($config{LF_SMTPAUTH}) and ($lgfile eq $config{SMTPAUTH_LOG}) and ($line =~ /fixed_login.*\[(\d+\.\d+\.\d+\.\d+)]: 535 Incorrect authentication data/)) {
		return ("Failed SMTP AUTH login from",$1,"smtpauth");
	}

}
# end processline
###############################################################################
# start processloginline
sub processloginline {
	my $line = shift;

#courier-imap
	if (($config{LT_POP3D}) and ($line =~ /pop3d: LOGIN, user=([\w\@\-\_\.\&]*),.*:(\d+\.\d+\.\d+\.\d+)/)) {
		return ("pop3d",$1,$2);
	}
	if (($config{LT_IMAPD}) and ($line =~ /imapd: LOGIN, user=([\w\@\-\_\.\&]*),.*:(\d+\.\d+\.\d+\.\d+)/)) {
		return ("imapd",$1,$2);
	}
}
# end processloginline
###############################################################################
# start processsshline
sub processsshline {
	my $line = shift;

#openSSH
#RH
	if (($config{LF_SSH_EMAIL_ALERT}) and ($line =~ /sshd.*: Accepted (.*) for ([\w\@\-\_\.\&]*) from.*(\s|:)(\d+\.\d+\.\d+\.\d+)/)) {
		return ($2,$4,$1);
	}
}
# end processsshline
###############################################################################
# start processsuline
sub processsuline {
	my $line = shift;

#RH
	if (($config{LF_SU_EMAIL_ALERT}) and ($line =~ /su\(pam_unix\).*session opened for user ([\w\@\-\_\.\&]*) by ([\w\@\-\_\.\&]*)/)) {
		return ($1,$2,"Successful login");
	}
	if (($config{LF_SU_EMAIL_ALERT}) and ($line =~ /su\(pam_unix\).*authentication failure;.* ruser=([\w\@\-\_\.\&]*).* user=([\w\@\-\_\.\&]*)/)) {
		return ($2,$1,"Failed login");
	}

#SuSE
	if (($config{LF_SU_EMAIL_ALERT}) and ($line =~ /su: \(to ([\w\@\-\_\.\&]*)\) ([\w\@\-\_\.\&]*)/)) {
		return ($1,$2,"Successful login");
	}
	if (($config{LF_SU_EMAIL_ALERT}) and ($line =~ /su: FAILED SU \(to ([\w\@\-\_\.\&]*)\) ([\w\@\-\_\.\&]*)/)) {
		return ($1,$2,"Failed login");
	}

#Debian/Ubuntu
	if (($config{LF_SU_EMAIL_ALERT}) and ($line =~ /su.*\(pam_unix\).*session opened for user ([\w\@\-\_\.\&]*) by ([\w\@\-\_\.\&]*)/)) {
		return ($1,$2,"Successful login");
	}
	if (($config{LF_SU_EMAIL_ALERT}) and ($line =~ /su.*\(pam_unix\).*authentication failure;.* ruser=([\w\@\-\_\.\&]*).* user=([\w\@\-\_\.\&]*)/)) {
		return ($2,$1,"Failed login");
	}

}
# end processsuline
###############################################################################
# start scriptlinecheck
sub scriptlinecheck {
	my $line = shift;

#exim
	if (($config{LF_SCRIPT_ALERT}) and ($line =~ /.* cwd=(\/home\/.*) \d+ args:/)) {
		return ($1);
	}
	if (($config{LF_SCRIPT_ALERT} and $cpconfig{HOMEDIR}) and ($line =~ /.* cwd=(\/$cpconfig{HOMEDIR}\/.*) \d+ args:/)) {
		return ($1);
	}
	if (($config{LF_SCRIPT_ALERT} and $cpconfig{HOMEMATCH}) and ($line =~ /.* cwd=(.*$cpconfig{HOMEMATCH}.*) \d+ args:/)) {
		return ($1);
	}
}
# end scriptlinecheck
###############################################################################
# start relaycheck
sub relaycheck {
	my $line = shift;
	my @bits =split(/\s+/,$line);

#2007-06-29 21:54:55 1I4NUV-0007tP-73 <= root@wttw.waytotheweb.com U=root P=local S=12125 T="wttw.waytotheweb.com 06/29/07:21.54 system check"

	if (($bits[3] eq "<=") and ($line =~ / U=(.*) P=local /)) {
		return ($1, "LOCALRELAY");
	}
	
	my $ip = $bits[7];
	if ($ip !~ /\[(\d+\.\d+\.\d+\.\d+)\]/) {
		$ip = $bits[6];
	}
	if ($ip !~ /\[(\d+\.\d+\.\d+\.\d+)\]/) {
		$ip = $bits[5];
	}
	if ($ip =~ /\[(\d+\.\d+\.\d+\.\d+)\]/) {
		$ip = $1;
	} else {
		return;
	}

#2007-06-29 17:20:10 1I4JCc-0003TU-Ph <= sarah@chirpy.com H=(Chirpy) [192.168.254.4] P=esmtpa A=fixed_login:jonathan@webumake.net S=675 id=E626EC0809B04E98B0E23BE3D92E24FD@Chirpy
#2007-06-30 18:03:24 1I4gM0-0005EK-0n Completed
#2007-06-30 18:03:43 1I4gMJ-0005ET-Bf <= sales@waytotheweb.com H=chirpy.configserver.com ([192.168.254.4]) [87.194.204.131] P=esmtpa A=fixed_plain:sales@waytotheweb.com S=814 id=46868CD9.5060703@waytotheweb.com T="t2"

	if (($bits[3] eq "<=") and ($line =~ / A=(fixed_login|fixed_plain):/) and ($line =~ / P=(esmtpa|esmtpsa) /)) {
		return ($ip, "AUTHRELAY");
	}

#2007-06-29 17:18:49 1I4JBJ-0003Sn-Ib <= sarah@chirpy.com H=(Chirpy) [192.168.254.4] P=smtp S=672 id=DEFC87CFB3A543F591073E241103931F@Chirpy

#2007-06-29 22:27:57 1I4O0S-0000kv-Qt <= tonimarie.com@quecall.com H=c-24-16-211-201.hsd1.wa.comcast.net (dlenimj) [24.16.211.201] P=smtp S=2295 id=000701c7ba94$6376ba80$0100007f@kajfmfq T="Photoshop, Windows, Office"

	if (($bits[3] eq "<=") and ($line =~ / P=(smtp|esmtp|esmtps) /)) {
		return ($ip, "RELAY");
	}

}
# end relaycheck
###############################################################################

1;