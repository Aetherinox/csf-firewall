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

#openSSH
#RH
	if (($config{LF_SSHD}) and ($line =~ /sshd.*Illegal user.*from.* (\d+\.\d+\.\d+\.\d+)/)) {
		return ("Failed SSH login from",$1,"sshd");
	}
	if (($config{LF_SSHD}) and ($line =~ /sshd.*Failed password.* (\d+\.\d+\.\d+\.\d+)/)) {
		return ("Failed SSH login from",$1,"sshd");
	}
	if (($config{LF_SSHD}) and ($line =~ /sshd.*Illegal user.*from.*:(\d+\.\d+\.\d+\.\d+)/)) {
		return ("Failed SSH login from",$1,"sshd");
	}
	if (($config{LF_SSHD}) and ($line =~ /sshd.*Failed password.*:(\d+\.\d+\.\d+\.\d+)/)) {
		return ("Failed SSH login from",$1,"sshd");
	}
	if (($config{LF_SSHD}) and ($line =~ /sshd.*Failed password.*:(\d+\.\d+\.\d+\.\d+)/)) {
		return ("Failed SSH login from",$1,"sshd");
	}

#SuSE
# Jan 18 11:33:01 e82-103-137-60s sshd[13572]: error: PAM: Authentication failure for root from chirpy.configserver.com

#Debian/Ubuntu
# Jan 18 12:58:31 e82-103-137-60s sshd[3179]: error: PAM: Authentication failure for root from chirpy.configserver.com

#courier-imap
	if (($config{LF_POP3D}) and ($line =~ /pop3d: LOGIN FAILED.*ip=.*:(\d+\.\d+\.\d+\.\d+)/)) {
		return ("Failed POP3 login from",$1,"pop3d");
	}
	if (($config{LF_IMAPD}) and ($line =~ /imapd: LOGIN FAILED.*ip=.*:(\d+\.\d+\.\d+\.\d+)/)) {
		return ("Failed IMAP login from",$1,"imapd");
	}

#uw-imap
	if (($config{LF_POP3D}) and ($line =~ /pop3d.* Login failed.*\[(\d+\.\d+\.\d+\.\d+)\]/)) {
		return ("Failed POP3 login from",$1,"pop3d");
	}
	if (($config{LF_IMAPD}) and ($line =~ /imapd.*: Login failed.*\[(\d+\.\d+\.\d+\.\d+)\]/)) {
		return ("Failed IMAP login from",$1,"imapd");
	}

#pure-ftpd
	if (($config{LF_FTPD}) and ($line =~ /pure-ftpd.*\@(\d+\.\d+\.\d+\.\d+).*Authentication failed for user/)) {
		return ("Failed FTP login from",$1,"ftpd");
	}

#proftpd
	if (($config{LF_FTPD}) and ($line =~ /proftpd.*\[(\d+\.\d+\.\d+\.\d+)\].*no such user/)) {
		return ("Failed FTP login from",$1,"ftpd");
	}
	if (($config{LF_FTPD}) and ($line =~ /proftpd.*\[::ffff:(\d+\.\d+\.\d+\.\d+)\].*no such user/)) {
		return ("Failed FTP login from",$1,"ftpd");
	}
	if (($config{LF_FTPD}) and ($line =~ /proftpd.*\[(\d+\.\d+\.\d+\.\d+)\].*Authentication failure/)) {
		return ("Failed FTP login from",$1,"ftpd");
	}
	if (($config{LF_FTPD}) and ($line =~ /proftpd.*\[::ffff:(\d+\.\d+\.\d+\.\d+)\].*Authentication failure/)) {
		return ("Failed FTP login from",$1,"ftpd");
	}

#apache v1
	if (($config{LF_HTACCESS}) and ($line =~ /\[client (.*)\] user .* not found:/)) {
		return ("Failed web page login from",$1,"htpasswd");
	}
	if (($config{LF_HTACCESS}) and ($line =~ /\[client (.*)\] user .*: authentication failure/)) {
		return ("Failed web page login from from",$1,"htpasswd");
	}

#mod_security v1
	if (($config{LF_MODSEC}) and ($line =~ /\[client (.*)\] mod_security: Access denied with code/)) {
		return ("mod_security triggered by",$1,"mod_security");
	}

#mod_security v2
	if (($config{LF_MODSEC}) and ($line =~ /\[client (.*)\] ModSecurity:/)) {
		return ("mod_security triggered by",$1,"mod_security");
	}

#cPanel/WHM
	if (($config{LF_CPANEL}) and ($line =~ /^(\d+\.\d+\.\d+\.\d+) .* cpanel: access denied/)) {
		return ("Failed cPanel login from",$1,"cpanel");
	}
	if (($config{LF_CPANEL}) and ($line =~ /^(\d+\.\d+\.\d+\.\d+) .* cpanel: .* password hash is missing from/)) {
		return ("Failed cPanel login from",$1,"cpanel");
	}
	if (($config{LF_CPANEL}) and ($line =~ /^(\d+\.\d+\.\d+\.\d+) .* whm: user password incorrect/)) {
		return ("Failed WHM login from",$1,"whm");
	}
	if (($config{LF_CPANEL}) and ($line =~ /^(\d+\.\d+\.\d+\.\d+) .* whm: user password not given/)) {
		return ("Failed WHM login from",$1,"whm");
	}
	if (($config{LF_CPANEL}) and ($line =~ /^(\d+\.\d+\.\d+\.\d+) .* whm: login attempt to whm by a non-reseller/)) {
		return ("Failed WHM login from",$1,"whm");
	}
	if (($config{LF_CPANEL}) and ($line =~ /(\d+\.\d+\.\d+\.\d+) .* whm: .* password hash is missing from/)) {
		return ("Failed WHM login from",$1,"whm");
	}
	if (($config{LF_CPANEL}) and ($line =~ /^(\d+\.\d+\.\d+\.\d+) .* webmail: user password incorrect/)) {
		return ("Failed cPanel webmail login from",$1,"webmail");
	}
	if (($config{LF_CPANEL}) and ($line =~ /^(\d+\.\d+\.\d+\.\d+) .* webmail: user password not given/)) {
		return ("Failed cpanel webmail login from",$1,"webmail");
	}
	if (($config{LF_CPANEL}) and ($line =~ /^(\d+\.\d+\.\d+\.\d+) .* webmail: .* password hash is missing from/)) {
		return ("Failed cpanel webmail login from",$1,"webmail");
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
	if (($config{LF_SSH_EMAIL_ALERT}) and ($line =~ /sshd.*: Accepted (.*) for ([\w\@\-\_\.\&]*) from .*:(\d+\.\d+\.\d+\.\d+)/)) {
		return ($2,$3,$1);
	}
	if (($config{LF_SSH_EMAIL_ALERT}) and ($line =~ /sshd.*: Accepted (.*) for ([\w\@\-\_\.\&]*) from (\d+\.\d+\.\d+\.\d+)/)) {
		return ($2,$3,$1);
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

1;