#!/bin/sh
###############################################################################
# Copyright 2006-2009, Way to the Web Limited
# URL: http://www.configserver.com
# Email: sales@waytotheweb.com
###############################################################################

echo
echo "Configuring for OS"
echo

echo -n "Checking for perl modules"
RETURN=`perl os.pl`
if [ "$RETURN" = 5 ]; then
	echo "failed"
	echo "You need to install the LWP perl module (libwww-perl) and then install csf"
	exit
elif [ "$RETURN" = 4 ]; then
	echo "failed"
	echo "You need to install the File::Path perl module and then install csf"
	exit
else
	echo "ok"
	echo
	echo $LWP
	echo
fi

if [ -e "/usr/local/cpanel/version" ]; then
	echo "Running csf cPanel installer"
	echo
	sh install.cpanel.sh
elif [ -e "/usr/local/directadmin/directadmin" ]; then
	echo "Running csf DirectAdmin installer"
	echo
	sh install.directadmin.sh
else
	echo "Running csf generic installer"
	echo
	sh install.generic.sh
fi

if [ -e "/etc/csf/csf.dshield" ]; then
	rm /etc/csf/csf.dshield
fi
