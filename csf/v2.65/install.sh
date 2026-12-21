#!/bin/sh
###############################################################################
# Copyright 2006, Way to the Web Limited
# URL: http://www.waytotheweb.com
# Email: sales@waytotheweb.com
###############################################################################

echo
echo "Configuring for OS"
echo

echo -n "Checking for perl module LWP::UserAgent..."
LWP=`perl os.pl`
if [ "$LWP" = 5 ]; then
	echo "failed"
	echo "You need to install the LWP perl module (libwww-perl) and then install csf"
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
else
	echo "Running csf generic installer"
	echo
	sh install.generic.sh
fi
