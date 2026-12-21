#!/bin/sh
###############################################################################
# Copyright 2006-2012, Way to the Web Limited
# URL: http://www.configserver.com
# Email: sales@waytotheweb.com
###############################################################################

echo
echo "Configuring for OS"
echo

if [ -e "/etc/csf/version.txt" ]; then
        VERSION=`cat /etc/csf/version.txt`
        if [ $VERSION == "5.63" ] || [ $VERSION == "5.64" ]; then
                /etc/init.d/lfd stop
        fi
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
