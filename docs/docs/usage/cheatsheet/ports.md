---
title: "Cheatsheet › Ports List"
tags:
  - cheatsheet
  - configure
  - configs
  - resource
  - ports
  - app-samba
---

# Cheatsheet: Port List <!-- omit from toc -->

The following list of ports can be referenced when setting up CSF firewall with your other applications:

<br />

??? note "Ports used by multiple services"

    The list below outlines which services commonly use each TCP or UDP port. A port may appear more than once, because multiple services can use the same port.

<br />

| Port      | TCP | UDP | Description                                                                                   |
| --------- | --- | --- | --------------------------------------------------------------------------------------------- |
| `20`      | ✅  |[^4] | FTP Data (File Transfer Protocol)                                                             |
| `21`      | ✅  |[^4] | FTP Control (File Transfer Protocol)                                                          |
| `22`      | ✅  |[^4] | SSH [^1]                                                                                      |
| `22`      | ✅  |     | SCP                                                                                           |
| `22`      | ✅  |     | SFTP                                                                                          |
| `23`      | ✅  |[^4] | Telnet                                                                                        |
| `25`      | ✅  |[^4] | SMTP (Simple Mail Transfer Protocol) (Insecure)                                               |
| `26`      | ✅  |     | SMTP (Simple Mail Transfer Protocol) (Insecure) (alternate when 25 blocked)                   |
| `37`      | ✅  | ✅  | TIME Protocol (RFC 868) (rdate) (Legacy, replaced by NTP)                                     |
| `43`      | ✅  |[^4] | Whois                                                                                         |
| `53`      | ✅  | ✅  | DNS (Domain Name System)                                                                      |
| `53`      | ✅  | ✅  | DNS Pihole                                                                                    |
| `53`      | ✅  | ✅  | DNS AdGuard                                                                                   |
| `67`      |     | ✅  | DHCP Server                                                                                   |
| `67`      |     | ✅  | Pihole DHCP                                                                                   |
| `68`      |     | ✅  | DHCP Client                                                                                   |
| `69`      |     | ✅  | TFTP (Trivial File Transfer Protocol)                                                         |
| `70`      | ✅  |     | Gopher (Communication Protocol)                                                               |
| `71`      | ✅  |     | Genius Protocol                                                                               |
| `80`      | ✅  |[^4] | HTTP (Web Traffic)                                                                            |
| `88`      | ✅  | ✅  | Kerberos Authentication                                                                       |
| `110`     | ✅  |     | POP3 (Post Office Protocol v3) (Insecure)                                                     |
| `111`     | ✅  | ✅  | rpcbind NFS (Network File System)                                                             |
| `113`     | ✅  |     | Ident Protocol (Identification)                                                               |
| `123`     |     | ✅  | NTP (Network Time Protocol)                                                                   |
| `123`     |     | ✅  | NTP (Network Time Protocol) Pihole                                                            |
| `137`     |     | ✅  | NBNS (NetBIOS Name Service) Samba Name Resolution                                             |
| `138`     |     | ✅  | NBDS (NetBIOS Datagram Service) Samba Broadcasts                                              |
| `139`     | ✅  |     | NBSS (NetBIOS Session Service) Samba File/Printer Sharing (SMB over NetBIOS)                  |
| `143`     | ✅  |     | IMAP (Internet Message Access Protocol) (Insecure)                                            |
| `161`     |     | ✅  | SNMP (Simple Network Management Protocol)                                                     |
| `162`     |     | ✅  | SNMP (Simple Network Management Protocol) Traps                                               |
| `322`     | ✅  |     | RTSP (Real-Time Streaming Protocol) (RTSP over TLS) `rtsps://` (Secure)                       |
| `389`     | ✅  |     | LDAP (Lightweight Directory Access Protocol)                                                  |
| `443`     | ✅  |     | HTTPS (Web Traffic)                                                                           |
| `443`     |     | ✅  | HTTP/3 (QUIC)                                                                                 |
| `443`     | ✅  |     | DoH (DNS over HTTPS)                                                                          |
| `443`     | ✅  |     | RTSP (Real-Time Streaming Protocol) RTSP tunneled over HTTPS (Secure)                         |
| `445`     | ✅  |     | Microsoft-DS / SMB over TCP/IP (Samba) (Modern Windows SMB)                                   |
| `458`     | ✅  | ✅  | Apple QuickTime                                                                               |
| `465`     | ✅  |     | SMTPS Implicit TLS (Secure)                                                                   |
| `500`     |     | ✅  | IPsec (Internet Protocol Security) IKE                                                        |
| `514`     |     | ✅  | Syslog                                                                                        |
| `546`     |     | ✅  | DHCPv6 Client                                                                                 | 
| `547`     |     | ✅  | DHCPv6 Server                                                                                 |
| `547`     |     | ✅  | Pi-hole DHCPv6                                                                                |
| `554`     | ✅  | ✅  | RTSP (Real-Time Streaming Protocol) `rtsp://` (Insecure)                                      |
| `565`     | ✅  | ✅  | Whoami                                                                                        |
| `566`     | ✅  | ✅  | Streettalk                                                                                    |
| `574`     | ✅  | ✅  | FTP Software Agent System                                                                     |
| `587`     | ✅  |     | SMTP (STARTTLS)                                                                               |
| `596`     | ✅  | ✅  | SMSD (SysMan Station Daemon)                                                                  |
| `636`     | ✅  |     | LDAPS (Lightweight Directory Access Protocol) (LDAP over SSL/TLS) (Secure)                    |
| `783`     | ✅  |     | [SpamAssassin](https://spamassassin.apache.org/) spamd                                        |
| `853`     | ✅  | ✅  | DoT (DNS-over-TLS)                                                                            |
| `853`     |     | ✅  | DoQ (DNS over QUIC)                                                                           |
| `873`     | ✅  |     | RFT (Rsync File Transfer)                                                                     |
| `953`     | ✅  |     | BIND RNDC (Remote Name Daemon Control)                                                        | 
| `990`     | ✅  |     | FTPS (File Transfer Protocol Secure) (FTP over TLS/SSL)                                       | 
| `993`     | ✅  |     | IMAPS (secure IMAP)                                                                           |
| `995`     | ✅  |     | POP3S (secure POP3)                                                                           |
| `1025`    | ✅  |     | MS-RPC (Microsoft Remote Procedure Call)                                                      |
| `1194`    | ✅  | ✅  | [OpenVPN](https://openvpn.net/)                                                               |
| `1241`    | ✅  | ✅  | [Nessus](https://tenable.com/products/nessus) Security Scanner                                |
| `1311`    | ✅  |     | OMSA (Dell EMC OpenManage Server Administrator) Web Interface                                 |
| `1337`    | ✅  |     | WASTE P2P Encrypted File Sharing Program                                                      |
| `1433`    | ✅  |     | MSSQL (Microsoft SQL Server)                                                                  |
| `1589`    | ✅  | ✅  | VQP (Cisco VLAN Query Protocol)                                                               | 
| `1701`    |     | ✅  | L2TP VPN (Layer Two Tunneling Protocol Virtual Private Networking)                            | 
| `1723`    | ✅  |     | Microsoft PPTP VPN (Point-to-Point Tunneling Protocol)                                        | 
| `1725`    |     | ✅  | [Steam](https://store.steampowered.com/about/) Client                                         | 
| `1812`    |     | ✅  | RADIUS (Remote Authentication Dial-In User Service) Authentication                            | 
| `1813`    |     | ✅  | RADIUS (Remote Authentication Dial-In User Service) Accounting                                | 
| `1863`    | ✅  |     | [MSN Live Messenger](https://escargot.chat/download/)                                         | 
| `1863`    | ✅  |     | Xbox Live 360                                                                                 | 
| `1900`    |     | ✅  | UPnP (Universal Plug and Play)                                                                | 
| `2030`    | ✅  |     | [CWP](https://control-webpanel.com/) Admin (HTTP) Default Port                                | 
| `2031`    | ✅  |     | [CWP](https://control-webpanel.com/) Admin (HTTPS) Default Port                               | 
| `2049`    | ✅  | ✅  | NFS (Network File Sharing)                                                                    | 
| `2077`    | ✅  |     | [cPanel](https://cpanel.net/) Web Disk (HTTP)                                                 |
| `2077`    | ✅  |     | WebDAV (HTTP)                                                                                 |
| `2078`    | ✅  |     | [cPanel](https://cpanel.net/) Web Disk (HTTPS)                                                |
| `2078`    | ✅  |     | WebDAV (HTTPS)                                                                                |
| `2079`    | ✅  |     | [cPanel](https://cpanel.net/) CalDAV Calendars (HTTP)                                         |
| `2079`    | ✅  |     | [cPanel](https://cpanel.net/) CardDAV Contacts (HTTP)                                         |
| `2080`    | ✅  |     | [cPanel](https://cpanel.net/) CalDAV Calendars (HTTPS)                                        |
| `2080`    | ✅  |     | [cPanel](https://cpanel.net/) CardDAV Contacts (HTTPS)                                        |
| `2080`    | ✅  |     | [Interworx](https://interworx.com/) Control Panel (HTTP)                                      |
| `2082`    | ✅  |     | [cPanel](https://cpanel.net/) (HTTP)                                                          |
| `2082`    | ✅  |     | [CWP](https://control-webpanel.com/) User Panel (HTTP)                                        |
| `2083`    | ✅  |     | [cPanel](https://cpanel.net/) (HTTPS)                                                         |
| `2083`    | ✅  |     | [CWP](https://control-webpanel.com/) User Panel (HTTPS)                                       |
| `2086`    | ✅  |     | [CWP](https://control-webpanel.com/) Admin (HTTP) Alternative Port                            |
| `2086`    | ✅  |     | [WHM](https://cpanel.net/) (HTTP)                                                             |
| `2087`    | ✅  |     | [CWP](https://control-webpanel.com/) Admin (HTTPS) Alternative Port                           |
| `2087`    | ✅  |     | [WHM](https://cpanel.net/) (HTTPS)                                                            |
| `2089`    | ✅  |     | [cPanel](https://cpanel.net/) Licensing                                                       |
| `2091`    | ✅  |     | ActiveSync                                                                                    |
| `2095`    | ✅  |     | [cPanel](https://cpanel.net/) Webmail (HTTP)                                                  |
| `2096`    | ✅  |     | [cPanel](https://cpanel.net/) Webmail (HTTPS)                                                 |
| `2222`    | ✅  |     | [DirectAdmin](https://directadmin.com/) Control Panel                                         |
| `2304`    | ✅  |     | [CWP](https://control-webpanel.com/) External API (HTTPS for API access)                      |
| `2375`    | ✅  |     | [Docker](https://docs.docker.com/reference/api/engine/) Engine API                            |
| `2376`    | ✅  |     | [Docker](https://docs.docker.com/reference/api/engine/) Engine API (TLS)                      |
| `2443`    | ✅  |     | [Interworx](https://interworx.com/) Control Panel (HTTPS)                                     |
| `2703`    | ✅  |     | [SpamAssassin Razor](https://spamassassin.apache.org/)                                        |
| `3000`    | ✅  |     | [Gogs](https://gogs.io/)                                                                      |
| `3000`    | ✅  |     | [Gitea](https://about.gitea.com/)                                                             |
| `3000`    | ✅  |     | [Grafana](https://grafana.com/)                                                               |
| `3000`    | ✅  |     | [Jellystat](https://github.com/CyferShepard/Jellystat)                                        |
| `3000`    | ✅  |     | [Linkwarden](https://linkwarden.app/)                                                         |
| `3000`    | ✅  |     | [Obsidian LiveSync](https://github.com/vrtmrz/obsidian-livesync)                              |
| `3000`    | ✅  |     | [Slink](https://github.com/andrii-kryvoviaz/slink)                                            |
| `3000`    | ✅  |     | [Zipline](https://github.com/diced/zipline)                                                   |
| `3001`    | ✅  |     | [Obsidian](https://hub.docker.com/r/linuxserver/obsidian)                                     |
| `3001`    | ✅  |     | [Uptime Kuma](https://github.com/louislam/uptime-kuma)                                        |
| `3128`    | ✅  |     | [Squid Proxy](https://squid-cache.org/)                                                       |
| `3306`    | ✅  |     | [MariaDB](https://hub.docker.com/_/mariadb)                                                   |
| `3306`    | ✅  |     | [MySQL](https://hub.docker.com/_/mysql)                                                       |
| `3389`    | ✅  |     | RDP (Remote Desktop Protocol)                                                                 |
| `3478`    | ✅  | ✅  | STUN (Session Traversal Utilities for NAT)                                                    |
| `3478`    | ✅  | ✅  | TURN (Traversal Using Relays around NAT)                                                      |
| `3875`    | ✅  |     | [Duplicacy](https://hub.docker.com/r/saspus/duplicacy-web)                                    |
| `4190`    | ✅  |     | ManageSieve                                                                                   |
| `4500`    |     | ✅  | IPsec (Internet Protocol Security) NAT Traversal                                              |
| `5001`    | ✅  |     | [Dockge](https://github.com/louislam/dockge)                                                  |
| `5060`    | ✅  | ✅  | SIP (Session Initiation Protocol) Standard Call Signaling                                     |
| `5061`    | ✅  |     | SIP (Session Initiation Protocol) Encrypted Call Signaling (SIP over TLS)                     |
| `5224`    | ✅  |     | [Plesk](https://plesk.com/) License Check                                                     |
| `5353`    |     | ✅  | mDNS (Multicast DNS)                                                                          |
| `5353`    |     | ✅  | [Bonjour](https://developer.apple.com/bonjour/) (Apple)                                       |
| `5353`    |     | ✅  | [Avahi](https://avahi.org/)                                                                   |
| `5432`    | ✅  |     | [PostgreSQL](https://hub.docker.com/_/postgres)                                               |
| `5601`    | ✅  |     | [Kibana](https://elastic.co/kibana) Web Interface (visualization/dashboard for [Elastic Search](https://elastic.co/downloads/elasticsearch)) (HTTP) |
| `5900`    | ✅  |     | [VNC](https://tightvnc.com/) (Virtual Network Computing)                                      |
| `5938`    | ✅  | ✅  | [Teamviewer](https://teamviewer.com/en-us/download/windows/)                                  |
| `5984`    | ✅  |     | [CouchDB](https://hub.docker.com/_/couchdb) Clustered Mode                                    |
| `6077`    | ✅  |     | [Cabernet](https://github.com/cabernetwork/cabernet)                                          |
| `6157`    | ✅  |     | [Opengist](https://github.com/thomiceli/opengist)                                             |
| `6277`    |     | ✅  | DCC (Distributed Checksum Clearinghouse)                                                      |
| `6379`    | ✅  |     | [Redis](https://hub.docker.com/_/redis)                                                       |
| `6443`    | ✅  |     | [Kubernetes API server](https://kubernetes.io/docs/concepts/overview/kubernetes-api/)         |
| `6568`    | ✅  |     | [AnyDesk](https://anydesk.com) streaming (peer-to-peer connections) [^2]                      |
| `6666`    | ✅  |     | [CSF / LFD](https://github.com/Aetherinox/csf-firewall) Web Interface HTTPS (Encrypted)       |
| `6667`    | ✅  |     | IRC (Internet Relay Chat) HTTP (Insecure)                                                     |
| `6697`    | ✅  |     | IRC (Internet Relay Chat) HTTPS (Secure)                                                      |
| `6881`    | ✅  | ✅  | [qBittorrent](https://hub.docker.com/r/linuxserver/qbittorrent)                               |
| `7080`    | ✅  |     | [CyberPanel](https://cyberpanel.net) [LiteSpeed](https://litespeedtech.com/) WebAdmin Console |
| `8080`    | ✅  |     | HTTP (Web Traffic) Alternate                                                                  |
| `8083`    | ✅  |     | [VestaCP](https://vestacp.com/) Control Panel                                                 |
| `8096`    | ✅  |     | [Jellyfin](https://github.com/jellyfin/jellyfin) HTTP (Unencrypted)                           |
| `8200`    | ✅  |     | [Duplicati](https://github.com/duplicati/duplicati) Control Panel                             |
| `8200`    | ✅  |     | [Hashicorp](https://github.com/hashicorp/vault) Vault                                         |
| `8384`    | ✅  |     | [Syncthing](https://syncthing.net/)                                                           |
| `8443`    | ✅  |     | [Plesk](https://plesk.com/) Admin Interface - HTTPS (Encrypted)                               |
| `8554`    | ✅  | ✅  | RTSP (Real-Time Streaming Protocol) Alternate Port `rtsp://` (Insecure)                       |
| `8840`    | ✅  |     | [WatchYourLan](https://github.com/aceberg/WatchYourLAN)                                       |
| `8853`    | ✅  |     | [WatchYourPorts](https://github.com/aceberg/WatchYourPorts)                                   |
| `8880`    | ✅  |     | [Plesk](https://plesk.com/) Admin Interface (HTTP)                                            |
| `8880`    | ✅  |     | [Vuetorrent](https://github.com/VueTorrent/VueTorrent)                                        |
| `8887`    | ✅  |     | [CSF / LFD](https://github.com/Aetherinox/csf-firewall) Messenger HTTPS (Encrypted)           |
| `8888`    | ✅  |     | [CSF / LFD](https://github.com/Aetherinox/csf-firewall) Messenger HTML (Unencrypted)          |
| `8889`    | ✅  |     | [CSF / LFD](https://github.com/Aetherinox/csf-firewall) Messenger TEXT (Unencrypted)          |
| `8090`    | ✅  |     | [CyberPanel](https://cyberpanel.net) Main Dashboard / Control Panel                           |
| `8920`    | ✅  |     | [Jellyfin](https://github.com/jellyfin/jellyfin) HTTPS (Encrypted)                            |
| `8953`    | ✅  |     | [Unbound](https://nlnetlabs.nl/projects/unbound/download/) Remote Management Interface        |
| `9000`    | ✅  |     | [Portainer](https://portainer.io/) HTTP (Unencrypted)                                         |
| `9001`    | ✅  |     | [Portainer Agent](https://hub.docker.com/r/portainer/agent)                                   |
| `9090`    | ✅  |     | [Prometheus](https://prometheus.io/download/)                                                 |
| `9100`    | ✅  |     | [Prometheus](https://prometheus.io/download/) Node Exporter                                   |
| `9200`    | ✅  |     | [Elastic Search](https://elastic.co/downloads/elasticsearch) REST API                         |
| `9300`    | ✅  |     | [Elastic Search](https://elastic.co/downloads/elasticsearch) Internal Cluster Communication   |
| `9418`    | ✅  |     | Git Protocol `git://`                                                                         |
| `9443`    | ✅  |     | [Portainer](https://portainer.io/) HTTPS (Encrypted)                                          |
| `9600`    | ✅  |     | [Logstash](https://elastic.co/logstash) monitoring API                                        |
| `9999`    | ✅  |     | [Stash](https://github.com/stashapp/stash)                                                    |
| `10000`   | ✅  |     | [Webmin](https://webmin.com/) control panel                                                   |
| `10050`   | ✅  |     | [Zabbix](https://zabbix.com/download_agents) Agent                                            |
| `10051`   | ✅  |     | [Zabbix](https://www.zabbix.com/download) Server                                              |
| `11211`   | ✅  | ✅  | [Memcached](https://memcached.org)                                                            |
| `21027`   |     | ✅  | [Syncthing](https://syncthing.net/) Local Discovery                                           |
| `21115`   | ✅  |     | [RustDesk](https://rustdesk.com/) RDP NAT Type Test                                           |
| `21116`   | ✅  | ✅  | [RustDesk](https://rustdesk.com/) RDP Device Registration / NAT hole punching                 |
| `21117`   | ✅  |     | [RustDesk](https://rustdesk.com/) RDP Relay Traffic                                           |
| `22000`   | ✅  | ✅  | [Syncthing](https://syncthing.net/) File Syncing                                              |
| `22067`   | ✅  |     | [Syncthing](https://syncthing.net/) Relay Server                                              |
| `22070`   | ✅  |     | [Syncthing](https://syncthing.net/) Relay Server Status                                       |
| `24441`   |     | ✅  | [SpamAssassin](https://spamassassin.apache.org/) Pyzor                                        |
| `25565`   | ✅  |     | [Minecraft](https://minecraft.net) Server                                                     |
| `27017`   | ✅  |     | [MongoDB](https://mongodb.com/try/download/community)                                         |
| `32400`   | ✅  |     | [Plex](https://plex.tv/) Media Server                                                         |
| `33434`   |     | ✅  | Traceroute  Outbound (`33434-33523`)                                                          |
| `34400`   | ✅  |     | [Threadfin](https://github.com/Threadfin/Threadfin)                                           |
| `50001`   |     | ✅  | [AnyDesk](https://anydesk.com) RDP Discovery - Identify devices on the local network          |
| `50002`   |     | ✅  | [AnyDesk](https://anydesk.com) RDP Discovery - Identify devices on the local network          |
| `50003`   |     | ✅  | [AnyDesk](https://anydesk.com) RDP Discovery - Identify devices on the local network          |
| `51820`   |     | ✅  | [WireGuard](https://wireguard.com/) Standard Traffic Port                                     |

<br />

---

<br />

## Troubleshooting

The following is a list of questions a user may have regarding updates to CSF, and information about certain issues that may arise:

<br />

??? faq "How do I allow Samba services through CSF?"

    <div class="details-content">

    Samba utilizes the following ports to send and receive information:

    | Port | Protocol | Purpose                                    |
    | ---- | -------- | ------------------------------------------ |
    | 137  | UDP      | NetBIOS Name Service (NBNS)                |
    | 138  | UDP      | NetBIOS Datagram Service (NBDS)            |
    | 139  | TCP      | NetBIOS Session Service (SMB over NetBIOS) |
    | 445  | TCP      | Direct SMB over TCP (modern Windows SMB)   |

    <br />

    Open your CSF config file :aetherx-axd-file:{ .icon-clr-tree-file } `/etc/csf/csf.conf`, or access the CSF web interface, and whitelist the following ports:

    === ":material-file: /etc/csf/csf.conf"

        ```shell
        TCP_IN = "139,445"
        TCP_OUT = "139,445"

        UDP_IN = "137,138"
        UDP_OUT = "137,138"
        ```

    <br />

    Give CSF a restart:

    === ":aetherx-axs-command: Command"

        ``` shell
        sudo csf -ra
        ```

    </div>

[^1]: **SSH**: Some sources list UDP for port 22, but officially SSH only uses TCP. UDP is not standard for this service.
[^2]: **AnyDesk**: https://support.anydesk.com/docs/firewall
[^4]: **UDP**: IANA has reserved this port for both **TCP** and **UDP** protocols, however, this service only uses TCP.

<br />
<br />
