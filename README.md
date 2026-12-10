# NET Enumeration Tool:

## 1. Description:

NET is a network scanning tool that combines the CVEs taken from NIST's NVD along with CPEs taken from Nmap to find vulnerabilities in remote hosts.

It cross references CVEs, as well as product and version names take from Nmap, in Searchsploit to effectively streamline parts of the active reconnaissance process, reducing time to pwn.

## 2. Typical Usage:

Once NET has been installed and initialised, you can start network enumeration using:

```bash
NET 192.168.1.1
```

Replace `192.168.1.1` with the IP address or hostname you wish to enumerate.

For a complete list of available commands and options, run:

```bash
NET -h
```

Note: You must be using a Linux system with `ip` and `searchsploit` installed, as well as accessible through system `PATH`.

### Example Output:

The following demonstrates what typical NET output looks like:

```text
NET Enumeration Tool (NET), Version: 1.0.0. Copyright (C) 2026 Benjamin Novak.
1 targets scanned in 31.358 seconds.
Targets:
      Name: 192.168.2.19
      Number of addresses scanned: 1
      Host(s) Details:


            Address: 192.168.2.19
            Parent: 192.168.2.19
            OS Guess:
               name: Linux 2.6.9 - 2.6.33
               accuracy: 97
               line: 63177
               osclass:
                     type: general purpose
                     vendor: Linux
                     osfamily: Linux
                     osgen: 2.6.X
                     accuracy: 97
                     cpe:
                        cpe:/o:linux:linux_kernel:2.6
            MAC ADDRESS: bc:24:11:31:c9:67, by: PROXMOX SERVER SOLUTIONS GMBH
            Ports:
               Port stats:: 6 open, 94 closed, 0 filtered.
               Open port information:

                  21:
                     state: open
                     reason: syn-ack
                     name: ftp
                     product: vsftpd
                     version: 2.3.4
                     conf: 10
                     cpe: cpe:/a:vsftpd:vsftpd:2.3.4
                     script:
                        ftp-syst:
                           STAT:
                           FTP server status:
                           Connected to 192.168.2.60
                           Logged in as ftp
                           TYPE: ASCII
                           No session bandwidth limit
                           Session timeout in seconds is 300
                           Control connection is plain text
                           Data connections will be plain text
                           vsFTPd 2.3.4 - secure, fast, stable
                           End of status
                        ftp-anon: Anonymous FTP login allowed (FTP code 230)
                     Searchsploit Matching:
                        VSFTPD 2.3.4 - BACKDOOR COMMAND EXECUTION (METASPLOIT): 17491
                        VSFTPD 2.3.4 - BACKDOOR COMMAND EXECUTION: 49757
                        VSFTPD 3.0.3 - REMOTE DENIAL OF SERVICE (DOS): 49719

                  22:
                     state: open
                     reason: syn-ack
                     name: ssh
                     product: OpenSSH
                     version: 4.7p1 Debian 8ubuntu1
                     extrainfo: protocol 2.0
                     conf: 10
                     cpe: cpe:/o:linux:linux_kernel
                     script:
                        ssh-hostkey:
                           1024 60:0f:cf:e1:c0:5f:6a:74:d6:90:24:fa:c4:d5:6c:cd (DSA)
                           2048 56:56:24:0f:21:1d:de:a7:2b:ae:61:b1:24:3d:e8:f3 (RSA)
                     CVEs:
                        cpe:2.3:o:linux:linux_kernel:4.7%:
                              CVE: 2026-64408     CVSS: 8.8
                              CVE: 2026-53228     CVSS: 9.8
                              CVE: 2026-63916     CVSS: 8.8
                              CVE: 2026-53268     CVSS: 8.2
                              CVE: 2025-71183     CVSS: 9.1
                              CVE: 2026-43198     CVSS: 9.8
                              CVE: 2025-37879     CVSS: 9.8
                              CVE: 2026-53075     CVSS: 8.8
                              CVE: 2025-21796     CVSS: 9.8
                              CVE: 2025-38708     CVSS: 9.8
                              CVE: 2026-31448     CVSS: 9.4
                              CVE: 2026-23098     CVSS: 8.8
                              CVE: 2021-47245     CVSS: 8.2
                              CVE: 2017-12762     CVSS: 9.8
                              CVE: 2024-57802     CVSS: 9.4
                              CVE: 2025-21855     CVSS: 8.6
                              CVE: 2024-43883     CVSS: 9.8
                              CVE: 2026-31773     CVSS: 8.8
                              CVE: 2022-49328     CVSS: 8.8
                              CVE: 2022-49770     CVSS: 9.8
                     Searchsploit Matching:
                        OPENSSH 6.8 < 6.9 - 'PTY' LOCAL PRIVILEGE ESCALATION (LPE): 41173
                        OPENSSH 7.2 - DENIAL OF SERVICE (DOS): 40888
                        OPENSSH 7.2P1 - AUTHENTICATED XAUTH COMMAND INJECTION: 39569
                        OPENSSH 7.2P2 - USERNAME ENUMERATION: 40136

                  23:
                     state: open
                     reason: syn-ack
                     name: telnet
                     product: Linux telnetd
                     conf: 10
                     cpe: cpe:/o:linux:linux_kernel

                  25:
                     state: open
                     reason: syn-ack
                     name: smtp
                     product: Postfix smtpd
                     conf: 10
                     cpe: cpe:/a:postfix:postfix
                     script:
                        smtp-commands: metasploitable.localdomain, PIPELINING, SIZE 10240000, VRFY, ETRN, STARTTLS, ENHANCEDSTATUSCODES, 8BITMIME, DSN
                        ssl-date: 2026-12-07T04:04:43+00:00; -1s from scanner time.
                        ssl-cert:
                           Subject: commonName=ubuntu804-base.localdomain/organizationName=OCOSA/stateOrProvinceName=There is no such thing outside US/countryName=XX
                           Not valid before: 2010-03-17T14:07:45
                           Not valid after:  2010-04-16T14:07:45
                        sslv2:
                           SSLv2 supported
                           ciphers:
                           SSL2_DES_192_EDE3_CBC_WITH_MD5
                           SSL2_RC2_128_CBC_WITH_MD5
                           SSL2_RC4_128_WITH_MD5
                           SSL2_RC2_128_CBC_EXPORT40_WITH_MD5
                           SSL2_DES_64_CBC_WITH_MD5
                           SSL2_RC4_128_EXPORT40_WITH_MD5

                  53:
                     state: open
                     reason: syn-ack
                     name: domain
                     product: ISC BIND
                     version: 9.4.2
                     conf: 10
                     cpe: cpe:/a:isc:bind:9.4.2
                     script:
                        dns-nsid:
                           bind.version: 9.4.2
                     CVEs:
                        cpe:2.3:a:isc:bind:9.4.2%:
                              CVE: 2008-0122     CVSS: 10.0
                              CVE: 2016-1286     CVSS: 8.6
                              CVE: 2020-8616     CVSS: 8.6
                              CVE: 2012-1667     CVSS: 8.5
                     Searchsploit Matching:
                        BIND 9.10.5 - UNQUOTED SERVICE PATH PRIVILEGE ESCALATION: 42121
                        BIND 9.5.0-P2 - 'RANDOMIZED PORTS' REMOTE DNS CACHE POISONING: 6236

                  80:
                     state: open
                     reason: syn-ack
                     name: http
                     product: Apache httpd
                     version: 2.2.8
                     extrainfo: (Ubuntu) DAV/2
                     conf: 10
                     cpe: cpe:/a:apache:http_server:2.2.8
                     script:
                        http-server-header: Apache/2.2.8 (Ubuntu) DAV/2
                        http-title: Metasploitable2 - Linux
                     CVEs:
                        cpe:2.3:a:apache:http_server:2.2.8%:
                              CVE: 2021-44790     CVSS: 9.8
                              Exploits:
                                 Apache 2.4.x - Buffer Overflow: 51193
                              CVE: 2017-3167     CVSS: 9.8
                              CVE: 2017-7679     CVSS: 9.8
                              CVE: 2026-93546     CVSS: 8.8
                              CVE: 2021-39275     CVSS: 9.8
                              CVE: 2026-24072     CVSS: 8.8
                              CVE: 2026-28780     CVSS: 9.8
                              CVE: 2026-42535     CVSS: 9.1
                              CVE: 2025-58098     CVSS: 8.3
                              CVE: 2022-28615     CVSS: 9.1
                              CVE: 2022-31813     CVSS: 9.8
                              CVE: 2017-9788     CVSS: 9.1
                              CVE: 2016-5387     CVSS: 8.1
                              CVE: 2022-22720     CVSS: 9.8
                              CVE: 2022-22721     CVSS: 9.1
                              CVE: 2009-3555     CVSS: 9.8
                              Exploits:
                                 Mozilla NSS - NULL Character CA SSL Certificate Validation Security Bypass: 10071
                                 TLS - Renegotiation: 10579
                     Searchsploit Matching:
                        APACHE 2.2.14 MOD_ISAPI - DANGLING POINTER REMOTE SYSTEM: 11650
                        APACHE 2.2.15 MOD_PROXY - REVERSE PROXY SECURITY BYPASS: 36663
                        APACHE 2.4.17 - DENIAL OF SERVICE (DOS): 39037
                        APACHE 2.4.17 < 2.4.38 - 'APACHE2CTL GRACEFUL' 'LOGROTATE' LOCAL PRIVILEGE ESCALATION (LPE): 46676
                        APACHE 2.4.23 MOD_HTTP2 - DENIAL OF SERVICE (DOS): 40909
                        APACHE 2.4.7 + PHP 7.0.2 - 'OPENSSL_SEAL()' UNINITIALIZED MEMORY CODE EXECUTION: 40142
                        APACHE 2.4.7 MOD_STATUS - SCOREBOARD HANDLING RACE CONDITION: 34133
                        APACHE 2.4.X - BUFFER OVERFLOW: 51193
                        APACHE 7.0.X MOD_PROXY - REVERSE PROXY SECURITY BYPASS: 36352

```


## 3. Initial Setup:

Before using NET for the first time, the NVD vulnerability database must be downloaded and the local database initialised.

### Step 1: Install NET:

Create virtual environment with `python3 -m venv venvNameHere`

Clone GitHub repository.

`cd` into directory.

Run `pip install .`


### Step 2: Download NVD Data:

Run the following command to download the NVD vulnerability data:

```bash
NET_FIRST_TIME
```


### Step 3: Initialise the Database:

Once the download has completed, initialise the local database:

```bash
NET_DB_INIT
```


After initialisation is complete, NET is ready to use.

## 4. Database Synchronisation:

To synchronise the local vulnerability database with NVD, run:

```bash
NET_DB_SYNC
```


This updates the local database with available NVD data.

## 5. Scan History:

NET maintains a history of previous scans, allowing users to review previously recorded scan results.

### View Scan History:

To display previously recorded scan indexes, run:

```bash
NET_SHOW_HISTORY
```


Alternatively, use the shorthand:

```bash
NET_SH
```


### Example output:

```text
Index:  Date:                           Arguments:
1	2026-12-07 02:51:57.944601	/usr/local/src/net/bin/NET -vP 192.168.2.19	
2	2026-12-07 02:52:25.270277	/usr/local/src/net/bin/NET -P 192.168.2.19	
3	2026-12-07 03:08:10.715153	/usr/local/src/net/bin/NET -vs 5 192.168.2.19	
4	2026-12-07 03:35:49.760855	/usr/local/src/net/bin/NET -vs 5 192.168.1.19	
5	2026-12-07 03:36:37.460580	/usr/local/src/net/bin/NET -vs 5 192.168.2.19	
6	2026-12-07 03:51:13.967413	/usr/local/src/net/bin/NET -vs 5 192.168.2.19	
7	2026-12-07 03:53:59.304802	/usr/local/src/net/bin/NET -vs 5 192.168.2.19	
8	2026-12-07 04:01:15.420629	/usr/local/src/net/bin/NET -vs 5 192.168.2.19	
9	2026-12-07 04:03:38.721612	/usr/local/src/net/bin/NET -vs 5 192.168.2.19	
10	2026-12-07 04:11:35.356973	/usr/local/src/net/bin/NET -vs 5 192.168.2.19	
11	2026-12-07 04:14:22.972730	/usr/local/src/net/bin/NET -vs 5 192.168.2.19	
12	2026-12-07 04:15:15.690281	/usr/local/src/net/bin/NET -vs 5 192.168.2.19	
13	2026-12-07 04:16:11.687943	/usr/local/src/net/bin/NET -vs 5 192.168.2.19	
14	2026-12-07 04:16:45.949031	/usr/local/src/net/bin/NET -vs 5 192.168.1.1	
15	2026-12-07 04:17:27.194625	/usr/local/src/net/bin/NET -vs 5 192.168.2.19	

```

### View a Previous Scan:

To view a previously recorded scan, provide its scan index:

```bash
NET_VIEW_PREVIOUS_SCAN <scan_index>
```


Alternatively, use the shorthand:

```bash
NET_VPS <scan_index>
```

Replace <scan_index> with the index of the scan you wish to view.

### Clear Scan History:

To clear the locally recorded scan history, run:

```bash
NET_CLEAR_HISTORY
```

Alternatively, use the shorthand:

```bash
NET_CH
```


This removes the locally stored scan history.

For a complete list of available commands and options, run:

```bash
NET -h
```
