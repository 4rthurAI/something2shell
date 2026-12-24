# Something2shell

A defensive tracker for the 2026 wave of "\*2Shell" vulnerabilities: code execution bugs and exploit chains with a "&lt;something&gt;2Shell" nickname. Most of them are remote and critical.

The repo also holds [`something2shell_check.py`](something2shell_check.py), a script that checks whether a Linux host runs an affected version.

**Last updated:** 2026-12-24 · **Maintainer:** 4rthur

> **Defensive use only.** This repo contains no exploit code and no exploitation steps, and it does not link to exploit repositories. Where a public proof of concept (PoC) exists, the tracker says so and names who published it. References point to vendor advisories, CVE records, CISA and research write-ups.

## Contents

- [Tracker](#tracker): every entry at a glance
- [Entries](#entries): affected versions, fixes and status, one section per entry
- [Detection script](#detection-script): check a Linux host
- [Contributing](#contributing)

---

## Tracker

Newest first. Status and KEV reflect the date above. "+3" after a CVE means three more CVEs, listed in the entry. Disclosed is the day the bug went public under its name, or the advisory date where the name came later from someone else. It can be later than the fix.

| Name | Product | CVE | Disclosed | Status | CISA KEV added |
|---|---|---|---|---|---|
| [Escape2Shell](#escape2shell) | PHP | CVE-2026-128988 | 2026-12-17 | Public PoC | — |
| [Oracle24Shell](#oracle24shell) | Oracle Database | CVE-2026-127507 | 2026-12-16 | Public PoC | — |
| [IIS2Shell](#iis2shell) | Microsoft .NET Framework on IIS (NemesIIS) | CVE-2026-142748 | 2026-12-08 | **Exploited** | 2026-12-09 |
| [PLC2Shell](#plc2shell) | CODESYS Control runtime | CVE-2026-127148 +13 | 2026-12-02 | Public PoC | — |
| [vBulletin2Shell](#vbulletin2shell) | vBulletin | CVE-2026-137330 | 2026-12-01 | Public PoC | — |
| [USB2Shell](#usb2shell) | Linux kernel | CVE-2026-98232 | 2026-11-30 | Patched | — |
| [Composer2Shell](#composer2shell) | Composer (PHP) | No CVE (GHSA-374h-4mh9-7rpm) | 2026-11-30 | Public PoC | — |
| [4HTTP2Shell](#4http2shell) | Cacti | No CVE (GHSA-5x85-g4vc-gq53) | 2026-11-26 | Public PoC (no fixed release) | — |
| [Upload2Shell](#upload2shell) | Ghostscript; WordPress core | CVE-2026-125396 +1 | 2026-11-21 | Public PoC | — |
| [Ruby2Shell](#ruby2shell) | Ruby | CVE-2026-132825 | 2026-11-18 | Public PoC | — |
| [NGINX2Shell](#nginx2shell) | nginx / NGINX Plus | CVE-2026-123007 +4 | 2026-11-18 | Public PoC | — |
| [Java2Shell](#java2shell) | OpenJDK and Java distributions | CVE-2026-114938 | 2026-11-17 | Public PoC | — |
| [4EverAble2Shell](#4everable2shell) | N-able N-central / Apache Axis 1.x | CVE-2026-90436 (first stage) | 2026-11-12 | **Exploited** | 2026-11-18 |
| [Fortinet2Shell](#fortinet2shell) | FortiClient (Windows, macOS) | CVE-2026-121529 | 2026-11-10 | Public PoC (unverified) | — |
| [ICM2SHELL](#icm2shell) | SAP NetWeaver ICM / Web Dispatcher | CVE-2026-76964 +1 | 2026-11-10 | Patched | — |
| [Able2Shell](#able2shell) | N-able N-central | CVE-2026-125883 +6 | 2026-11-09 | Public PoC | — |
| [Gitea2Shell](#gitea2shell) | Gitea Runner | CVE-2026-73802 | 2026-11-09 | Public PoC | — |
| [CWP2Shell](#cwp2shell) | Control Web Panel | CVE-2026-73695 +9 | 2026-11-03 | Public PoC | — |
| [SIP2Shell](#sip2shell) | FreeSWITCH | CVE-2026-116779 | 2026-10-28 | **Exploited** | 2026-11-09 |
| [Node2Shell](#node2shell) | Google Brotli (Node.js, Python, Bun, .NET, Envoy, Istio) | CVE-2026-111497 | 2026-10-21 | **Exploited** | 2026-10-27 |
| [PHP2Shell](#php2shell) | PHP | CVE-2026-109618 +1 | 2026-10-20 | **Exploited** | 2026-10-26 |
| [Plex2Shell](#plex2shell) | Plex Media Server | CVE-2026-96652 +3 | 2026-10-16 | **Exploited** | 2026-10-20 |
| [Comment2Shell](#comment2shell) | WordPress core | CVE-2026-93485 | 2026-09-21 | Public PoC | — |
| [Click2Shell](#click2shell) | WordPress core, with a third-party theme | No CVE (GHSA-5qf7-2r5p-ppj8) | 2026-09-18 | Public PoC | — |
| [XSS2Shell](#xss2shell) | WordPress core | CVE-2026-64638 | 2026-08-06 | Public PoC | — |
| [KindaRails2Shell](#kindarails2shell) | Ruby on Rails (Active Storage) | CVE-2026-66066 | 2026-07-29 | Public PoC | — |
| [WP2Shell](#wp2shell) | WordPress core | CVE-2026-63030 +1 | 2026-07-17 | **Exploited** | 2026-07-21 |
| [Mail2Shell](#mail2shell) | FreeScout | CVE-2026-28289 | 2026-03-03 | Public PoC | — |

**Status**

- **Exploited:** exploitation in the wild has been reported by CISA (KEV) or by the vendor.
- **Public PoC:** a working proof of concept is public. No exploitation confirmed by CISA or the vendor.
- **Patched:** a fix is available. No public PoC and no known exploitation.

A dash under KEV means the CVE is not in the [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), checked against catalog version 2026.12.23. Where sources disagree on status, the entry says so.

**Not listed.** A bug gets an entry only if its finder, a vendor or a national CERT uses a "2Shell" name for it. The Joomla JCE flaw CVE-2026-48907 carries one, joomla2shell, only as a label in an attack tool, so it has no entry. It is in CISA KEV, so patch it all the same.

---

## Entries

Each entry starts with one line on what the bug does. The fields that follow are always in the same order: CVE, affected versions, exposure, fix, newer releases worth installing, distro packages, mitigation, status, notes and references. An entry leaves out the fields it doesn't need.

### Escape2Shell

PHP's shell-escaping functions can let a command through when PHP or the shell uses a legacy multibyte charset.

- **CVE:** CVE-2026-128988 (GHSA-8w5p-3fr7-83xp). Named by OpenSec. The CVE record credits ten reporters; OpenSec counts nine independent reports.
- **Affected:** every PHP release before 8.2.37, 8.3.38, 8.4.29, 8.5.14 and 8.6.1. The bug dates back to PHP 5.2.6. PHP 8.1 and older get no upstream fix.
- **Exposure:** two things have to be true.
  - An application passes untrusted data through `escapeshellcmd()`, `escapeshellarg()` or the fifth argument of `mail()`.
  - PHP's locale or the shell's uses a charset such as GBK, GB18030, Big5 or Shift_JIS, or Windows runs a double-byte code page (932, 936, 949 or 950). Where both sides use a C or UTF-8 locale, the demonstrated attacks don't work.
- **Fixed in:** PHP 8.2.37, 8.3.38, 8.4.29, 8.5.14 and 8.6.1 (2026-12-17).
- **Distro packages:**
  - Debian: bookworm php8.2 8.2.37-1~deb12u1 (DLA-4993-1), trixie php8.4 8.4.29-1~deb13u1 (DSA-6720-1).
  - Ubuntu: backports that keep the older version, such as noble php8.3 8.3.6-0ubuntu0.24.04.15 and jammy php8.1 8.1.2-1ubuntu2.30.
  - Red Hat: RHEL 8, 9 and 10 from 2026-12-17, including backports to PHP 7.4 and 8.0.
- **Mitigation:** PHP's advisory says to use a C or UTF-8 locale for PHP's `LC_CTYPE` and for the environment that the shell inherits (`LANG`, `LC_CTYPE`, `LC_ALL`), and to keep request data out of the fifth argument of `mail()`. Setting `mail.force_extra_parameters` closes that path.
- **Status:** public PoC, published by CyberTuz on 2026-12-17; OpenSec's write-up describes its own. No exploitation reported. Not in KEV.
- **Notes:**
  - Severity sources disagree. PHP rates it Critical (9.2) and Red Hat Important (8.1).
  - PHP's advisory names cases that the fix doesn't fully cover: a shell that uses a different charset from PHP on FreeBSD or on macOS before 26.4, and bash in an EUC-TW locale.
- **References:** [PHP advisory GHSA-8w5p-3fr7-83xp](https://github.com/php/php-src/security/advisories/GHSA-8w5p-3fr7-83xp) · [CVE record](https://www.cve.org/CVERecord?id=CVE-2026-128988) · [OpenSec](https://opensec.in/blog/escape2shell-cve-2026-128988) · [Debian tracker](https://security-tracker.debian.org/tracker/CVE-2026-128988) · [Red Hat](https://access.redhat.com/security/cve/CVE-2026-128988)

### Oracle24Shell

A malformed request to Oracle Database's XML DB service corrupts memory before any login, and can be turned into commands run as the `oracle` account.

- **CVE:** CVE-2026-127507 (ZDI-26-1268). Found by Taisic Yun of Xint and reported through the Zero Day Initiative. Xint published the name and its research on 2026-12-16, a day after Oracle's fix. The 24 stands for the roughly 24 years the flaw sat in the code.
- **Affected:** Oracle Database Server 19.3 to 19.32, 21.3 to 21.24 and 23.4.0 to 23.26.3. Oracle lists supported releases only. Xint found the same flaw in 9.2.0.1 and 10.2, and unsupported releases get no fix.
- **Exposure:** the attacker has to reach XML DB (XDB), through the database listener on TCP/1521 in current releases or through an HTTP port of XDB's own, and know the name of a database on the server. Default names such as FREE are easy to guess. The public demonstrations of code execution, by Xint and Datadog, are on Oracle Database Free 23.26.3.
- **Fixed in:** Oracle's Critical Security Patch Update of 2026-12-15. Xint lists the fixed releases as 19.33 and 23.26.4. For 21.x it points to the patch in that update (My Oracle Support Doc ID CPU465) and names no fixed release.
- **Also install:** the rest of the December update. Tenable notes that other Database CVEs in it, CVE-2026-127506 among them, still affect 19.33 and 23.26.4.
- **Mitigation:** Xint describes restricting TCP/1521 to trusted clients and turning off or blocking the `PRESENTATION=HTTP` path to XDB where nothing uses it. Datadog adds that the listener can hand connections to XDB on other ports, so limit every port on the database host, and remove XDB from the `DISPATCHERS` parameter if nothing uses it.
- **Status:** public PoC. Third-party exploit code has been on GitHub since 2026-12-16, with ProbiusOfficial and dinosn among the publishers; Tenable has not verified it. Datadog Security Labs reproduced code execution on its own; Xint published a write-up and a demo without exploit code. Lupovis logged probes with the public exploit from 2026-12-16 and no successful exploitation as of 2026-12-17. Not in KEV.
- **References:** [Oracle CSPU Dec 2026](https://www.oracle.com/security-alerts/cspudec2026.html) · [CVE record](https://www.cve.org/CVERecord?id=CVE-2026-127507) · [Xint](https://xint.io/blog/oracle24shell-remote-code-execution) · [ZDI-26-1268](https://www.zerodayinitiative.com/advisories/ZDI-26-1268/) · [Datadog Security Labs](https://securitylabs.datadoghq.com/articles/oracle24shell-pre-authentication-rce-oracle-database/) · [Tenable FAQ](https://www.tenable.com/blog/oracle24shell-cve-2026-127507-frequently-asked-questions-about-remote-code-execution)

### IIS2Shell

One crafted HTTP request, sent without an account, runs code on a Windows server that hosts classic ASP.NET on IIS. Better known as NemesIIS.

- **CVE:** CVE-2026-142748. Found by Adam Kues of Searchlight Cyber, who named it NemesIIS; Microsoft and CISA use that name. "IIS2Shell" comes from a public exploit, and Duo's knowledge base, among others, has used it since.
- **Affected:** .NET Framework 3.5 and 4.6.2 to 4.8.1 on Windows 10, Windows 11 and Windows Server 2016 to 2025. .NET 5 and later and .NET Core are not affected. Huntress notes that Windows Server 2012 and 2012 R2 get no update.
- **Exposure:** an ASP.NET application on .NET Framework that allows runtime compilation. Searchlight Cyber confirmed it on a fresh Windows installation with IIS and ASP.NET enabled and the default website unchanged.
- **Fixed in:** Microsoft's .NET Framework security updates of 2026-12-08; its advisory lists the update for each Windows version. The server has to restart: Microsoft says restarting IIS or recycling application pools isn't enough.
- **Also install:** Microsoft's out-of-band Windows update of 2026-12-10 for CVE-2026-105519, a separate IIS flaw that is also exploited.
- **Mitigation:** Microsoft published Azure WAF rules, meant to complement patching and not replace it. CISA says to rotate ASP.NET machine keys after patching.
- **Status:** exploited. Microsoft had evidence of attacks by 2026-12-09 and reported a self-propagating worm on 2026-12-15; Huntress counted at least 3,722 servers hit by that day. VulnCheck published a PoC on 2026-12-08, according to Tenable. In KEV: added 2026-12-09, due 2026-12-12.
- **Notes:** the detection script doesn't check this entry: it affects Windows only.
- **References:** [Microsoft advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748) · [CVE record](https://www.cve.org/CVERecord?id=CVE-2026-142748) · [Searchlight Cyber](https://www.slcyber.io/research/nemesiis) · [CISA alert](https://www.cisa.gov/news-events/alerts/2026/12/10/critical-vulnerabilities-impacting-aspnet-and-net-framework-require-immediate-patching) · [Microsoft Security blog](https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/) · [Huntress](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet) · [Duo](https://help.duo.com/s/article/9786)

### PLC2Shell

A crafted network packet, sent without an account, can run code on a controller that uses the CODESYS Control runtime.

- **CVEs:** CVE-2026-127148 is the headline bug, reported independently by Luca Borzacchiello (Nozomi Networks) and Felix Eberstaller (Limes Security). Limes Security uses the name for its whole CODESYS research. CERT@VDE has published 14 CVEs from it so far (Limes's own page lists 13, without CVE-2026-127168):
  - the runtime: CVE-2026-127146 to CVE-2026-127150
  - the Linux and QNX runtimes: CVE-2026-127167 and CVE-2026-127168
  - CODESYS Visualization on the engineering workstation: CVE-2026-121016 to CVE-2026-121019
  - Automation Server Connector and Service Tool: CVE-2026-118496 to CVE-2026-118498
- **Affected:** CVE-2026-127148 affects 26 CODESYS products.
  - Windows-based and toolkit products (Control RTE, Control Win, Runtime Toolkit, Gateway, HMI and others) before 3.5.22.50.
  - Linux-based products (Control for Linux SL, Linux ARM SL, Raspberry Pi SL, PFC100 and PFC200 SL, PLCnext SL, Virtual Control SL, Edge Gateway for Linux and others) before 4.24.0.0.
  - Device makers also build the runtime into their own firmware; check each maker's advisory.
- **Fixed in:**
  - Windows-based and toolkit products: 3.5.22.50 (2026-11-30)
  - Linux-based products: 4.24.0.0 (2026-12-17)
  - CODESYS Visualization: 4.11.0.0
  - Automation Server Connector and Service Tool: 1.40.0.0
  - Device firmware: up to each maker. Limes Security's vendor tracker lists Schneider Electric, VIVAVIS and Lenze controllers as affected, most with fixes still planned.
- **Mitigation:** restrict network access to the CODESYS online services with firewalls and network segmentation, and keep controllers off untrusted networks. CODESYS documents no setting that closes CVE-2026-127148.
- **Status:** public PoC. Two third-party PoCs are on GitHub, from dinosn (2026-12-01) and Christbowel (2026-12-04); Limes Security hasn't verified them. Limes says it has a working exploit of its own and is withholding it under an agreement with CODESYS. On 2026-12-16 one of its honeypots received the exploit trigger, with nothing following. No compromise of a real device is confirmed. Not in KEV.
- **Notes:** CERT@VDE published the main advisory on 2026-11-30; the name and the Limes Security write-up followed on 2026-12-02.
- **References:** [CERT@VDE VDE-2026-169](https://certvde.com/en/advisories/VDE-2026-169/) · [VDE-2026-170](https://certvde.com/en/advisories/VDE-2026-170/) · [VDE-2026-154](https://certvde.com/en/advisories/VDE-2026-154/) · [VDE-2026-145](https://certvde.com/en/advisories/VDE-2026-145/) · [VDE-2026-146](https://certvde.com/en/advisories/VDE-2026-146/) · [CVE record](https://www.cve.org/CVERecord?id=CVE-2026-127148) · [Limes Security](https://plc2shell.com/en/plc2shell-vulnerability/) · [Limes threat intel](https://plc2shell.com/en/plc2shell-vulnerability/threat-intel/)

### vBulletin2Shell

One request, sent without an account, runs commands on a self-hosted vBulletin forum.

- **CVE:** CVE-2026-137330. Found by Duarte Santos. The same patch fixes CVE-2026-137328 and CVE-2026-137329, which let guests read private messages and other users' cached searches.
- **Affected:** self-hosted vBulletin before 6.2.2 Patch Level 1, 6.2.3 before Patch Level 1 and 6.2.4 before Patch Level 1. The CVE record lists every earlier release as affected. vBulletin Cloud is patched by the vendor.
- **Fixed in:** vBulletin 6.2.2 Patch Level 1, 6.2.3 Patch Level 1 and 6.2.4 Patch Level 1 (announced 2026-11-19, according to watchTowr). Releases older than 6.2.2 get no patch of their own and have to upgrade to 6.2.4 Patch Level 1.
- **Status:** public PoC, published by the finder with the write-up on 2026-12-01, twelve days after the patch. Attack traffic followed: huntback's decoys have logged exploitation attempts since 2026-12-04, and NOC.org reported scanners sending the PoC on 2026-12-07. Neither vBulletin nor CISA has reported a compromised forum, so it stays at Public PoC here. Sources disagree on exploitation: VulnCheck lists the CVE in its own KEV database, while watchTowr reported none in the wild as of 2026-12-03, a day before the first logged attempts. Not in CISA KEV.
- **Notes:** check by hand that the patch is installed. A patch level keeps the base version number, and the version a forum shows in its page source leaves the patch level out.
- **References:** [vBulletin announcement](https://forum.vbulletin.com/forum/vbulletin-announcements/vbulletin-announcements_aa/4513670-security-patch-released-for-self-hosted-vbulletin-6-2-4-6-2-3-and-6-2-2) · [CVE record](https://www.cve.org/CVERecord?id=CVE-2026-137330) · [VulnCheck](https://www.vulncheck.com/advisories/vbulletin-before-6.2.2-patch-level-1-6.2.3-patch-level-1-and-6.2.4-patch-level-1-unauthenticated-rce-via-php-object-injection-vbulletin2shell) · [watchTowr](https://watchtowr.com/intelligence/vbulletin2shell-vbulletin-cve-2026-137330-faq/) · [huntback](https://huntback.io/cve/CVE-2026-137330) · [NOC.org](https://noc.org/articles/vbulletin-exploit-analysis-vb2shell)

### USB2Shell

A crafted USB storage device makes the Linux kernel run a command as root. Not remote: it needs a moment of physical access to a USB port, but no login, no mount and no user action.

- **CVE:** CVE-2026-98232. Found and named by Drivesec. A kernel review bot had already reported the same bug on the linux-scsi list.
- **Affected:** Linux kernel 6.5 and later without the fix, where a USB storage driver (usb-storage or uas) is built in or loads automatically. Vendor kernels don't follow the upstream range: Red Hat lists RHEL 9, with its 5.14-based kernel, as affected, and SUSE lists its 6.4-based SLE 15 SP6 and SP7 kernels.
- **Fixed in:** Linux 6.18.54 and 7.2.8 (2026-09-25), 6.6.158 and 6.12.112 (2026-10-03), and 7.3. The other upstream branches from 6.5 to 7.1 are end of life and get no fix.
- **Distro packages:**
  - Debian: trixie 6.12.113-1 (DSA-6568-1) and the bookworm linux-6.12 package 6.12.113-1~deb12u1.
  - Ubuntu: noble 6.8.0-149.149 and resolute 7.0.0-42.42.
  - Red Hat: RHEL 9 5.14.0-741.24.1.el9_9 (9.8 EUS: 5.14.0-687.69.1.el9_8) and RHEL 10 6.12.0-264.19.1.el10_3 (10.2 EUS: 6.12.0-211.76.1.el10_2).
  - Amazon Linux 2023: kernel6.12 and kernel6.18.
  - SUSE: enterprise kernels were still pending on 2026-12-24. The SLE 15 SP6 fix, 6.4.0-150600.23.152.1, was in QA.
  - Not affected: the Debian bookworm 6.1 kernel, the Ubuntu jammy 5.15 kernel, RHEL 8 and the RHEL 9 real-time kernel.
- **Mitigation:** Drivesec describes a USB allowlist, with USBGuard or `usbcore.authorized_default=0`, so that a new device is never scanned. Neither the kernel CNA nor Red Hat documents a workaround.
- **Status:** patched. Drivesec showed a working exploit on video and published no exploit code; some press reports call that a public PoC. No exploitation reported.
- **Notes:** severity sources disagree. Red Hat rates it Important (8.4, local), SUSE 6.8 and Amazon 5.7 (both physical).
- **References:** [CVE record](https://www.cve.org/CVERecord?id=CVE-2026-98232) · [Drivesec](https://usb2shell.com/) · [Debian tracker](https://security-tracker.debian.org/tracker/CVE-2026-98232) · [Red Hat](https://access.redhat.com/security/cve/CVE-2026-98232) · [SUSE](https://www.suse.com/security/cve/CVE-2026-98232.html)

### Composer2Shell

Running Composer in a project folder that an attacker prepared runs the attacker's commands as the user who ran Composer. Local, not remote.

- **CVE:** none; Orca says one is pending. The Composer advisory is GHSA-374h-4mh9-7rpm. Found and named by Roi Nisimi of Orca Security. It bypasses the fix for CVE-2024-24821.
- **Affected:** Composer 2.2.23 to 2.2.32 and 2.7.0 to 2.11.2.
- **Exposure:** all three have to be true.
  - An affected version.
  - A project folder whose `composer.json` and vendor directory someone else prepared or can write to.
  - Composer run there without `--no-plugins` and without `--no-scripts`. Read-only commands such as `composer show`, `list`, `validate` and `outdated` are enough.
- **Fixed in:** Composer 2.11.3 and 2.2.33 (2026-11-24).
- **Also install:** Composer 2.11.4 or 2.2.34 (2026-12-09). 2.11.4 fixes GHSA-9hpw-685q-356f, where Composer 2.9.6 to 2.11.3 could run a project's PHP code even with both flags set.
- **Distro packages:**
  - Debian: bookworm (2.5.5-1+deb12u5) and trixie (2.8.8-1+deb13u4) were still vulnerable on 2026-12-24. Bookworm's version is outside the upstream range, but it carries the backported 2024 fix that this bug bypasses.
  - Ubuntu: no update yet. Noble (2.7.1) and resolute (2.9.5) are in the affected range.
- **Mitigation:** Orca says to run Composer with `--no-plugins` or `--no-scripts` in a project you don't control.
- **Status:** public PoC: Orca's write-up of 2026-11-30 has a step-by-step reproduction. No exploitation reported. With no CVE, it can't be listed in KEV.
- **References:** [Composer advisory GHSA-374h-4mh9-7rpm](https://github.com/composer/composer/security/advisories/GHSA-374h-4mh9-7rpm) · [Composer 2.11.3 changelog](https://getcomposer.org/changelog/2.11.3) · [Orca Security](https://orca.security/resources/research/composer2shell-the-php-package-manager-can-get-you-hacked-cvss-8-8/)

### 4HTTP2Shell

A chain of four requests, starting from an SQL injection, takes over a Cacti server. It needs no login when guest access is enabled.

- **CVE:** none. The Cacti advisory is GHSA-5x85-g4vc-gq53. First published as 4HTTP2Root, the name watchTowr still uses. It is not related to HTTP2Shell, which is another name for [Node2Shell](#node2shell).
- **Affected:** Cacti 1.2.31 and earlier, according to Cacti's advisory; the published chain was tested on 1.2.31 only.
- **Exposure:** the chain works without a login only when the guest account is enabled, which is off by default. With guest access off, the SQL injection at the start of the chain still works for any logged-in user with default permissions.
- **Fixed in:** no fixed release yet. Cacti says the fix will ship in 1.2.32, which was not out on 2026-12-24. Until then there is a source patch for 1.2.31 (commit 8910e2a) to apply by hand; a patched 1.2.31 keeps its version number.
- **Mitigation:** set Guest User to "No User" under Console → Configuration → Settings → Authentication, and keep the web interface behind a VPN or an allowlist.
- **Status:** public PoC. The chain and a PoC were published on 2026-11-26 by ek0ms savi0r, without notice to Cacti. Sources disagree on exploitation: watchTowr reports exploitation in the wild from 2026-11-27 and Previdian reports attempts against its honeypots, but neither reports a confirmed compromise, and Cacti and CISA don't report exploitation. With no CVE, it can't be listed in KEV.
- **References:** [Cacti advisory GHSA-5x85-g4vc-gq53](https://github.com/Cacti/cacti/security/advisories/GHSA-5x85-g4vc-gq53) · [watchTowr](https://watchtowr.com/intelligence/4http2root-cacti-zero-day-faq/) · [SecurityWeek](https://www.securityweek.com/4http2shell-cacti-vulnerability-exploited-in-attacks/)

### Upload2Shell

A crafted file breaks out of Ghostscript's sandbox, so software that hands uploaded files to Ghostscript can be made to run code.

- **CVEs:** CVE-2026-125396 is the Ghostscript bug that the name refers to. CVE-2026-65640 (GHSA-8vr3-7mxf-gx8w) is the WordPress core fix for the same path. Found by Paulos Yibelo and pwn.ai, who named it.
- **Affected:**
  - Ghostscript before 10.08.0, through any software that hands it uploaded or received files: ImageMagick and PHP Imagick, Pillow, CUPS filters.
  - WordPress core through 7.0.3 on servers that use Imagick with Ghostscript, for accounts that can upload files (Author or higher). The advisory lists branches from 4.7 and says every version is affected; 4.6 and earlier get no security updates.
- **Fixed in:** Ghostscript 10.08.0 (2026-09-08). WordPress 7.0.4, 6.9.7 and 6.8.8, with branch releases back to 4.7.35 (2026-08-12).
- **Distro packages:** these backports keep the older upstream version.
  - Debian: 13 10.05.1~dfsg-1+deb13u2 (DSA-6516-1), 12 10.0.0~dfsg-11+deb12u9 (DLA-4914-1).
  - Ubuntu: USN-8949-1 (2026-10-21), such as noble 10.02.1~dfsg1-0ubuntu7.10 and jammy 9.55.0~dfsg1-0ubuntu5.15.
  - Red Hat: RHEL 8, 9 and 10 (2026-11-25).
  - SUSE: SLE 12 SP5, SLE 15 SP4 to SP7 and SLE 16 (from 2026-12-11).
  - Amazon Linux: 2023 is fixed. Amazon Linux 2 was still pending on 2026-12-24.
- **Mitigation:** Red Hat describes turning off the PS, EPS, PDF and XPS coders in ImageMagick's `policy.xml`. That breaks PDF and PostScript previews.
- **Status:** public PoC. pwn.ai published one on 2026-11-21 that shows memory corruption under `-dSAFER`, and is holding back the chains for each application. No exploitation reported.
- **Notes:**
  - The Ghostscript CVE is rated High with a local attack vector, not Critical: remote reach depends on the application in front.
  - Roundcube 1.6.20 and 1.7.5 (CVE-2026-114727) stop unsafe attachment content from reaching ImageMagick, reported by Paulos Yibelo. Plesk ties that CVE to Upload2Shell; the researchers' write-up doesn't cite it.
- **References:** [Artifex CVE list](https://www.ghostscript.com/releases/cve/index.html) · [CVE record](https://www.cve.org/CVERecord?id=CVE-2026-125396) · [WordPress GHSA-8vr3-7mxf-gx8w](https://github.com/WordPress/wordpress-develop/security/advisories/GHSA-8vr3-7mxf-gx8w) · [USN-8949-1](https://ubuntu.com/security/notices/USN-8949-1) · [Debian tracker](https://security-tracker.debian.org/tracker/CVE-2026-125396) · [SUSE](https://www.suse.com/security/cve/CVE-2026-125396.html)

### Ruby2Shell

Changing the case of a crafted string overflows a heap buffer in Ruby by one byte, which can lead to code execution.

- **CVE:** CVE-2026-132825 (GHSA-34m4-m9fh-gqp5). Named by Veria Labs.
- **Affected:** Ruby 3.3.0–3.3.13, 3.4.0–3.4.12 and 4.0.0–4.0.9. The bug dates back to Ruby 2.4.0, and end-of-life branches up to 3.2 get no fix.
- **Exposure:** default Rails and classic-style Sinatra apps are reachable without authentication. Only strings in legacy single-byte encodings trigger it, not UTF-8.
- **Fixed in:** Ruby 3.3.14, 3.4.13 and 4.0.10 (2026-11-18). Products that ship their own Ruby need the vendor's release:
  - GitLab 19.6.1, 19.5.8 and 19.4.10 (2026-11-20), with backports to 19.3.10, 19.2.11, 19.1.11, 19.0.12 and 18.11.15 (2026-11-25)
  - GitHub Enterprise Server 3.22.7, 3.21.12, 3.20.14 and 3.19.18 (2026-12-04). The November releases, such as 3.22.6, updated only part of the product.
  - Mastodon 4.7.6
  - Listed by Veria Labs: OpenProject 17.9.8 and 17.8.3, Chatwoot 4.20.1 and the Discourse base image 2.0.20261119-0203
- **Distro packages:** Debian (trixie ruby3.3 3.3.14-0+deb13u1, DSA-6644-1; bookworm ruby3.1, DLA-4926-1), Ubuntu and RHEL 8, 9 and 10 have shipped fixes, including backports to Ruby branches that are end of life upstream. Sources disagree below 2.4.0: Debian and Red Hat treat older Ruby as not affected, while Ubuntu lists a fix for its ruby2.3 package.
- **Status:** public PoC. A third-party PoC that shows the heap corruption, not code execution, has been public since 2026-11-20 (published by evenomn). Veria Labs moved its own code-execution PoC to 2026-11-25 "or later" and had not published it as of 2026-12-24. No exploitation reported.
- **Notes:** severity sources disagree. The GHSA and Red Hat rate it Critical, the CNA score is 7.4, and Ubuntu rates it medium.
- **References:** [Ruby security announcement](https://www.ruby-lang.org/en/news/2026/11/18/multiple-vulnerabilities-in-regexp-and-string/) · [GHSA-34m4-m9fh-gqp5](https://github.com/ruby/ruby/security/advisories/GHSA-34m4-m9fh-gqp5) · [Veria Labs](https://verialabs.com/ruby2shell/) · [NVD](https://nvd.nist.gov/vuln/detail/cve-2026-132825)

### NGINX2Shell

A crafted HTTP/2 request corrupts memory in an nginx worker, which can lead to code execution. Four related bugs were fixed with it.

- **CVEs:** CVE-2026-123007 is the headline bug. CVE-2026-123633, CVE-2026-123634, CVE-2026-121810 and CVE-2026-113425 were fixed in the same release and are tracked here too. The researchers at Xint call the set NGINX2Root.
- **Affected:** CVE-2026-123007 affects nginx 1.9.5–1.31.8 with HTTP/2 enabled. Across all five CVEs, nginx 0.5.33–1.31.8 is affected depending on configuration (HTTP/2, HTTP/3, resolver, mail proxy).
- **Fixed in:**
  - nginx 1.31.9 (mainline) and 1.30.7 (stable), 2026-11-18
  - NGINX Plus 37.3.0.1 / 37.0.8.1 (CVE-2026-123007) and 37.2.0.1 / 37.0.7.1 (CVE-2026-123633)
  - OpenResty 1.31.9.1 (2026-11-23)
- **Also install:** nginx 1.31.11 or 1.30.9 (2026-12-09). They fix six more CVEs that this tracker doesn't cover, on top of the denial-of-service bug CVE-2026-132779 fixed in 1.31.10 and 1.30.8 (2026-11-23).
- **Distro packages:** Alpine, Ubuntu and Amazon Linux shipped fixes first. Debian followed (trixie 1.26.3-3+deb13u11, DSA-6642-1; bookworm 1.22.1-9+deb12u11, DLA-4918-1), and so did Red Hat on 2026-11-20 for RHEL 8, 9 and 10. The retired ingress-nginx controller will not get a fix.
- **Mitigation:** turning off HTTP/2 closes CVE-2026-123007 and CVE-2026-123633 only.
- **Status:** public PoC, published by Rapid7 (Stephen Fewer) for CVE-2026-123007. Sources disagree on exploitation: CERT-EU reports none in the wild, while Singapore's Cyber Security Agency said on 2026-11-26 that CVE-2026-123007 is reportedly being exploited, without naming a source. Neither F5 nor CISA reports exploitation, so it stays at Public PoC here.
- **References:** [F5 K000163926](https://my.f5.com/manage/s/article/K000163926) · [Xint](https://xint.io/blog/nginx2root-remote-code-execution) · [Wiz](https://www.wiz.io/blog/nginx-http2-rce-vulnerabilities) · [CERT-EU 2026-022](https://cert.europa.eu/publications/security-advisories/2026-022/) · [CSA AL-2026-168](https://www.csa.gov.sg/alerts-and-advisories/alerts/al-2026-168/) · [nginx changes](https://nginx.org/en/CHANGES)

### Java2Shell

Decoding crafted Base64 data overflows a buffer in the JVM, on CPUs with one specific instruction set.

- **CVE:** CVE-2026-114938. Reported by Calif. Calif, CISA and most vendors call it Java4Shell.
- **Affected:** OpenJDK 17.0.6 and later, plus the 21, 25 and 27 lines, across distributions, but only on x86-64 CPUs with AVX-512 VBMI. Oracle also lists Java SE 8 Enterprise Performance Pack and GraalVM. Standard Java 8 and 11 are not affected.
- **Fixed in:** Oracle and OpenJDK builds 17.0.21.1, 21.0.13.1, 25.0.5.1 and 27.0.1.1 (2026-11-17). Oracle Java SE 8 Enterprise Performance Pack is fixed in 8u513-perf; the affected build is 8u511b33-perf.
- **Distro packages:** Red Hat fixed RHEL 8, 9 and 10 on 2026-11-19. Debian (bookworm openjdk-17, trixie openjdk-21 and openjdk-25) and Ubuntu have shipped the same upstream versions. Other vendors' builds ship on their own schedule; check your vendor.
- **Mitigation:** third parties, including Calif and Tenable, describe disabling the affected intrinsic with `-XX:-UseBASE64Intrinsics`. Calif also lists `-XX:UseAVX=2`, for x86-64 hosts only. Neither Oracle nor OpenJDK has published a workaround.
- **Status:** public PoC. Two PoCs that crash an affected JVM are public: Calif's trigger code (2026-11-17) and CrashLeak (2026-11-18). Calif is holding back its code-execution chains. CrowdSec saw the first exploitation attempts on 2026-11-24 and can't confirm that any succeeded. No vendor or CISA report of exploitation; CISA issued an alert urging immediate patching.
- **References:** [OpenJDK advisory](https://openjdk.org/groups/vulnerability/advisories/2026-11-17) · [Oracle CSPU Nov 2026](https://www.oracle.com/security-alerts/cspunov2026.html) · [Calif](https://calif.io/java4shell) · [CISA alert](https://www.cisa.gov/news-events/alerts/2026/11/17/critical-java-vulnerability-requires-immediate-patching) · [CrowdSec](https://www.crowdsec.net/vulntracking-report/java4shell-cve-2026-114938)

### 4EverAble2Shell

A second chain against N-able N-central, through its Legacy API, that worked on servers already patched for [Able2Shell](#able2shell).

- **CVE:** no CVE covers the chain. The first stage is CVE-2026-90436 in the bundled Apache Axis 1.x library; the second stage, a local privilege escalation in N-central, has no CVE.
- **Affected:** N-central servers with the Legacy API enabled, including 2026.4 HF2 (2026.4.1.26). Apache Axis 1.x through 1.4. The same Axis flaw has also been exploited in Atlassian Confluence Data Center.
- **Fixed in:** N-central 2026.4 HF3 (build 2026.4.1.39), which removes Legacy API access permanently. Apache Axis 1.x is end of life and will get no fixed release, only a source patch.
- **Also install:** N-central 2026.4.2 (build 2026.4.2.8, generally available 2026-12-18), which replaces every 2026.4 hotfix. See [Able2Shell](#able2shell) for the upgrade path.
- **Status:** exploited, to install cryptocurrency miners on 21 servers, 19 of them already on HF2. Disclosed with a PoC by Sean Bales. Rapid7 links a Metasploit module. In KEV: CVE-2026-90436 was added on 2026-11-18, due 2026-11-21.
- **References:** [N-able remediation update](https://www.n-able.com/blog/n-able-vulnerability-remediation-update) · [HF3 release notes](https://status.n-able.com/2026/11/16/n-central-2026-4-hf3-release-notes/) · [Rapid7](https://www.rapid7.com/blog/post/etr-rapid7-detected-exploitation-of-cve-2026-90436-against-atlassian-confluence-data-center-n-able-n-central-also-exploited/) · [CISA KEV addition](https://www.cisa.gov/news-events/alerts/2026/11/18/cisa-adds-four-known-exploited-vulnerabilities-catalog)

### Fortinet2Shell

A web page that a user visits can send requests to a local FortiClient service and run code on that computer, where the FortiPAM component is installed.

- **CVE:** CVE-2026-121529 (FG-IR-26-194). Found by Kevin Joensen of Baldur Security, who used the name, half in jest, when he announced it. Fortinet's advisory and Baldur's don't use it.
- **Affected:** FortiClient for Windows and FortiClient Windows PAM 7.4.0 to 7.4.7 and 7.2.0 to 7.2.14, and FortiClient for Mac 7.4.0 to 7.4.7. Not affected: FortiClient 8.0, FortiClient for Mac 7.2, FortiClient Free VPN and the Standalone Mobility Agent.
- **Exposure:** the FortiPAM service has to be installed, and the user has to visit a malicious web page.
- **Fixed in:** FortiClient 7.4.8 (2026-07-29) and 7.2.15 (2026-08-10). Both shipped months before the advisory of 2026-11-10.
- **Mitigation:** Fortinet says the FortiPAM service can be uninstalled.
- **Status:** public PoC, unverified. Several GitHub repositories claim one, the first from googlesky on 2026-11-11; no research group has confirmed any, and Baldur Security published no exploit details. Fortinet lists it as not exploited. Not in KEV.
- **Notes:**
  - The detection script doesn't check this entry: the affected clients run on Windows and macOS only.
  - Fortinet publishes 9.1, a score that includes temporal metrics. The base metrics alone give 9.6, the figure NVD shows.
- **References:** [Fortinet FG-IR-26-194](https://fortiguard.fortinet.com/psirt/FG-IR-26-194) · [CVE record](https://www.cve.org/CVERecord?id=CVE-2026-121529) · [Baldur Security](https://baldur.dk/blog/CVE-2026-121529/)

### ICM2SHELL

A crafted sequence of WebSocket messages, sent without a login, corrupts memory in SAP's ICM or Web Dispatcher. It can crash the process, leak its memory or run commands as the SAP system account.

- **CVEs:** CVE-2026-76964 (the ICM of SAP NetWeaver AS ABAP, SAP Note 3778530) and CVE-2026-89126 (SAP Web Dispatcher, SAP Note 3778556). Named by Onapsis Research Labs. nullFaktor calls the same bugs SAPBleed.
- **Affected:**
  - SAP lists kernel 7.53, 7.54, 7.77, 7.93, 9.16, 9.18 and 9.20, and for the Web Dispatcher also SAP HANA 2.00 and XS Advanced.
  - Onapsis: any AS ABAP system on kernel 7.40 or later and any Web Dispatcher. Kernels out of maintenance, such as 7.40, 7.45, 7.49 and 7.89, are affected and may get no fix. Kernel 7.22 and AS Java are not affected.
- **Exposure:** network access to the HTTP or HTTPS port is enough. WebSocket support is on by default.
- **Fixed in:** SAP's security notes of 2026-11-10. Onapsis lists the fixed patch level for each kernel: 7.53 PL 1616, 7.54 PL 710, 7.77 PL 914, 9.16 PL 111, 9.18 PL 37 and 9.20 PL 11. On 7.93 a higher number is not always fixed: only the re-released PL 401 stack kernel and PL 420 or later have the fix, and PL 419 is still affected.
- **Mitigation:** SAP Note 3778788, as Onapsis relays it: set `icm/HTTP/support_websocket_upgrade=FALSE` and restart, which turns off features that need WebSocket.
- **Status:** patched. No public PoC: Onapsis gave SAP a working exploit and withholds the details, and nullFaktor published no PoC code. Onapsis had seen no exploitation. Not in KEV.
- **Notes:**
  - The detection script doesn't check this entry: the fix shows only in the SAP kernel's patch level.
  - Sources disagree on who found it. Onapsis and nullFaktor each say they discovered and reported it; SAP credits both for that patch day without tying names to notes.
- **References:** [SAP patch day, November 2026](https://support.sap.com/en/my-support/knowledge-base/security-notes-news/november-2026.html) · [CVE-2026-76964](https://www.cve.org/CVERecord?id=CVE-2026-76964) · [CVE-2026-89126](https://www.cve.org/CVERecord?id=CVE-2026-89126) · [Onapsis](https://onapsis.com/blog/icm2shell-cve-2026-76964-cve-2026-89126-sap-netweaver-web-dispatcher-threat-advisory/) · [nullFaktor](https://nullfaktor.com/blog/cve-2026-76964-cve-2026-89126-sapbleed?lang=en)

### Able2Shell

A set of flaws in the N-able N-central server that chain into code execution as root.

- **CVEs:** CVE-2026-125883, CVE-2026-125881, CVE-2026-125878, CVE-2026-125879, CVE-2026-125882, CVE-2026-125880, CVE-2026-91000. The researcher, Sean Bales, reported 33 issues on 2026-11-09; these are the seven CVEs that N-able's first fix covered.
- **Affected:** N-central, hosted and on-premises, all versions before 2026.4 HF2 (2026.4.1.26).
- **Fixed in:** N-central 2026.4 HF2 (build 2026.4.1.26, 2026-11-10) for the seven CVEs.
- **Also install:** N-central 2026.4.2 (build 2026.4.2.8, generally available 2026-12-18). N-able says it completes the fixes for the issues disclosed on 2026-11-09.
  - It needs 2026.4 HF5 (build 2026.4.1.57, 2026-12-07) first.
  - Agents and probes need 2026.4.2 too. N-able upgrades hosted servers itself.
  - These releases fixed more N-central CVEs that this tracker doesn't cover: 17 in HF3 (CVE-2026-129271 to CVE-2026-129287), nine in HF5 (CVE-2026-125958 and CVE-2026-148703 to CVE-2026-148710) and CVE-2026-151699 in 2026.4.2. N-able has not mapped them to the researcher's findings. It said on 2026-12-09 that PoCs for the HF5 set are public.
  - HF4 (build 2026.4.1.40) and later also update the bundled Java for [Java2Shell](#java2shell).
- **Status:** public PoC; scanning observed. Sources disagree on exploitation: Safe Security reported no confirmed compromise as of 2026-11-12, while Hive Pro ties CVE-2026-125883 to the miner installs alongside CVE-2026-90436.
- **References:** [N-able remediation update](https://www.n-able.com/blog/n-able-vulnerability-remediation-update) · [N-able on HF5](https://www.n-able.com/blog/continuing-to-strengthen-n-central-hotfix-5-now-available) · [2026.4.2 release notes](https://status.n-able.com/2026/12/14/n-central-2026-4-2-release-notes/) · [Rapid7](https://www.rapid7.com/blog/post/etr-critical-vulnerabilities-in-n-able-n-central-prompt-hosted-shutdown/) · [Tenable FAQ](https://www.tenable.com/blog/able2shell-frequently-asked-questions-for-reported-n-able-n-central-zero-day-vulnerabilities)

### Gitea2Shell

A user who can run a workflow on a Docker-based Gitea runner can pass container options that break out of the job container and run commands as root on the runner host.

- **CVE:** CVE-2026-73802 (GHSA-x4q3-gcj3-m6cf). Reported by sn0x-sharma, who titled the write-up of 2026-11-09 "Gitea2shell". Gitea doesn't use the name. CVE-2026-58053, credited to ashdfrkl, describes what reads as the same flaw; neither record cites the other.
- **Affected:** Gitea Runner, formerly act_runner, before 3.0.0.
- **Exposure:** a Docker-backed runner shared between users or repositories, and an attacker who can submit a workflow through repository access, a fork or a branch push. Privileged mode doesn't have to be on.
- **Fixed in:** Gitea Runner 3.0.0 (2026-07-31).
- **Also install:** the current release, 6.2.1 (2026-12-16). Runner 5.0.0 dropped more container options.
- **Mitigation:** Gitea documents no workaround.
- **Status:** public PoC. One has been public since June 2026, before the fix; the record for CVE-2026-58053 points to it. The finder published another with the write-up. No exploitation reported. Not in KEV.
- **Notes:** severity sources disagree. Gitea rates it Critical (9.9) and CISA 8.8.
- **References:** [Gitea advisory GHSA-x4q3-gcj3-m6cf](https://github.com/go-gitea/gitea/security/advisories/GHSA-x4q3-gcj3-m6cf) · [CVE record](https://www.cve.org/CVERecord?id=CVE-2026-73802) · [Gitea Runner 3.0.0](https://blog.gitea.com/release-of-runner-3.0.0/) · [Finder's write-up](https://sn0xs-organization.gitbook.io/sn0x-order.org/bb-web-hunt/gitea2shell-sandbox-escape-to-host-rce)

### CWP2Shell

A chain of ten bugs in Control Web Panel ends in commands run as root. On builds before 1.12 it needs no login, only a valid hosting account name.

- **CVEs:** CVE-2026-73695 to CVE-2026-73697, CVE-2026-77876 to CVE-2026-77881 and CVE-2026-104080. Found and named by Valentin Lobstein (Chocapikk) of VulnCheck.
- **Affected:** Control Web Panel (CWP) before 1.29. The CVE records count every earlier build, which takes in the older 0.9.8.x numbering; VulnCheck tested build 1.8.
  - Before 1.12: CVE-2026-73696
  - Before 1.16: CVE-2026-73695, CVE-2026-73697, CVE-2026-77876, CVE-2026-77879 and CVE-2026-77880
  - Before 1.29: CVE-2026-77877, CVE-2026-77878, CVE-2026-77881 and CVE-2026-104080
- **Exposure:** the user panel on port 2083. From 1.12 to 1.28 the route to root still works for anyone with a hosting account.
- **Fixed in:** CWP 1.29 (2026-10-31). VulnCheck confirmed all ten fixed in 1.30. The vendor's changelog names no CVE, and there is no vendor advisory.
- **Also install:** CWP 2.0.87 (2026-12-23), which has more security fixes. The vendor is moving all servers to CWP 2.0.
- **Mitigation:** VulnCheck says to keep the user panel (2083) and the admin panel (2031 and 2087) off the public internet, behind an allowlist.
- **Status:** public PoC. VulnCheck's write-up of 2026-11-03 shows working requests, and im0xfay published a repository on 2026-11-12. VulnCheck lists CVE-2026-73695 in its own KEV database, without a date or details. None of the ten is in CISA KEV.
- **Notes:** the highest score of a single CVE record is 8.8. VulnCheck scores the first, pre-login stage 9.8 and the whole chain 10.0.
- **References:** [VulnCheck write-up](https://www.vulncheck.com/blog/control-web-panel-pre-auth-module-dispatch-rce) · [CVE record](https://www.cve.org/CVERecord?id=CVE-2026-73695) · [VulnCheck advisory](https://www.vulncheck.com/advisories/control-web-panel-cwp-path-traversal-via-services-users-index-php) · [CWP changelog](https://control-webpanel.com/changelog)

### SIP2Shell

A SIP text message that FreeSWITCH accepts can run FreeSWITCH API commands, operating system commands included, as the FreeSWITCH service account.

- **CVE:** CVE-2026-116779 (GHSA-mg63-h38w-8p9p). Found by Örn Arnarson and Gunnlaugur. The name comes from a public exploit tool by DeathShotXD (2026-11-14); Sangoma and Italy's national CSIRT have used it since. SignalWire's advisory doesn't.
- **Affected:** FreeSWITCH 1.11.2 and earlier. That includes every 1.10 release; no 1.10 release has the fix. Downstream, Sangoma's NSC session border controllers are affected before 3.0.28-41-GA and, on 4.x, before 4.0.7-78-GA; 2.3.x is end of life.
- **Exposure:** the default configuration. Chat handling is on unless a SIP profile sets `enable-chat=false`. The attacker needs FreeSWITCH to accept one MESSAGE: any account on the profile will do, and none is needed where the stock `default` user, which has no password, is still there. The inbound ACL doesn't cover MESSAGE.
- **Fixed in:** FreeSWITCH 1.11.3 (2026-08-28), two months before the advisory of 2026-10-28. Sangoma NSC 3.0.28-41-GA and 4.0.7-78-GA (2026-11-26).
- **Also install:** FreeSWITCH 1.11.5 (2026-12-08), which SignalWire calls an important release with critical security fixes. No advisory for those is out yet.
- **Mitigation:** SignalWire says to set `enable-chat=false` on every profile that doesn't need inbound SIP chat. `auth-messages` alone is not enough.
- **Status:** exploited. SignalWire reports exploitation in the wild, and exploit code is public, the earliest from majidrahimi5020-lgtm (2026-11-01). In KEV: added 2026-11-09, due 2026-11-12.
- **Notes:** Sangoma's mitigation page names 3.0.28-40-GA as the fixed build; its changelog and Italy's CSIRT say 3.0.28-41-GA.
- **References:** [SignalWire advisory GHSA-mg63-h38w-8p9p](https://github.com/signalwire/freeswitch/security/advisories/GHSA-mg63-h38w-8p9p) · [CVE record](https://www.cve.org/CVERecord?id=CVE-2026-116779) · [FreeSWITCH 1.11.3](https://github.com/signalwire/freeswitch/releases/tag/v1.11.3) · [CSIRT Italia](https://www.acn.gov.it/portale/w/sangoma-aggiornamenti-di-sicurezza-per-nsc-session-border-controller) · [Sangoma](https://sangomakb.atlassian.net/wiki/spaces/SBC/pages/2209480882)

### Node2Shell

Decompressing crafted Brotli data writes outside a buffer, in the Brotli library that Node.js and many other runtimes bundle.

- **CVE:** CVE-2026-111497 (GHSA-9v8h-qqgm-4m35). Also called HTTP2Shell and Brotli2Shell.
- **Affected:** Google Brotli 1.0.3–1.2.0 and everything that bundles it, including Node.js 22.x, 24.x and 26.x, Python's Brotli and brotlicffi packages, Bun, .NET 8/9/10 (with Brotli decompression), Envoy and Istio (with Brotli decompression enabled), and Java brotli4j.
- **Fixed in:**
  - Brotli 1.0.10, 1.1.1, 1.2.1
  - Node.js 22.23.4, 24.22.1, 26.12.1
  - Bun 1.4.4 (affected: 1.0.21 to 1.4.3)
  - Python Brotli 1.2.1, brotlicffi 1.2.1.0
  - .NET 8.0.33, 9.0.22, 10.0.14
  - Istio 1.31.2, 1.30.6
  - Envoy 1.36.12, 1.37.8, 1.38.6, 1.39.3 (GHSA-3wvj-j6qm-62mr, which names the Brotli decompressor but carries no CVE ID)
  - PHP Windows builds 8.5.12-1, 8.4.27-1, 8.3.36-1, 8.2.35-1 (cURL extension)
- **Distro packages:** Debian (bookworm 1.0.9-2+deb12u1, trixie 1.1.0-2+deb13u1), Ubuntu and RHEL 8, 9 and 10 patched their Brotli packages in late October. These backports keep the old upstream version number, and distro Node.js builds use the system library.
- **Status:** exploited. CISA lists it, and a public RCE exploit by dimasma0305 is circulating. Sources disagree on how far attacks got: honeypot operators logged attempts, but Safe Security reported no confirmed successful exploitation. In KEV: added 2026-10-27, due 2026-11-10.
- **References:** [Imperva](https://www.imperva.com/blog/node2shell-from-brotli-data-to-remote-code-execution/) · [Bun advisory](https://github.com/oven-sh/bun/security/advisories/GHSA-663w-cv8g-jj2p) · [Datadog Security Labs](https://securitylabs.datadoghq.com/articles/node2shell-cve-2026-111497-nodejs-brotli-decoder/) · [SecurityWeek](https://www.securityweek.com/cisa-warns-of-node2shell-exploitation-as-honeypots-log-attack-attempts/)

### PHP2Shell

Two memory-corruption bugs in PHP's request handling can give code execution on a PHP site, without an account.

- **CVEs:** CVE-2026-109618, CVE-2026-109619.
- **Affected:** every PHP installation that serves web requests: Apache mod_php, PHP-FPM, php-cgi, FrankenPHP and LiteSpeed. PHP 8.6 is outside the affected ranges.
- **Fixed in:** PHP 8.5.12, 8.4.27, 8.3.36 and 8.2.35 (2026-10-21). End-of-life 8.1, 8.0 and 7.4 received source backports only.
- **Also install:** PHP 8.5.14, 8.4.29, 8.3.38 or 8.2.37 (2026-12-17). They fix [Escape2Shell](#escape2shell) and 14 more CVEs that this tracker doesn't cover; PHP rates five of the 15 Critical. The 2026-11-19 releases before them (8.5.13, 8.4.28, 8.3.37, 8.2.36) fixed up to 18 CVEs, 12 on the 8.2 branch; PHP rates seven of those Critical, CVE-2026-115560 and CVE-2026-126714 among them.
- **Status:** exploited, with attacks starting before the fix shipped. Public PoCs exist. In KEV: both CVEs were added on 2026-10-26, due 2026-10-29.
- **References:** [CISA KEV bulletin](https://content.govdelivery.com/accounts/USDHSCISA/bulletins/4309083) · [NCSC-NL php2shell](https://github.com/NCSC-NL/php2shell) · [Tenable FAQ](https://www.tenable.com/blog/php2shell-cve-2026-109618-cve-2026-109619-frequently-asked-questions-about-critical-php-remote) · [PHP 8 ChangeLog](https://www.php.net/ChangeLog-8.php)

### Plex2Shell

A chain of four bugs takes an unauthenticated request to code execution on a Plex Media Server.

- **CVEs:** CVE-2026-96652, CVE-2026-96654, CVE-2026-96655, CVE-2026-96656.
- **Affected:** Plex Media Server before 1.43.3.10861 on all platforms, including the QNAP app.
- **Fixed in:** Plex Media Server 1.43.3.10861 (released to everyone 2026-08-04; Plex's security advisory followed on 2026-09-01). Plex Desktop should be on 1.115.0 or later.
- **Also install:** Plex Media Server 1.43.6.11212 (2026-12-01), which carries two more security fixes that Plex hasn't mapped to a CVE.
- **Status:** exploited. Plex reported widespread exploitation, mostly to install miners and proxy software. The chain was published by code-zm. In KEV: all four CVEs were added on 2026-10-20.
- **References:** [Plex release notes](https://forums.plex.tv/t/plex-media-server/30447/712) · [Plex security advisory](https://forums.plex.tv/t/942319) · [QNAP notice](https://www.qnap.com/en/security-news/2026/qnap-security-notice-plex-media-server-vulnerabilities-plex2shell-update-to-1-43-3-10861-or-later-immediately)

### Comment2Shell

A comment on a WordPress site runs script in an administrator's browser, which leads to code execution on the server.

- **CVE:** CVE-2026-93485. Reported by Rafie Muhammad.
- **Affected:** WordPress core 4.7 through 7.1.0.
- **Exposure:** a logged-in administrator has to view the page with the comment, on a site running a block theme or a classic theme that renders blocks. WordPress adds that the comment is subject to approval.
- **Fixed in:** WordPress 7.1.1, 7.0.5 and 6.9.8, with branch releases back to 4.7.36 (2026-09-17).
- **Also install:** WordPress 7.1.5, 7.0.9, 6.9.12 or 6.8.13, with branch releases back to 4.7.40 (2026-11-18). They fix another comment bug from the same reporter; the release post gives no CVE for it.
- **Status:** public PoC, published by DeathShotXD; the researcher's write-up has a PoC section of its own. Wiz says one public repository it assessed held no real exploit code. No exploitation reported.
- **Notes:** the researcher has since renamed the write-up to Comment2XSS at the request of a WordPress maintainer.
- **References:** [WordPress 7.1.1 release](https://wordpress.org/news/2026/09/wordpress-7-1-1-maintenance-and-security-release/) · [CVE record](https://www.cve.org/CVERecord?id=CVE-2026-93485) · [Researcher write-up](https://idnsec.com/research/comment2xss-zero-click-pre-auth-xss-to-rce-in-wordpress-core/)

### Click2Shell

A crafted link makes WordPress install and preview a vulnerable theme in an administrator's session, and the theme gives code execution.

- **CVE:** none. The WordPress advisory is GHSA-5qf7-2r5p-ppj8. Found by Paulos Yibelo and pwn.ai, who named it.
- **Affected:** WordPress core 4.8 through 7.1.0, according to the WordPress advisory; pwn.ai expects every version before 7.1.1 to be affected.
- **Exposure:** a logged-in administrator has to open the link. Code execution also needs a theme from the WordPress.org catalog with a flaw of its own: pwn.ai names Mobile Repair Zone 2.5.4 and says more than 40 other themes qualify, without naming them.
- **Fixed in:** WordPress 7.1.1, 7.0.5 and 6.9.8, with branch releases back to 4.8.31 (2026-09-17, the same releases that fix [Comment2Shell](#comment2shell)). They fix the WordPress half only. No fixed version is confirmed for the theme.
- **Status:** public PoC, published by pwn.ai with its write-up. No exploitation reported.
- **Notes:** severity sources disagree. WordPress rates its half Moderate (5.3) and Patchstack 4.3, while pwn.ai rates the full chain 9.3.
- **References:** [WordPress 7.1.1 release](https://wordpress.org/news/2026/09/wordpress-7-1-1-maintenance-and-security-release/) · [GHSA-5qf7-2r5p-ppj8](https://github.com/WordPress/wordpress-develop/security/advisories/GHSA-5qf7-2r5p-ppj8) · [Patchstack](https://patchstack.com/articles/click2shell-the-rce-wordpress-7-1-1-just-patched/)

### XSS2Shell

A cross-site scripting bug on the WordPress login screen leads to code execution once an administrator visits an attacker's page.

- **CVE:** CVE-2026-64638 (GHSA-52p2-r8wf-jcrf). Found and named by pwn.ai.
- **Affected:** WordPress core 4.7 through 7.0.2, and 7.1 pre-releases before RC2. The advisory text says every version is affected; 4.6 and earlier get no security updates.
- **Exposure:** the cross-site scripting needs no account. Reaching code execution needs a logged-in administrator to visit an attacker's page.
- **Fixed in:** WordPress 7.0.3, 6.9.6 and 6.8.7, with branch releases back to 4.7.34 (2026-08-06).
- **Status:** public PoC, published by pwn.ai with its write-up. Imperva reports automated activity against more than 11,000 sites and doesn't say whether any attempt succeeded; neither WordPress nor CISA reports exploitation.
- **Notes:** the CVE record's version data contradicts its own description by marking versions below 7.0.3 as unaffected; the GHSA has the right ranges.
- **References:** [WordPress 7.0.3 release](https://wordpress.org/news/2026/08/wordpress-7-0-3-release/) · [GHSA-52p2-r8wf-jcrf](https://github.com/WordPress/wordpress-develop/security/advisories/GHSA-52p2-r8wf-jcrf) · [CVE record](https://www.cve.org/CVERecord?id=CVE-2026-64638) · [Imperva](https://www.imperva.com/blog/imperva-customers-protected-against-xss2shell-cve-2026-64638-in-wordpress-core/)

### KindaRails2Shell

A crafted image upload to a Rails app reads files from the server, secrets included, which can lead to code execution.

- **CVE:** CVE-2026-66066 (GHSA-xr9x-r78c-5hrm). Named by Ethiack.
- **Affected:** Active Storage before 7.2.3.2, 8.0.x before 8.0.5.1 and 8.1.x before 8.1.3.1.
- **Exposure:** the app uses the Vips variant processor (the default since Rails 7.0) and accepts uploads from untrusted users.
- **Fixed in:** Rails 7.2.3.2, 8.0.5.1 and 8.1.3.1 (2026-07-29). Also update libvips to 8.13 or later, and rotate secrets on any app that was exposed.
- **Status:** public PoC; several exist. Exploitation has been reported by a hosting provider (mass attacks in early August) and by VulnCheck (late August, relayed by SecurityWeek), but not by the Rails team or CISA, so it is not in KEV and stays at Public PoC here.
- **References:** [Rails advisory](https://github.com/rails/rails/security/advisories/GHSA-xr9x-r78c-5hrm) · [Rails forensic guidance](https://discuss.rubyonrails.org/t/cve-2026-66066-attack-details-and-tools-to-perform-a-forensic-investigation/91441) · [Rapid7 analysis](https://www.rapid7.com/blog/post/ra-kindarails2shell-technical-analysis-cve-2026-66066/) · [SecurityWeek](https://www.securityweek.com/critical-ruby-on-rails-vulnerability-in-attackers-crosshairs/)

### WP2Shell

Two WordPress core bugs chain into code execution without an account.

- **CVEs:** CVE-2026-63030, CVE-2026-60137. Discovered by Adam Kues (Searchlight Cyber).
- **Affected:** the full chain affects WordPress 6.9.0–6.9.4 and 7.0.0–7.0.1. WordPress 6.8.0–6.8.5 has the SQL injection (CVE-2026-60137) only.
- **Fixed in:** WordPress 6.8.6, 6.9.5 and 7.0.2 (2026-07-17), and 7.1 beta 2.
- **Status:** exploited; CrowdSec observed more than 62,000 attacking IP addresses. In KEV: both CVEs were added on 2026-07-21.
- **References:** [Searchlight Cyber](https://www.slcyber.io/research/wp2shell-pre-authentication-rce-in-wordpress-core) · [Wordfence](https://www.wordfence.com/blog/2026/07/wp2shell-wordpress-exploit-technical-analysis-and-real-attack-data/) · [CrowdSec](https://www.crowdsec.net/vulntracking-report/cve-2026-63030-wordpress-wp2shell-active-exploitation)

### Mail2Shell

An email with a specially named attachment, sent to a mailbox that FreeScout reads, can plant a file that makes an Apache server run the attacker's code, with no login and no click. It needs Apache to run with `AllowOverride All`.

- **CVE:** CVE-2026-28289 (GHSA-5gpc-65p8-ffwp). Found and named by Moshe Siman Tov Bustan and Nir Zadok of OX Security. It bypasses the fix for CVE-2026-27636.
- **Affected:** FreeScout before 1.8.207.
- **Exposure:** Apache with `AllowOverride All`, the setting FreeScout's own install guide uses. Then either a mailbox that FreeScout fetches, where the attacker needs no account, or a logged-in user who can upload attachments.
- **Fixed in:** FreeScout 1.8.207 (2026-02-27).
- **Also install:** FreeScout 1.8.256 (2026-12-19), the current release. Releases after 1.8.207 fixed more serious bugs that this tracker doesn't cover, CVE-2026-53595 and CVE-2026-53593 in 1.8.224 among them.
- **Mitigation:** OX Security says to turn off `AllowOverride All` on the FreeScout server, even on a patched version.
- **Status:** public PoC. FreeScout's advisory carries the reporters' steps to reproduce it, and ashrafzaryouh published a repository on 2026-03-05. No exploitation reported. Not in KEV.
- **Notes:** severity sources disagree. The GitHub CNA scores it 10.0 and NVD 8.1.
- **References:** [FreeScout advisory GHSA-5gpc-65p8-ffwp](https://github.com/freescout-help-desk/freescout/security/advisories/GHSA-5gpc-65p8-ffwp) · [CVE record](https://www.cve.org/CVERecord?id=CVE-2026-28289) · [OX Security](https://www.ox.security/blog/freescout-rce-cve-2026-28289/)

---

## Detection script

[`something2shell_check.py`](something2shell_check.py) checks the host it runs on for every entry in the tracker except three: IIS2Shell and Fortinet2Shell, which affect Windows (and, for FortiClient, macOS) only, and ICM2SHELL, where the fix shows only in the SAP kernel's patch level. It finds components in their usual install locations, in what running processes are executing, and inside running containers. It then reads their versions and compares them with the fixed versions listed above.

**Requirements:** Linux and Python 3.6 or later. It uses only the standard library, so there is nothing to install.

### Run it

Download the script, then run it on the host you want to check:

```bash
python3 something2shell_check.py             # as a regular user: your own files and processes only
sudo python3 something2shell_check.py        # full scan: every user's installs, all processes, containers
python3 something2shell_check.py --json      # machine-readable report instead of text
python3 something2shell_check.py --no-color  # plain output, for logs
python3 something2shell_check.py --version   # script version and tracker date
```

Color is also turned off when output isn't a terminal, or when `NO_COLOR` is set. Run it only on systems you own or are authorized to assess.

### Read the result

The script prints a line for everything it finds, then a result block that opens with one of three lines:

| Result line | Meaning | Exit code |
|---|---|---|
| **NOT VULNERABLE** | No tracked vulnerability was found on this host. | `0` |
| **VULNERABLE** | A numbered list of affected items follows. Each one shows the tracker entry and CVE, the component, its version and location, whether it is in use, and the fixed version to install. | `1` |
| **No confirmed vulnerable item, but the result is incomplete** | Nothing was confirmed, but some items need a manual check or a check failed. | `0`, or `2` if a check failed |

Items the script found but can't judge are listed under **Needs a manual check**, each with a reason. Exit code `130` means the scan was interrupted with Ctrl+C.

<details>
<summary>Sample output</summary>

```text
$ sudo python3 something2shell_check.py
something2shell detector 0.5.0  (tracker data 2026-12-24)
Scanning this host for 25 tracked *2Shell vulnerabilities...

[2/21] nginx / OpenResty  (NGINX2Shell)
    - nginx 1.30.9 at /usr/sbin/nginx -> not vulnerable  [NGINX2Shell]  (running)
...
[6/21] PHP  (PHP2Shell, Escape2Shell)
    - PHP 8.5.13 at /usr/local/bin/php -> not vulnerable  [PHP2Shell]
    - PHP 8.5.13 at /usr/local/bin/php -> VULNERABLE  [Escape2Shell]
...
[13/21] Ghostscript  (Upload2Shell)
    - Ghostscript 10.06 at /usr/lib/x86_64-linux-gnu/libgs.so.10.06 -> not vulnerable  [Upload2Shell]
      The upstream version is in the affected range, but the OS package
      libgs10:amd64 10.06.0~dfsg-3ubuntu1.2 lists the fix in its changelog
      (".putgstringcopy", distro backport).
...
================================================================
 RESULT
================================================================
[!] VULNERABLE: 1 item(s) found on this host

  1. Escape2Shell (CVE-2026-128988)
     PHP 8.5.13 at /usr/local/bin/php
     Fixed in PHP 8.5.14. Exposure needs an app that passes untrusted data
     through escapeshellcmd(), escapeshellarg() or the fifth argument of
     mail(), and a legacy multibyte charset (GBK, GB18030, Big5, Shift_JIS)
     in PHP's locale or the shell's. Until you update, keep both on a C or
     UTF-8 locale.
```

</details>

### What it checks

It runs 21 checks in order.

| # | Check | Tracker entries | Where it looks |
|---|---|---|---|
| 1 | Ruby interpreters | Ruby2Shell | `ruby` on PATH and in `/usr/bin` and `/usr/local/bin`, embedded Ruby under `/opt/*/embedded` (GitLab), rbenv and RVM installs |
| 2 | nginx / OpenResty | NGINX2Shell | `nginx` and `openresty` binaries, plus the nginx configuration and the files it includes |
| 3 | Java runtimes | Java2Shell | `java` on PATH, `$JAVA_HOME`, `/usr/lib/jvm`, `/usr/java`, JDKs under `/opt`, and JVMs loaded inside other programs (`libjvm.so`); `/proc/cpuinfo` for AVX-512 VBMI |
| 4 | N-central console | 4EverAble2Shell, Able2Shell | One GET request to `https://127.0.0.1/login` to read the console version |
| 5 | Brotli users | Node2Shell | The system Brotli library (`libbrotlidec`), Node.js (nvm and Volta too), Bun, .NET runtimes, and the Python `Brotli` and `brotlicffi` packages, virtualenvs included |
| 6 | PHP | PHP2Shell, Escape2Shell | `php`, `php-fpm`, `php-cgi` and `lsphp` binaries, including Remi, Plesk, cPanel and LiteSpeed builds, and PHP built into Apache (`libphp*.so`) |
| 7 | Plex Media Server | Plex2Shell | The `plexmediaserver` dpkg or rpm package, otherwise one GET request to `http://127.0.0.1:32400/identity` |
| 8 | WordPress | Comment2Shell, Click2Shell, Upload2Shell, XSS2Shell, WP2Shell | `wp-includes/version.php` in the web folders |
| 9 | Rails Active Storage | KindaRails2Shell | `Gemfile.lock` files in the web folders, plus `gem list activestorage` |
| 10 | vBulletin | vBulletin2Shell | `core/includes/class_core.php` (vBulletin 5 layout) or `includes/class_core.php` (older releases) in the web folders |
| 11 | CODESYS Control runtime | PLC2Shell | The `codesyscontrol` and `codesysedge` dpkg or rpm packages, and running processes with those names |
| 12 | Linux kernel | USB2Shell | The running kernel's version, its package changelog, its USB storage drivers and the USB authorization default |
| 13 | Ghostscript | Upload2Shell | The Ghostscript library (`libgs.so`) in the usual library paths, otherwise `gs --version` |
| 14 | Cacti | 4HTTP2Shell | `include/cacti_version` in the web folders, and the code that Cacti's fix adds |
| 15 | Oracle Database | Oracle24Shell | Oracle homes listed in `/etc/oratab` or `$ORACLE_HOME`, under `/opt/oracle/product` and `/u01/app/oracle/product`, or used by a running database or listener |
| 16 | FreeSWITCH | SIP2Shell | `freeswitch` on PATH and in `/usr/local/freeswitch/bin`; the version from `freeswitch -version`, or from the `libfreeswitch` library where nothing is run |
| 17 | FreeScout | Mail2Shell | `config/app.php` of a FreeScout install in the web folders |
| 18 | Composer | Composer2Shell | `composer` and `composer.phar` on PATH, in `/usr/local/bin` and in each user's `~/.local/bin` and `~/bin`; the version is read from the file, or from the library file that Debian's package installs |
| 19 | Control Web Panel | CWP2Shell | The panel's `version.php` under `/usr/local/cwpsrv/htdocs` |
| 20 | Gitea Runner | Gitea2Shell | `gitea-runner` and `act_runner` on PATH and in `/usr/local/bin`; the build information inside the binary |
| 21 | Processes still running replaced files | All runtime entries | Running processes whose program or tracked library was replaced on disk after they started |

The **web folders** are `/var/www`, `/srv`, `/usr/share/nginx`, `/usr/share/wordpress`, `/usr/share/cacti`, `/opt`, `/home` and `/app`, searched up to 5 folders deep.

Three things apply across the checks:

- **Running processes.** Checks 1, 2, 3, 5, 6, 15, 16 and 20 also pick up any matching program that a running process is executing, wherever it is installed. That catches runtimes bundled inside applications, such as the JDK that ships with Elasticsearch. Findings that are in use are marked `(running)`.
- **Running containers.** The script reads the filesystem of every running container and looks for the same components there. The kernel, N-central, Plex and CODESYS package checks look at the host only. Files inside a container are never run: the version is read from the file itself. Containers that give identical findings are reported once, with the others listed under "also in".
- **Every user, when run as root.** Per-user installs (rbenv, RVM, nvm, Volta, Bun, `pip --user`, and virtualenvs kept by pipenv, Poetry, pyenv, pipx and conda) are searched in every home directory.

### What it does and doesn't do

- **It's read-only.** It runs version commands on the host and reads files. It sends no exploit payloads and changes nothing.
- **It doesn't run other users' files as root.** Under `sudo`, a program runs as root only if it and every folder above it belong to root and nobody else can write to them. Otherwise it runs as the owner of that file or folder, or as `nobody` when there is no single owner. Files inside containers are never run at all.
- **Its only network traffic is loopback.** It makes at most two GET requests, both to `127.0.0.1` (the N-central and Plex checks). It ignores proxy settings and doesn't follow a redirect that leaves the loopback address.
- **It reads distro backports from the package changelog.** Debian, Ubuntu and RHEL often patch a bug without changing the upstream version number. When a flagged file comes from a dpkg or rpm package, the script looks for the CVEs in that package's changelog. If all are named, the item is reported as not vulnerable; if only some are, it needs a manual check; if none are, it stays vulnerable. A fix that the changelog doesn't name can't be seen, and this check isn't done inside containers.
- **Updated on disk isn't the same as running.** After an update, a process keeps the old code in memory until it restarts. Check 21 lists those processes.
- **Some places are out of reach.** It doesn't inspect stopped containers or container images, self-contained .NET apps, copies of Brotli or Ghostscript compiled into other programs, firmware that embeds the CODESYS runtime, or appliances built on FreeSWITCH.

<details>
<summary>How each entry is judged, and what needs a manual check</summary>

| Entry | How the script judges it |
|---|---|
| Escape2Shell, PHP2Shell | By the PHP version. Manual check: pre-release builds, such as a release candidate of a fixed version. For Escape2Shell the script can't see which locale an application sets, or whether it passes untrusted data to the escaping functions. |
| Oracle24Shell | By the release that the home's own `oraversion` tool prints, which exists from 18c on. Manual check: every 21.x, because its fix is a patch with no release number; older releases that Oracle's advisory doesn't list; homes without `oraversion`; and homes inside containers, where nothing is run. This check was tested with stand-in files, not on a real Oracle installation. |
| PLC2Shell | A Linux-based CODESYS runtime installed from a package is vulnerable below 4.24.0.0. Manual check: a runtime seen only as a running process. Runtimes inside a device maker's firmware are out of reach. |
| vBulletin2Shell | Anything older than 6.2.2 is vulnerable. Manual check: 6.2.2 to 6.2.4, because the fix is a patch level that keeps the base version, and pre-release builds. vBulletin is closed source: the version file was confirmed on vBulletin 5 copies only, so check a 6.x forum by hand if the script doesn't list it. |
| USB2Shell | By the running kernel, which is not always the newest one installed, so reboot after an update. Red Hat kernels are compared by build number, and other distro kernels through their package changelog. Debian and Ubuntu list the fix by its patch title, without the CVE ID, so the script looks for that text too. An affected kernel with no USB storage driver, or with new USB devices unauthorized by default, is reported as not vulnerable, with a note to update anyway. Manual check: Linux 7.3 release candidates. The script can't tell who can reach a USB port. |
| 4HTTP2Shell | A patched Cacti 1.2.31 keeps its version number, so the script looks for the code that the fix adds. Manual check: development builds. It can't read the guest account setting, which is stored in the database. |
| Upload2Shell | By the Ghostscript version. Debian and Ubuntu list the fix by the procedure it patches, without the CVE ID, so the script looks for that text too. It can't tell whether anything on the host passes untrusted files to Ghostscript. The WordPress half is checked with the other WordPress entries. |
| NGINX2Shell | The script reads the nginx configuration and says which of the five CVEs it exposes. An affected version with none of the triggering features switched on (HTTP/2, HTTP/3 with an upstream, a resolver with a variable `proxy_pass` target, the mail proxy with `auth_http`) is reported as not vulnerable, with a note to update anyway. If any part of the configuration can't be read, every CVE is assumed reachable. Manual check: NGINX Plus and OpenResty. |
| Java2Shell | An affected Java version on a CPU without AVX-512 VBMI is reported as not vulnerable, with a note to update anyway. |
| 4EverAble2Shell | The script can't tell whether the N-central Legacy API is turned on, so it flags any build before HF3 (2026.4.1.39). A patched server may also keep showing an old version number, so confirm against N-able's guidance. |
| Able2Shell | By the seven tracked CVEs, fixed in build 2026.4.1.26. A build below 2026.4.2.8 gets a note to finish the update. |
| Node2Shell | Many distro Node.js packages, Debian's and Ubuntu's among them, load the system Brotli library instead of bundling their own copy. The script detects this for each Node.js binary and reports it by that library's status. Manual check: pre-release .NET builds and .NET releases older than 6. |
| Composer2Shell | By the version constant inside the Composer file, which is read and never run. Manual check: releases older than the advisory's range, because a distro package with the 2024 fix backported is affected too, and development builds. Copies of `composer.phar` kept inside project folders aren't searched. |
| Gitea2Shell | By the build information that Go writes into the runner binary. Releases from 2.0.0 on carry no release number there, so the script compares the commit time with that of 3.0.0 and shows the build date. Manual check: a binary without build information. The script can't tell whether the runner uses Docker or who may submit workflows. |
| CWP2Shell | By the version in the panel's `version.php`. |
| SIP2Shell | By the FreeSWITCH version. The script doesn't read SIP profiles, so it can't see `enable-chat=false`, which closes the path on an affected version, or `enable-chat-api-proto`, which reopens it on a fixed one. The version string in the library was confirmed from FreeSWITCH's source, not on a real install. |
| Mail2Shell | By the version in FreeScout's `config/app.php`. The script can't see whether Apache runs with `AllowOverride All`. |
| WordPress entries | By the version in `wp-includes/version.php`. Manual check: pre-release builds. |
| KindaRails2Shell | By the `activestorage` version in `Gemfile.lock`. Manual check: Rails 5.x and 6.x apps, which are affected only if they were set up to use libvips. |
| Any entry | Manual check: a process that needs a restart, and a file in a container whose version can't be read without running it. |

</details>

### JSON output

`--json` prints one JSON document instead of the text report. The exit code is the same in both modes, so the script is easy to schedule from cron or a CI job:

```bash
python3 something2shell_check.py --json > /var/log/something2shell.json
case $? in
  1) echo "something2shell: vulnerable item found" ;;
  2) echo "something2shell: scan incomplete, a check failed" ;;
esac
```

To list the vulnerable items with `jq`:

```bash
sudo python3 something2shell_check.py --json \
  | jq -r '.findings[] | select(.verdict == "vulnerable") | [.entry, .component, .version, .location] | @tsv'
```

<details>
<summary>JSON fields</summary>

| Field | Contents |
|---|---|
| `result` | `vulnerable`, `incomplete` or `not_vulnerable` |
| `exit_code`, `counts` | The exit code, and the number of findings per verdict |
| `host` | Hostname, platform, whether the scan ran as root, and whether the CPU has AVX-512 VBMI |
| `containers` | The containers that were scanned |
| `failed_checks`, `notes`, `limits` | Checks that crashed, limits of this particular scan, and the general limits of the script |
| `findings` | One object per finding |

Each finding has `entry`, `cves`, `component`, `version`, `verdict` (`vulnerable`, `not_vulnerable` or `manual_check`), `location`, `path`, `container`, `also_in`, `running`, `pids` and `detail`. nginx findings also carry `config`: the files that were read, the features that are switched on, and the CVEs the configuration exposes.

</details>

---

## Contributing

Corrections and new entries are welcome through pull requests. Please:

- **Cite primary sources.** Use the vendor advisory for fixed versions, the CVE record for IDs, and the CISA KEV catalog for exploitation status.
- **Leave conflicts visible.** When sources disagree (on KEV status, CVE mapping or exploitation), note the disagreement instead of picking one.
- **Keep exploit material out.** Don't add exploit code, exploitation steps or links to exploit repositories. Naming who published a PoC is fine.
