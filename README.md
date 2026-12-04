# Something2shell

A defensive tracker for the 2026 wave of "\*2Shell" vulnerabilities: code execution bugs and exploit chains with a "&lt;something&gt;2Shell" nickname, most of them remote and critical. The repo also hosts [`something2shell_check.py`](something2shell_check.py), a detection script that checks whether a Linux host runs an affected version. See [Detection script](#detection-script) to run it.

**Last updated:** 2026-12-04
**Maintainer:** 4rthur

> **Defensive use only.** This repo contains no exploit code and no exploitation steps, and it does not link to exploit repositories. Where a public proof of concept (PoC) exists, the tracker says so and names who published it. References point to vendor advisories, CVE records, CISA and research write-ups.

---

## Tracker

Newest first. Status and KEV columns reflect the date above.

| Name | CVE(s) | Product | Disclosed | Status | CISA KEV added |
|---|---|---|---|---|---|
| [PLC2Shell](#plc2shell) | CVE-2026-127148 and 10 related CVEs | CODESYS Control runtime | 2026-12-02 | Partly patched | — |
| [vBulletin2Shell](#vbulletin2shell) | CVE-2026-137330 | vBulletin | 2026-12-01 | Public PoC | — |
| [USB2Shell](#usb2shell) | CVE-2026-98232 | Linux kernel | 2026-11-30 | Patched | — |
| [4HTTP2Shell](#4http2shell) | No CVE (GHSA-5x85-g4vc-gq53) | Cacti | 2026-11-26 | Public PoC (no fixed release) | — |
| [Upload2Shell](#upload2shell) | CVE-2026-125396, CVE-2026-65640 | Ghostscript; WordPress core | 2026-11-21 | Public PoC | — |
| [Ruby2Shell](#ruby2shell) | CVE-2026-132825 | Ruby | 2026-11-18 | Public PoC | — |
| [NGINX2Shell](#nginx2shell) | CVE-2026-123007, CVE-2026-123633, CVE-2026-123634, CVE-2026-121810, CVE-2026-113425 | nginx / NGINX Plus | 2026-11-18 | Public PoC | — |
| [Java2Shell](#java2shell) | CVE-2026-114938 | OpenJDK and Java distributions | 2026-11-17 | Public PoC | — |
| [4EverAble2Shell](#4everable2shell) | CVE-2026-90436 (first stage only) | N-able N-central / Apache Axis 1.x | 2026-11-12 | **Exploited** | 2026-11-18 |
| [Able2Shell](#able2shell) | CVE-2026-125878 to CVE-2026-125883, CVE-2026-91000 | N-able N-central | 2026-11-09 | Public PoC | — |
| [Node2Shell](#node2shell) | CVE-2026-111497 | Google Brotli (Node.js, Python, Bun, .NET, Envoy, Istio) | 2026-10-21 | **Exploited** | 2026-10-27 |
| [PHP2Shell](#php2shell) | CVE-2026-109618, CVE-2026-109619 | PHP | 2026-10-20 | **Exploited** | 2026-10-26 |
| [Plex2Shell](#plex2shell) | CVE-2026-96652, CVE-2026-96654, CVE-2026-96655, CVE-2026-96656 | Plex Media Server | 2026-10-16 | **Exploited** | 2026-10-20 |
| [Comment2Shell](#comment2shell) | CVE-2026-93485 | WordPress core | 2026-09-21 | Public PoC | — |
| [Click2Shell](#click2shell) | No CVE (GHSA-5qf7-2r5p-ppj8) | WordPress core, with a third-party theme | 2026-09-18 | Public PoC | — |
| [XSS2Shell](#xss2shell) | CVE-2026-64638 | WordPress core | 2026-08-06 | Public PoC | — |
| [KindaRails2Shell](#kindarails2shell) | CVE-2026-66066 | Ruby on Rails (Active Storage) | 2026-07-29 | Public PoC | — |
| [WP2Shell](#wp2shell) | CVE-2026-63030, CVE-2026-60137 | WordPress core | 2026-07-17 | **Exploited** | 2026-07-21 |

### Status legend

- **Exploited**: exploitation in the wild has been reported by CISA (KEV) or by the vendor.
- **Public PoC**: a working proof of concept is public; no confirmed exploitation in the wild.
- **Patched**: a fix is available; no public PoC and no known exploitation.
- **Partly patched**: a fix is out for some of the affected products only; the entry says which.

A dash in the KEV column means the CVE is not in the [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog). Where sources disagree on status, the entry below says so.

---

## Entries

### PLC2Shell

- **CVEs:** CVE-2026-127148 is the headline bug, reported independently by Luca Borzacchiello (Nozomi Networks) and Felix Eberstaller (Limes Security). Limes Security uses the name for its whole CODESYS research project, 11 CVEs so far: CVE-2026-127146 to CVE-2026-127150 in the runtime, CVE-2026-127167 and CVE-2026-127168 in the Linux and QNX runtimes, and CVE-2026-121016 to CVE-2026-121019 in CODESYS Visualization on the engineering workstation.
- **Affected:** CVE-2026-127148 affects 26 CODESYS products. Windows-based and toolkit products (Control RTE, Control Win, Runtime Toolkit, Gateway, HMI and others) before 3.5.22.50. Linux-based products (Control for Linux SL, Linux ARM SL, Raspberry Pi SL, PFC100 and PFC200 SL, PLCnext SL, Virtual Control SL, Edge Gateway for Linux and others) before 4.24.0.0. Device makers also build the runtime into their own firmware; check each maker's advisory.
- **Fixed in:** 3.5.22.50 for the Windows-based and toolkit products (advisory of 2026-11-30). The Linux-based products have no fix yet: 4.24.0.0 is planned for December 2026, and no release was found as of 2026-12-04. CODESYS Visualization 4.11.0.0 fixes the four workstation CVEs.
- **Mitigation:** restrict network access to the CODESYS online services with firewalls and network segmentation, and keep controllers off untrusted networks. CODESYS documents no setting that closes CVE-2026-127148.
- **Status notes:** CVE-2026-127148 needs no account. No exploitation reported. No public PoC: Limes Security says it has a working exploit and is withholding it under an agreement with CODESYS. CERT@VDE published the advisory on 2026-11-30; the name and the Limes Security write-up followed on 2026-12-02.
- **References:** [CERT@VDE VDE-2026-169](https://certvde.com/en/advisories/VDE-2026-169/) · [VDE-2026-170](https://certvde.com/en/advisories/VDE-2026-170/) · [VDE-2026-154](https://certvde.com/en/advisories/VDE-2026-154/) · [CVE record](https://www.cve.org/CVERecord?id=CVE-2026-127148) · [Limes Security](https://plc2shell.com/en/plc2shell-vulnerability/)

### vBulletin2Shell

- **CVE:** CVE-2026-137330. Found by Duarte Santos. The same patch fixes CVE-2026-137328 and CVE-2026-137329, which let guests read private messages and other users' cached searches.
- **Affected:** self-hosted vBulletin before 6.2.2 Patch Level 1, 6.2.3 before Patch Level 1 and 6.2.4 before Patch Level 1. The CVE record lists every earlier release as affected. vBulletin Cloud is patched by the vendor.
- **Fixed in:** vBulletin 6.2.2 Patch Level 1, 6.2.3 Patch Level 1 and 6.2.4 Patch Level 1 (announced 2026-11-19, according to watchTowr). Releases older than 6.2.2 get no patch of their own and have to upgrade to 6.2.4 Patch Level 1.
- **Notes:** no account is needed. A patch level keeps the base version number, and the version a forum shows in its page source leaves the patch level out, so check by hand that the patch is installed.
- **Status notes:** the finder published a PoC with his write-up on 2026-12-01, twelve days after the patch. Sources disagree on exploitation: VulnCheck lists the CVE in its own KEV database, while watchTowr reported no exploitation in the wild as of 2026-12-03. It is not in CISA KEV.
- **References:** [vBulletin announcement](https://forum.vbulletin.com/forum/vbulletin-announcements/vbulletin-announcements_aa/4513670-security-patch-released-for-self-hosted-vbulletin-6-2-4-6-2-3-and-6-2-2) · [CVE record](https://www.cve.org/CVERecord?id=CVE-2026-137330) · [VulnCheck](https://www.vulncheck.com/advisories/vbulletin-before-6.2.2-patch-level-1-6.2.3-patch-level-1-and-6.2.4-patch-level-1-unauthenticated-rce-via-php-object-injection-vbulletin2shell) · [watchTowr](https://watchtowr.com/intelligence/vbulletin2shell-vbulletin-cve-2026-137330-faq/)

### USB2Shell

- **CVE:** CVE-2026-98232. Found and named by Drivesec. A kernel review bot had already reported the same bug on the linux-scsi list.
- **Affected:** Linux kernel 6.5 and later without the fix, where a USB storage driver (usb-storage or uas) is built in or loads automatically. Vendor kernels don't follow the upstream range: Red Hat lists RHEL 9, with its 5.14-based kernel, as affected, and SUSE lists its 6.4-based SLE 15 SP6 and SP7 kernels.
- **Fixed in:** Linux 6.18.54 and 7.2.8 (2026-09-25), 6.6.158 and 6.12.112 (2026-10-03), and 7.3. The other upstream branches from 6.5 to 7.1 are end of life and get no fix.
- **Distribution packages:** Debian trixie 6.12.113-1 (DSA-6568-1) and the bookworm linux-6.12 package 6.12.113-1~deb12u1; Ubuntu noble 6.8.0-149.149 and resolute 7.0.0-42.42; RHEL 9 5.14.0-741.24.1.el9_9 (9.8 EUS: 5.14.0-687.69.1.el9_8) and RHEL 10 6.12.0-264.19.1.el10_3 (10.2 EUS: 6.12.0-211.76.1.el10_2); Amazon Linux 2023 kernel6.12 and kernel6.18. SUSE's enterprise kernels were still pending on 2026-12-04. Not affected: the Debian bookworm 6.1 kernel, the Ubuntu jammy 5.15 kernel, RHEL 8 and the RHEL 9 real-time kernel.
- **Mitigation:** Drivesec describes a USB allowlist, with USBGuard or `usbcore.authorized_default=0`, so that a new device is never scanned. Neither the kernel CNA nor Red Hat documents a workaround.
- **Notes:** this one is not remote. It needs brief physical access to a USB port, but no login, no mount and no user action. Severity sources disagree: Red Hat rates it Important (8.4, local), SUSE 6.8 and Amazon 5.7 (both physical).
- **Status notes:** Drivesec showed a working exploit on video and published no exploit code; some press reports call that a public PoC. No exploitation reported.
- **References:** [CVE record](https://www.cve.org/CVERecord?id=CVE-2026-98232) · [Drivesec](https://usb2shell.com/) · [Debian tracker](https://security-tracker.debian.org/tracker/CVE-2026-98232) · [Red Hat](https://access.redhat.com/security/cve/CVE-2026-98232)

### 4HTTP2Shell

- **CVE:** none. The Cacti advisory is GHSA-5x85-g4vc-gq53. First published as 4HTTP2Root, the name watchTowr still uses. It is not related to HTTP2Shell, which is another name for [Node2Shell](#node2shell).
- **Affected:** Cacti 1.2.31 and earlier, according to Cacti's advisory; the published chain was tested on 1.2.31 only. The chain works without a login only when the guest account is enabled, which is off by default. With guest access off, the SQL injection at the start of the chain still works for any logged-in user with default permissions.
- **Fixed in:** no fixed release yet. Cacti says the fix will ship in 1.2.32, which was not out on 2026-12-04. Until then there is a source patch for 1.2.31 (commit 8910e2a) to apply by hand; a patched 1.2.31 keeps its version number.
- **Mitigation:** set Guest User to "No User" under Console → Configuration → Settings → Authentication, and keep the web interface behind a VPN or an allowlist.
- **Status notes:** the chain and a PoC were published on 2026-11-26 by ek0ms savi0r, without notice to Cacti. Sources disagree on exploitation: watchTowr reports exploitation in the wild from 2026-11-27 and Previdian reports attempts against its honeypots, but neither reports a confirmed compromise, and Cacti and CISA don't report exploitation. With no CVE, it can't be listed in KEV.
- **References:** [Cacti advisory GHSA-5x85-g4vc-gq53](https://github.com/Cacti/cacti/security/advisories/GHSA-5x85-g4vc-gq53) · [watchTowr](https://watchtowr.com/intelligence/4http2root-cacti-zero-day-faq/) · [SecurityWeek](https://www.securityweek.com/4http2shell-cacti-vulnerability-exploited-in-attacks/)

### Upload2Shell

- **CVEs:** CVE-2026-125396 is the Ghostscript bug that the name refers to. CVE-2026-65640 (GHSA-8vr3-7mxf-gx8w) is the WordPress core fix for the same path. Found by Paulos Yibelo and pwn.ai, who named it.
- **Affected:** Ghostscript before 10.08.0, through any software that hands it uploaded or received files: ImageMagick and PHP Imagick, Pillow, CUPS filters. WordPress core through 7.0.3 on servers that use Imagick with Ghostscript, for accounts that can upload files (Author or higher). The advisory lists branches from 4.7 and says every version is affected; 4.6 and earlier get no security updates.
- **Fixed in:** Ghostscript 10.08.0 (released 2026-09-08). WordPress 7.0.4, 6.9.7 and 6.8.8, with branch releases back to 4.7.35 (2026-08-12).
- **Distribution packages:** these backports keep the older upstream version: Debian 13 10.05.1~dfsg-1+deb13u2 (DSA-6516-1), Debian 12 10.0.0~dfsg-11+deb12u9 (DLA-4914-1), Ubuntu (USN-8949-1, 2026-10-21), RHEL 8, 9 and 10 (2026-11-25) and Amazon Linux 2023. SUSE and Amazon Linux 2 were still pending on 2026-12-04. Ubuntu shipped the fix without a CVE number, so its CVE page still reads "needs triage".
- **Mitigation:** Red Hat describes turning off the PS, EPS, PDF and XPS coders in ImageMagick's `policy.xml`. That breaks PDF and PostScript previews.
- **Related:** Roundcube 1.6.20 and 1.7.5 (CVE-2026-114727) stop unsafe attachment content from reaching ImageMagick, reported by Paulos Yibelo. Plesk ties that CVE to Upload2Shell; the researchers' write-up doesn't cite it.
- **Status notes:** pwn.ai published a PoC on 2026-11-21 that shows memory corruption under `-dSAFER`, and is holding back the chains for each application. No exploitation reported. The Ghostscript CVE is rated High with a local attack vector, not Critical: remote reach depends on the application in front.
- **References:** [Artifex CVE list](https://www.ghostscript.com/releases/cve/index.html) · [CVE record](https://www.cve.org/CVERecord?id=CVE-2026-125396) · [WordPress GHSA-8vr3-7mxf-gx8w](https://github.com/WordPress/wordpress-develop/security/advisories/GHSA-8vr3-7mxf-gx8w) · [USN-8949-1](https://ubuntu.com/security/notices/USN-8949-1) · [Debian tracker](https://security-tracker.debian.org/tracker/CVE-2026-125396)

### Ruby2Shell

- **CVE:** CVE-2026-132825 (GHSA-34m4-m9fh-gqp5). Named by Veria Labs.
- **Affected:** Ruby 3.3.0–3.3.13, 3.4.0–3.4.12 and 4.0.0–4.0.9. The bug dates back to Ruby 2.4.0, and end-of-life branches up to 3.2 get no fix.
- **Bundled in:** products that ship their own Ruby now have fixed releases: GitLab 19.6.1, 19.5.8 and 19.4.10 (2026-11-20), with backports to 19.3.10, 19.2.11, 19.1.11, 19.0.12 and 18.11.15 (2026-11-25); GitHub Enterprise Server 3.22.6; Mastodon 4.7.6. Veria Labs also lists OpenProject 17.9.8 and 17.8.3, Chatwoot 4.20.1 and the Discourse base image 2.0.20261119-0203.
- **Fixed in:** Ruby 3.3.14, 3.4.13, 4.0.10 (released 2026-11-18).
- **Distribution packages:** Debian (trixie ruby3.3 3.3.14-0+deb13u1, DSA-6644-1; bookworm ruby3.1, DLA-4926-1), Ubuntu and RHEL 8, 9 and 10 have shipped fixes, including backports to Ruby branches that are end of life upstream. Sources disagree below 2.4.0: Debian and Red Hat treat older Ruby as not affected, while Ubuntu lists a fix for its ruby2.3 package.
- **Notes:** Default Rails and classic-style Sinatra apps are reachable without authentication; only strings in legacy single-byte encodings trigger it, not UTF-8. Severity sources disagree: the GHSA and Red Hat rate it Critical, the CNA score is 7.4, and Ubuntu rates it medium.
- **Status notes:** a third-party PoC that shows the heap corruption, not code execution, has been public since 2026-11-20 (published by evenomn). Veria Labs moved its own code-execution PoC to 2026-11-25 "or later" and had not published it as of 2026-11-29. No exploitation reported.
- **References:** [Ruby security announcement](https://www.ruby-lang.org/en/news/2026/11/18/multiple-vulnerabilities-in-regexp-and-string/) · [GHSA-34m4-m9fh-gqp5](https://github.com/ruby/ruby/security/advisories/GHSA-34m4-m9fh-gqp5) · [Veria Labs](https://verialabs.com/ruby2shell/) · [NVD](https://nvd.nist.gov/vuln/detail/cve-2026-132825)

### NGINX2Shell

- **CVEs:** CVE-2026-123007 is the headline bug. CVE-2026-123633, CVE-2026-123634, CVE-2026-121810 and CVE-2026-113425 were fixed in the same release and are tracked here too.
- **Affected:** CVE-2026-123007 affects nginx 1.9.5–1.31.8 with HTTP/2 enabled. Across all five CVEs, nginx 0.5.33–1.31.8 is affected depending on configuration (HTTP/2, HTTP/3, resolver, mail proxy).
- **Fixed in:** nginx 1.31.9 (mainline) and 1.30.7 (stable), released 2026-11-18. NGINX Plus 37.3.0.1 / 37.0.8.1 (CVE-2026-123007) and 37.2.0.1 / 37.0.7.1 (CVE-2026-123633). OpenResty 1.31.9.1 (2026-11-23).
- **Recommended:** nginx 1.31.10 and 1.30.8 (2026-11-23) also fix a separate denial-of-service bug that this tracker doesn't cover, CVE-2026-132779.
- **Distribution packages:** Alpine, Ubuntu and Amazon Linux shipped fixes first. Debian followed (trixie 1.26.3-3+deb13u11, DSA-6642-1; bookworm 1.22.1-9+deb12u11, DLA-4918-1), and so did Red Hat on 2026-11-20 for RHEL 8, 9 and 10. The retired ingress-nginx controller will not get a fix.
- **Mitigation:** turning off HTTP/2 closes CVE-2026-123007 and CVE-2026-123633 only.
- **Status notes:** Rapid7 (Stephen Fewer) published a PoC for CVE-2026-123007. CERT-EU reports no exploitation in the wild. The researchers at Xint call the set NGINX2Root.
- **References:** [F5 K000163926](https://my.f5.com/manage/s/article/K000163926) · [Xint](https://xint.io/blog/nginx2root-remote-code-execution) · [Wiz](https://www.wiz.io/blog/nginx-http2-rce-vulnerabilities) · [CERT-EU 2026-022](https://cert.europa.eu/publications/security-advisories/2026-022/)

### Java2Shell

- **CVE:** CVE-2026-114938. Reported by Calif. Calif, CISA and most vendors call it Java4Shell.
- **Affected:** OpenJDK 17.0.6 and later, plus the 21, 25 and 27 lines, across distributions, but only on x86-64 CPUs with AVX-512 VBMI. Oracle also lists Java SE 8 Enterprise Performance Pack and GraalVM. Standard Java 8 and 11 are not affected.
- **Fixed in:** Oracle and OpenJDK builds 17.0.21.1, 21.0.13.1, 25.0.5.1 and 27.0.1.1 (released 2026-11-17). Oracle Java SE 8 Enterprise Performance Pack is fixed in 8u513-perf; the affected build is 8u511b33-perf.
- **Distribution packages:** Red Hat fixed RHEL 8, 9 and 10 on 2026-11-19. Debian (bookworm openjdk-17, trixie openjdk-21 and openjdk-25) and Ubuntu have shipped the same upstream versions. Other vendors' builds ship on their own schedule; check your vendor.
- **Interim mitigation:** third parties, including Calif and Tenable, describe disabling the affected intrinsic with `-XX:-UseBASE64Intrinsics`. Calif also lists `-XX:UseAVX=2`, for x86-64 hosts only. Neither Oracle nor OpenJDK has published a workaround.
- **Status notes:** two PoCs that crash an affected JVM are public: Calif's trigger code (2026-11-17) and CrashLeak (2026-11-18). Calif is holding back its code-execution chains. CrowdSec saw the first exploitation attempts on 2026-11-24 and can't confirm that any succeeded; no vendor or CISA report of exploitation. CISA issued an alert urging immediate patching.
- **References:** [OpenJDK advisory](https://openjdk.org/groups/vulnerability/advisories/2026-11-17) · [Oracle CSPU Nov 2026](https://www.oracle.com/security-alerts/cspunov2026.html) · [Calif](https://calif.io/java4shell) · [CISA alert](https://www.cisa.gov/news-events/alerts/2026/11/17/critical-java-vulnerability-requires-immediate-patching) · [CrowdSec](https://www.crowdsec.net/vulntracking-report/java4shell-cve-2026-114938)

### 4EverAble2Shell

- **CVE:** no CVE covers the chain. The first stage is CVE-2026-90436 in the bundled Apache Axis 1.x library; the second stage, a local privilege escalation in N-central, has no CVE.
- **Affected:** N-central servers with the Legacy API enabled, including 2026.4 HF2 (2026.4.1.26). Apache Axis 1.x through 1.4. The same Axis flaw has also been exploited in Atlassian Confluence Data Center.
- **Fixed in:** N-central 2026.4 HF3 (build 2026.4.1.39) permanently removes Legacy API access. Install HF4 (build 2026.4.1.40), which replaces HF1 to HF3; agents and probes need the same build. N-able's blog dates HF4 2026-11-20, its release notes 2026-11-21. Apache Axis 1.x is end of life and will get no fixed release, only a source patch.
- **Status notes:** exploited to install cryptocurrency miners on 21 servers, 19 of them already on HF2. Disclosed with a PoC by Sean Bales. Rapid7 links a Metasploit module.
- **KEV:** CVE-2026-90436 added 2026-11-18, due 2026-11-21.
- **References:** [N-able remediation update](https://www.n-able.com/blog/n-able-vulnerability-remediation-update) · [HF3 release notes](https://status.n-able.com/2026/11/16/n-central-2026-4-hf3-release-notes/) · [HF4 release notes](https://status.n-able.com/2026/11/21/n-central-2026-4-hf4-release-notes/) · [Rapid7](https://www.rapid7.com/blog/post/etr-rapid7-detected-exploitation-of-cve-2026-90436-against-atlassian-confluence-data-center-n-able-n-central-also-exploited/) · [CISA KEV addition](https://www.cisa.gov/news-events/alerts/2026/11/18/cisa-adds-four-known-exploited-vulnerabilities-catalog)

### Able2Shell

- **CVEs:** CVE-2026-125883, CVE-2026-125881, CVE-2026-125878, CVE-2026-125879, CVE-2026-125882, CVE-2026-125880, CVE-2026-91000. The researcher, Sean Bales, reported 33 issues; these are the seven with CVEs.
- **Affected:** N-central, hosted and on-premises, all versions before 2026.4 HF2 (2026.4.1.26).
- **Fixed in:** N-central 2026.4 HF2 (build 2026.4.1.26, released 2026-11-10). Install HF4 (2026.4.1.40), which replaces HF1 to HF3. N-able patches hosted servers itself; agents and probes need 2026.4.1.40 too.
- **Notes:** HF3 fixed 17 more N-central CVEs, CVE-2026-129271 to CVE-2026-129287, which this tracker doesn't cover. N-able has not mapped them to the researcher's findings. HF4 also updates the bundled Java for [Java2Shell](#java2shell).
- **Status notes:** public PoC; scanning observed. Sources disagree on exploitation: Safe Security reported no confirmed compromise as of 2026-11-12, while Hive Pro ties CVE-2026-125883 to the miner installs alongside CVE-2026-90436.
- **References:** [N-able remediation update](https://www.n-able.com/blog/n-able-vulnerability-remediation-update) · [Rapid7](https://www.rapid7.com/blog/post/etr-critical-vulnerabilities-in-n-able-n-central-prompt-hosted-shutdown/) · [Tenable FAQ](https://www.tenable.com/blog/able2shell-frequently-asked-questions-for-reported-n-able-n-central-zero-day-vulnerabilities)

### Node2Shell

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
- **Distribution packages:** Debian (bookworm 1.0.9-2+deb12u1, trixie 1.1.0-2+deb13u1), Ubuntu and RHEL 8, 9 and 10 patched their Brotli packages in late October. These backports keep the old upstream version number, and distro Node.js builds use the system library.
- **Status notes:** CISA lists it as exploited, and a public RCE exploit by dimasma0305 is circulating. Sources disagree on exploitation: honeypot operators logged attempts, but Safe Security reported no confirmed successful exploitation.
- **KEV:** added 2026-10-27, due 2026-11-10.
- **References:** [Imperva](https://www.imperva.com/blog/node2shell-from-brotli-data-to-remote-code-execution/) · [Bun advisory](https://github.com/oven-sh/bun/security/advisories/GHSA-663w-cv8g-jj2p) · [Datadog Security Labs](https://securitylabs.datadoghq.com/articles/node2shell-cve-2026-111497-nodejs-brotli-decoder/) · [SecurityWeek](https://www.securityweek.com/cisa-warns-of-node2shell-exploitation-as-honeypots-log-attack-attempts/)

### PHP2Shell

- **CVEs:** CVE-2026-109618, CVE-2026-109619.
- **Affected:** every PHP installation that serves web requests: Apache mod_php, PHP-FPM, php-cgi, FrankenPHP and LiteSpeed.
- **Fixed in:** PHP 8.5.12, 8.4.27, 8.3.36, 8.2.35 (released 2026-10-21). End-of-life 8.1, 8.0 and 7.4 received source backports only.
- **Recommended:** install the 2026-11-19 releases (8.5.13, 8.4.28, 8.3.37, 8.2.36). They fix up to 18 more CVEs that this tracker doesn't cover (12 on the 8.2 branch); PHP rates seven of them Critical, CVE-2026-115560 and CVE-2026-126714 among them. PHP 8.6.0, released the same day, is outside the affected ranges.
- **Status notes:** exploited, with attacks starting before the fix shipped. Public PoCs exist.
- **KEV:** both CVEs added 2026-10-26, due 2026-10-29.
- **References:** [CISA KEV bulletin](https://content.govdelivery.com/accounts/USDHSCISA/bulletins/4309083) · [NCSC-NL php2shell](https://github.com/NCSC-NL/php2shell) · [Tenable FAQ](https://www.tenable.com/blog/php2shell-cve-2026-109618-cve-2026-109619-frequently-asked-questions-about-critical-php-remote)

### Plex2Shell

- **CVEs:** CVE-2026-96652, CVE-2026-96654, CVE-2026-96655, CVE-2026-96656.
- **Affected:** Plex Media Server before 1.43.3.10861 on all platforms, including the QNAP app.
- **Fixed in:** Plex Media Server 1.43.3.10861 (released to everyone 2026-08-04; Plex's security advisory followed on 2026-09-01). Plex Desktop should be on 1.115.0 or later.
- **Recommended:** Plex Media Server 1.43.6.11212 (2026-12-01) carries two more security fixes that Plex hasn't mapped to a CVE.
- **Status notes:** exploited; Plex reported widespread exploitation, mostly to install miners and proxy software. The chain was published by code-zm.
- **KEV:** all four CVEs added 2026-10-20.
- **References:** [Plex release notes](https://forums.plex.tv/t/plex-media-server/30447/712) · [Plex security advisory](https://forums.plex.tv/t/942319) · [QNAP notice](https://www.qnap.com/en/security-news/2026/qnap-security-notice-plex-media-server-vulnerabilities-plex2shell-update-to-1-43-3-10861-or-later-immediately)

### Comment2Shell

- **CVE:** CVE-2026-93485. Reported by Rafie Muhammad.
- **Affected:** WordPress core 4.7 through 7.1.0.
- **Fixed in:** WordPress 7.1.1, 7.0.5 and 6.9.8, with branch releases back to 4.7.36 (released 2026-09-17).
- **Recommended:** WordPress 7.1.5, 7.0.9, 6.9.12 and 6.8.13, with branch releases back to 4.7.40 (2026-11-18). They fix another comment bug from the same reporter; the release post gives no CVE for it.
- **Status notes:** reaching code execution needs a logged-in administrator to view the page with the comment, on a site running a block theme or a classic theme that renders blocks; WordPress adds that the comment is subject to approval. A public PoC was published by DeathShotXD, and the researcher's write-up has a PoC section of its own; Wiz says one public repository it assessed held no real exploit code. No exploitation reported. The researcher has since renamed the write-up to Comment2XSS at the request of a WordPress maintainer.
- **References:** [WordPress 7.1.1 release](https://wordpress.org/news/2026/09/wordpress-7-1-1-maintenance-and-security-release/) · [CVE record](https://www.cve.org/CVERecord?id=CVE-2026-93485) · [Researcher write-up](https://idnsec.com/research/comment2xss-zero-click-pre-auth-xss-to-rce-in-wordpress-core/)

### Click2Shell

- **CVE:** none. The WordPress advisory is GHSA-5qf7-2r5p-ppj8. Found by Paulos Yibelo and pwn.ai, who named it.
- **Affected:** WordPress core 4.8 through 7.1.0, according to the WordPress advisory; pwn.ai expects every version before 7.1.1 to be affected. Reaching code execution also needs a theme from the WordPress.org catalog with a flaw of its own: pwn.ai names Mobile Repair Zone 2.5.4 and says more than 40 other themes qualify, without naming them.
- **Fixed in:** WordPress 7.1.1, 7.0.5 and 6.9.8, with branch releases back to 4.8.31 (released 2026-09-17, the same releases that fix [Comment2Shell](#comment2shell)). They fix the WordPress half only. No fixed version is confirmed for the theme.
- **Status notes:** a logged-in administrator has to open a crafted link, which makes WordPress install and preview a theme; the code execution comes from the theme. pwn.ai published a PoC with its write-up. No exploitation reported. Severity sources disagree: WordPress rates its half Moderate (5.3) and Patchstack 4.3, while pwn.ai rates the full chain 9.3.
- **References:** [WordPress 7.1.1 release](https://wordpress.org/news/2026/09/wordpress-7-1-1-maintenance-and-security-release/) · [GHSA-5qf7-2r5p-ppj8](https://github.com/WordPress/wordpress-develop/security/advisories/GHSA-5qf7-2r5p-ppj8) · [Patchstack](https://patchstack.com/articles/click2shell-the-rce-wordpress-7-1-1-just-patched/)

### XSS2Shell

- **CVE:** CVE-2026-64638 (GHSA-52p2-r8wf-jcrf). Found and named by pwn.ai.
- **Affected:** WordPress core 4.7 through 7.0.2, and 7.1 pre-releases before RC2. The advisory text says every version is affected; 4.6 and earlier get no security updates.
- **Fixed in:** WordPress 7.0.3, 6.9.6 and 6.8.7, with branch releases back to 4.7.34 (released 2026-08-06).
- **Status notes:** the cross-site scripting bug on the login screen needs no account. Reaching code execution needs a logged-in administrator to visit an attacker's page. pwn.ai published a PoC with its write-up. Imperva reports automated activity against more than 11,000 sites and doesn't say whether any attempt succeeded; neither WordPress nor CISA reports exploitation. The CVE record's version data contradicts its own description by marking versions below 7.0.3 as unaffected; the GHSA has the right ranges.
- **References:** [WordPress 7.0.3 release](https://wordpress.org/news/2026/08/wordpress-7-0-3-release/) · [GHSA-52p2-r8wf-jcrf](https://github.com/WordPress/wordpress-develop/security/advisories/GHSA-52p2-r8wf-jcrf) · [CVE record](https://www.cve.org/CVERecord?id=CVE-2026-64638) · [Imperva](https://www.imperva.com/blog/imperva-customers-protected-against-xss2shell-cve-2026-64638-in-wordpress-core/)

### KindaRails2Shell

- **CVE:** CVE-2026-66066 (GHSA-xr9x-r78c-5hrm). Named by Ethiack.
- **Affected:** Active Storage before 7.2.3.2, 8.0.x before 8.0.5.1 and 8.1.x before 8.1.3.1, when using the Vips variant processor (the default since Rails 7.0) and accepting uploads from untrusted users.
- **Fixed in:** Rails 7.2.3.2, 8.0.5.1, 8.1.3.1 (released 2026-07-29). Also update libvips to 8.13 or later, and rotate secrets on any app that was exposed.
- **Status notes:** multiple public PoCs exist. Exploitation has been reported by a hosting provider (mass attacks in early August) and by VulnCheck (late August, relayed by SecurityWeek), but not by the Rails team or CISA, so it is not in KEV and stays at Public PoC here.
- **References:** [Rails advisory](https://github.com/rails/rails/security/advisories/GHSA-xr9x-r78c-5hrm) · [Rails forensic guidance](https://discuss.rubyonrails.org/t/cve-2026-66066-attack-details-and-tools-to-perform-a-forensic-investigation/91441) · [Rapid7 analysis](https://www.rapid7.com/blog/post/ra-kindarails2shell-technical-analysis-cve-2026-66066/) · [SecurityWeek](https://www.securityweek.com/critical-ruby-on-rails-vulnerability-in-attackers-crosshairs/)

### WP2Shell

- **CVEs:** CVE-2026-63030, CVE-2026-60137. Discovered by Adam Kues (Searchlight Cyber).
- **Affected:** the full chain affects WordPress 6.9.0–6.9.4 and 7.0.0–7.0.1. WordPress 6.8.0–6.8.5 has the SQL injection (CVE-2026-60137) only.
- **Fixed in:** WordPress 6.8.6, 6.9.5, 7.0.2 (released 2026-07-17), and 7.1 beta 2.
- **Status notes:** exploited; CrowdSec observed more than 62,000 attacking IP addresses.
- **KEV:** both CVEs added 2026-07-21.
- **References:** [Searchlight Cyber](https://www.slcyber.io/research/wp2shell-pre-authentication-rce-in-wordpress-core) · [Wordfence](https://www.wordfence.com/blog/2026/07/wp2shell-wordpress-exploit-technical-analysis-and-real-attack-data/) · [CrowdSec](https://www.crowdsec.net/vulntracking-report/cve-2026-63030-wordpress-wp2shell-active-exploitation)

---

## Detection script

[`something2shell_check.py`](something2shell_check.py) checks the host it runs on for every entry in the tracker. It looks for components in their usual install locations, in what running processes are executing, and inside running containers. It then reads their versions and compares them with the fixed versions listed above.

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

Color is also turned off automatically when output isn't a terminal, or when `NO_COLOR` is set.

### What it checks

It runs 15 checks in order and prints a line for everything it finds.

| # | Check | Tracker entries | Where it looks |
|---|---|---|---|
| 1 | Ruby interpreters | Ruby2Shell | `ruby` on PATH, `/usr/bin/ruby*`, `/usr/local/bin/ruby*`, embedded Ruby under `/opt/*/embedded` (GitLab), rbenv and RVM installs |
| 2 | nginx / OpenResty | NGINX2Shell | `nginx` and `openresty` on PATH and in the usual `sbin` paths, plus the nginx configuration and the files it includes |
| 3 | Java runtimes | Java2Shell | `java` on PATH, `$JAVA_HOME`, `/usr/lib/jvm/*`, `/usr/java/*`, `/opt` JDKs, and JVMs loaded inside other programs (`libjvm.so`); reads `/proc/cpuinfo` for AVX-512 VBMI |
| 4 | N-central console | 4EverAble2Shell, Able2Shell | One GET request to `https://127.0.0.1/login` to read the console version |
| 5 | Brotli users | Node2Shell | The system Brotli library (`libbrotlidec`), Node.js (including nvm and Volta), Bun, .NET runtimes, and the Python `Brotli` and `brotlicffi` packages, including those in virtualenvs |
| 6 | PHP | PHP2Shell | `php`, `php-fpm`, `php-cgi` and `lsphp` binaries, including Remi, Plesk, cPanel and LiteSpeed builds, and PHP built into Apache (`libphp*.so`) |
| 7 | Plex Media Server | Plex2Shell | The `plexmediaserver` dpkg or rpm package, otherwise one GET request to `http://127.0.0.1:32400/identity` |
| 8 | WordPress | Comment2Shell, Click2Shell, Upload2Shell, XSS2Shell, WP2Shell | `wp-includes/version.php`, up to 5 folders deep under `/var/www`, `/srv`, `/usr/share/nginx`, `/usr/share/wordpress`, `/usr/share/cacti`, `/opt`, `/home` and `/app` |
| 9 | Rails Active Storage | KindaRails2Shell | `Gemfile.lock` files in the same folders, plus `gem list activestorage` |
| 10 | vBulletin | vBulletin2Shell | `core/includes/class_core.php` (the vBulletin 5 layout) or `includes/class_core.php` (older releases), in the same folders |
| 11 | CODESYS Control runtime | PLC2Shell | The `codesyscontrol` and `codesysedge` dpkg or rpm packages, and running processes with those names |
| 12 | Linux kernel | USB2Shell | The version of the running kernel, the changelog of its package, its USB storage drivers and the USB authorization default |
| 13 | Ghostscript | Upload2Shell | The Ghostscript library (`libgs.so`) in the usual library paths, otherwise `gs --version` |
| 14 | Cacti | 4HTTP2Shell | `include/cacti_version` in the same folders, and the code that Cacti's fix adds |
| 15 | Processes still running replaced files | All runtime entries | Running processes whose program or tracked library was replaced on disk after they started |

Three things apply across the checks:

- **Running processes.** Checks 1, 2, 3, 5 and 6 also pick up any matching program that a running process is executing, wherever it is installed. That catches runtimes bundled inside applications, such as the JDK that ships with Elasticsearch. Findings that are in use are marked `(running)`.
- **Running containers.** The script reads the filesystem of every running container and looks for the same components there. The kernel, N-central, Plex and CODESYS package checks are the exceptions: they look at the host only. Files inside a container are never run: the version is read from the file itself. Containers that give identical findings are reported once, with the others listed under "also in".
- **Every user, when run as root.** Per-user installs (rbenv, RVM, nvm, Volta, Bun, `pip --user`, and virtualenvs kept by pipenv, Poetry, pyenv, pipx and conda) are searched in every home directory.

### Read the result

The script ends with a result block that opens with one of three lines:

- **NOT VULNERABLE:** no tracked vulnerability was found on this host.
- **VULNERABLE:** a numbered list of affected items. Each one shows the tracker entry and CVE, the component, its version and location, whether it is in use, and the fixed version to install.
- **No confirmed vulnerable item, but the result is incomplete:** nothing was confirmed, but some items need a manual check or a check failed.

Items the script found but can't judge are listed separately under **Needs a manual check**, with a reason. These include NGINX Plus, OpenResty, pre-release WordPress, vBulletin and .NET builds, vBulletin 6.2.2 to 6.2.4, CODESYS runtimes that weren't installed from a package, Cacti development builds, Linux 7.3 release candidates, Rails 5.x and 6.x apps, .NET releases older than 6, processes that need a restart, and files in containers whose version couldn't be read.

Sample output, shortened:

```text
$ sudo python3 something2shell_check.py
something2shell detector 0.3.0  (tracker data 2026-12-04)
Scanning this host for 18 tracked *2Shell vulnerabilities...

[2/15] nginx / OpenResty  (NGINX2Shell)
    - nginx 1.30.7 at /usr/sbin/nginx -> not vulnerable  [NGINX2Shell]  (running)

[3/15] Java runtimes  (Java2Shell)
    CPU: AVX-512 VBMI present, so the vulnerable Java code path can be used.
    - Java 21.0.13.0.3 at /usr/bin/java -> VULNERABLE  [Java2Shell]
...
[6/15] PHP  (PHP2Shell)
    - PHP 8.3.6 at /usr/bin/php -> not vulnerable  [PHP2Shell]
      The upstream version is in the affected range, but the OS package
      php8.3-cli 8.3.6-0ubuntu0.24.04.13 names CVE-2026-109618,
      CVE-2026-109619 as fixed in its changelog (distro backport).
...
[13/15] Ghostscript  (Upload2Shell)
    - Ghostscript 10.02 at /usr/lib/x86_64-linux-gnu/libgs.so.10.02 -> not vulnerable  [Upload2Shell]
      The upstream version is in the affected range, but the OS package
      libgs10:amd64 10.02.1~dfsg1-0ubuntu7.10 lists the fix in its changelog
      (".putgstringcopy", distro backport).
...
================================================================
 RESULT
================================================================
[!] VULNERABLE: 1 item(s) found on this host

  1. Java2Shell (CVE-2026-114938)
     Java 21.0.13.0.3 at /usr/bin/java
     Fixed in 21.0.13.1 (Oracle/OpenJDK numbering; other vendors use their
     own build numbers, so check your vendor's advisory). Interim mitigation:
     -XX:-UseBASE64Intrinsics. Installed from the OS package openjdk-21-jre-
     headless:amd64 21.0.13.0.3+1-1~24.04.1, whose changelog doesn't mention
     CVE-2026-114938, so it looks unpatched. Confirm against your distro's
     advisory.
```

### JSON output

`--json` prints one JSON document instead of the text report. The exit code is the same in both modes.

| Field | Contents |
|---|---|
| `result` | `vulnerable`, `incomplete` or `not_vulnerable` |
| `exit_code`, `counts` | The exit code, and the number of findings per verdict |
| `host` | Hostname, platform, whether the scan ran as root, and whether the CPU has AVX-512 VBMI |
| `containers` | The containers that were scanned |
| `failed_checks`, `notes`, `limits` | Checks that crashed, limits of this particular scan, and the general limits of the script |
| `findings` | One object per finding |

Each finding has `entry`, `cves`, `component`, `version`, `verdict` (`vulnerable`, `not_vulnerable` or `manual_check`), `location`, `path`, `container`, `also_in`, `running`, `pids` and `detail`. nginx findings also carry `config`: the files that were read, the features that are switched on, and the CVEs the configuration exposes.

For example, to list the vulnerable items with `jq`:

```bash
sudo python3 something2shell_check.py --json \
  | jq -r '.findings[] | select(.verdict == "vulnerable") | [.entry, .component, .version, .location] | @tsv'
```

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Nothing vulnerable found. Manual-check items may still be listed. |
| `1` | At least one vulnerable item. |
| `2` | Nothing vulnerable found, but a check failed, so the result is incomplete. |
| `130` | Interrupted with Ctrl+C. |

The exit code makes it easy to schedule. For example, in cron or a CI job:

```bash
python3 something2shell_check.py --json > /var/log/something2shell.json
case $? in
  1) echo "something2shell: vulnerable item found" ;;
  2) echo "something2shell: scan incomplete, a check failed" ;;
esac
```

### What it does and doesn't do

- **It's read-only.** It runs version commands on the host and reads files. It sends no exploit payloads and changes nothing.
- **It doesn't run other users' files as root.** Under `sudo`, a program that isn't owned by root is run as its owner instead. Files inside containers are never run at all.
- **Its only network traffic is loopback.** It makes at most two GET requests, both to `127.0.0.1` (the N-central and Plex checks). It ignores proxy settings and doesn't follow a redirect that leaves the loopback address.
- **Distro backports are read from the package changelog.** Debian, Ubuntu and RHEL often patch a bug without changing the upstream version number. When a flagged file comes from a dpkg or rpm package, the script looks for the CVEs in that package's changelog. If all are named, the item is reported as not vulnerable; if only some are, it needs a manual check; if none are, it stays vulnerable. Debian and Ubuntu list the USB2Shell kernel fix by its patch title and the Upload2Shell Ghostscript fix by the procedure it patches, both without the CVE ID, so for those two the script looks for that text as well. A fix that the changelog doesn't name can't be seen, and this check isn't done inside containers.
- **NGINX2Shell depends on configuration.** The script reads the nginx configuration and says which of the five CVEs it exposes. An affected version with none of the triggering features switched on (HTTP/2, HTTP/3 with an upstream, a resolver with a variable `proxy_pass` target, the mail proxy with `auth_http`) is reported as not vulnerable, with a note to update anyway. If any part of the configuration can't be read, every CVE is assumed reachable.
- **4EverAble2Shell depends on configuration.** The script can't tell whether the N-central Legacy API is turned on, so it flags any build before HF3 (2026.4.1.39). A patched server may also keep showing an old version number, so confirm against N-able's guidance.
- **Java2Shell depends on the CPU.** An affected Java version on a CPU without AVX-512 VBMI is reported as not vulnerable, with a note to update anyway.
- **vBulletin2Shell is fixed by a patch level.** The patch keeps the base version, and the script doesn't read a patch level from the files, so vBulletin 6.2.2, 6.2.3 and 6.2.4 are listed for a manual check. Anything older is reported as vulnerable. vBulletin is closed source: the version file was confirmed on vBulletin 5 copies only, so check a 6.x forum by hand if the script doesn't list it.
- **PLC2Shell has no Linux fix yet.** A Linux-based CODESYS runtime installed from a package is reported as vulnerable below 4.24.0.0, the release CODESYS planned for December 2026; none was found when this script was last updated. A runtime seen only as a running process is listed for a manual check. Runtimes inside a device maker's firmware are out of reach.
- **USB2Shell is judged on the running kernel.** That is not always the newest kernel installed, so reboot after an update. Red Hat kernels are compared by build number, and other distro kernels through their package changelog. An affected kernel with no USB storage driver, or with new USB devices unauthorized by default, is reported as not vulnerable, with a note to update anyway. The script can't tell who can reach a USB port.
- **Upload2Shell is judged on the Ghostscript version.** The script can't tell whether anything on the host passes untrusted files to Ghostscript. The WordPress half of the entry is checked with the other WordPress entries.
- **4HTTP2Shell has no fixed release yet.** A Cacti 1.2.31 with the source patch keeps its version number, so the script looks for the code that the fix adds. It can't read the guest account setting, which is stored in the database.
- **Distro Node.js follows the system Brotli library.** Many distro Node.js packages, Debian's and Ubuntu's among them, load the system library instead of bundling their own copy. The script detects this for each Node.js binary and reports it by that library's status.
- **Updated on disk isn't the same as running.** After an update, a process keeps the old code in memory until it restarts. Check 15 lists those processes.
- **Some places are out of reach.** It doesn't inspect stopped containers or container images, self-contained .NET apps, copies of Brotli or Ghostscript compiled into other programs, or firmware that embeds the CODESYS runtime. A few versions inside containers can't be read without running the file, and those are listed for a manual check.

Run it only on systems you own or are authorized to assess.

---

## Contributing

Corrections and new entries are welcome through pull requests. Please:

- **Cite primary sources.** Use the vendor advisory for fixed versions, the CVE record for IDs, and the CISA KEV catalog for exploitation status.
- **Leave conflicts visible.** When sources disagree (on KEV status, CVE mapping or exploitation), note the disagreement instead of picking one.
- **Keep exploit material out.** Don't add exploit code, exploitation steps or links to exploit repositories. Naming who published a PoC is fine.
