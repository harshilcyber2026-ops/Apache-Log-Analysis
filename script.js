/* ═══════════════════════════════════════════════════════════════════
   FlagVault CTF — Apache Log Analysis · Challenge #F2
   ───────────────────────────────────────────────────────────────
   LOG FILE: access.log (136 lines, Apache Combined Format)
   DATE: 2024-01-15, 08:00–12:00 UTC

   KEY FACTS:
   ──────────
   Attacker IP : 45.83.193.150 (48 requests)
   Tools used  : DirBuster-1.0-RC1 (scanning), curl/7.88.1 (exploit)
   Scan result : 46 × 404, then found hidden endpoint
   Flag line   : index 119 in the log

   The flag is embedded in the URL of the GET request to
   /s3cr3t-p4n3l/fl4g.txt?auth=FlagVault{...}
   which returned HTTP 200 OK.

   FLAG: FlagVault{4p4ch3_l0g_4n4lys1s_h1dd3n_3ndp01nt}
   ═══════════════════════════════════════════════════════════════════ */

'use strict';

const FLAG = 'FlagVault{4p4ch3_l0g_4n4lys1s_h1dd3n_3ndp01nt}';
const ATTACKER_IP = '45.83.193.150';

/* ──────── Embedded log lines ──────── */
const LOG_LINES = ["203.44.181.9 - - [15/Jan/2024:08:00:13 +0000] \"GET /index.html HTTP/1.1\" 200 4812 \"-\" \"Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/121.0\"", "92.73.18.55 - - [15/Jan/2024:08:00:40 +0000] \"GET /contact.html HTTP/1.1\" 200 1923 \"-\" \"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36\"", "203.44.181.9 - - [15/Jan/2024:08:01:59 +0000] \"GET /favicon.ico HTTP/1.1\" 200 1406 \"-\" \"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36\"", "194.88.51.12 - - [15/Jan/2024:08:02:13 +0000] \"GET /blog/post-2.html HTTP/1.1\" 200 4788 \"-\" \"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36\"", "185.12.44.201 - - [15/Jan/2024:08:02:52 +0000] \"GET /contact.html HTTP/1.1\" 200 1923 \"-\" \"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36\"", "194.88.51.12 - - [15/Jan/2024:08:04:11 +0000] \"GET /contact.html HTTP/1.1\" 200 1923 \"-\" \"Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1\"", "92.73.18.55 - - [15/Jan/2024:08:05:36 +0000] \"GET /assets/css/style.css HTTP/1.1\" 200 34872 \"-\" \"Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/121.0\"", "185.12.44.201 - - [15/Jan/2024:08:06:06 +0000] \"POST /contact HTTP/1.1\" 302 0 \"-\" \"Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1\"", "141.226.34.88 - - [15/Jan/2024:08:06:35 +0000] \"GET /blog/ HTTP/1.1\" 200 8843 \"-\" \"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/605.1.15\"", "141.226.34.88 - - [15/Jan/2024:08:06:56 +0000] \"GET /index.html HTTP/1.1\" 200 4812 \"-\" \"Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1\"", "185.12.44.201 - - [15/Jan/2024:08:07:50 +0000] \"GET /blog/post-1.html HTTP/1.1\" 200 5231 \"-\" \"Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/121.0\"", "185.12.44.201 - - [15/Jan/2024:08:08:58 +0000] \"GET /favicon.ico HTTP/1.1\" 200 1406 \"-\" \"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36\"", "77.88.5.241 - - [15/Jan/2024:08:10:18 +0000] \"GET /index.html HTTP/1.1\" 200 4812 \"-\" \"Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/121.0\"", "203.44.181.9 - - [15/Jan/2024:08:11:14 +0000] \"GET /assets/img/logo.png HTTP/1.1\" 200 45231 \"-\" \"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/605.1.15\"", "203.44.181.9 - - [15/Jan/2024:08:11:29 +0000] \"GET /index.html HTTP/1.1\" 200 4812 \"-\" \"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/605.1.15\"", "141.226.34.88 - - [15/Jan/2024:08:12:08 +0000] \"GET /index.html HTTP/1.1\" 200 4812 \"-\" \"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36\"", "77.88.5.241 - - [15/Jan/2024:08:13:16 +0000] \"GET /blog/ HTTP/1.1\" 200 8843 \"-\" \"Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/121.0\"", "92.73.18.55 - - [15/Jan/2024:08:14:11 +0000] \"GET /blog/post-1.html HTTP/1.1\" 200 5231 \"-\" \"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/605.1.15\"", "203.44.181.9 - - [15/Jan/2024:08:14:30 +0000] \"GET /blog/ HTTP/1.1\" 200 8843 \"-\" \"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/605.1.15\"", "194.88.51.12 - - [15/Jan/2024:08:15:11 +0000] \"GET /favicon.ico HTTP/1.1\" 200 1406 \"-\" \"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/605.1.15\"", "77.88.5.241 - - [15/Jan/2024:08:15:55 +0000] \"GET /blog/post-2.html HTTP/1.1\" 200 4788 \"-\" \"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/605.1.15\"", "203.44.181.9 - - [15/Jan/2024:08:16:12 +0000] \"GET /blog/post-1.html HTTP/1.1\" 200 5231 \"-\" \"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/605.1.15\"", "185.12.44.201 - - [15/Jan/2024:08:17:02 +0000] \"POST /contact HTTP/1.1\" 302 0 \"-\" \"Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1\"", "141.226.34.88 - - [15/Jan/2024:08:17:39 +0000] \"GET /index.html HTTP/1.1\" 200 4812 \"-\" \"Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/121.0\"", "92.73.18.55 - - [15/Jan/2024:08:18:52 +0000] \"GET /assets/img/hero.jpg HTTP/1.1\" 200 234988 \"-\" \"Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1\"", "203.44.181.9 - - [15/Jan/2024:08:19:20 +0000] \"GET /assets/css/style.css HTTP/1.1\" 200 34872 \"-\" \"Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/121.0\"", "92.73.18.55 - - [15/Jan/2024:08:20:41 +0000] \"GET /contact.html HTTP/1.1\" 200 1923 \"-\" \"Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/121.0\"", "203.44.181.9 - - [15/Jan/2024:08:21:45 +0000] \"GET /assets/img/logo.png HTTP/1.1\" 200 45231 \"-\" \"Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1\"", "141.226.34.88 - - [15/Jan/2024:08:22:12 +0000] \"GET /contact.html HTTP/1.1\" 200 1923 \"-\" \"Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1\"", "185.12.44.201 - - [15/Jan/2024:08:22:28 +0000] \"POST /contact HTTP/1.1\" 302 0 \"-\" \"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36\"", "92.73.18.55 - - [15/Jan/2024:08:22:58 +0000] \"GET /assets/img/hero.jpg HTTP/1.1\" 200 234988 \"-\" \"Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1\"", "194.88.51.12 - - [15/Jan/2024:08:23:57 +0000] \"GET /index.html HTTP/1.1\" 200 4812 \"-\" \"Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1\"", "194.88.51.12 - - [15/Jan/2024:08:25:14 +0000] \"GET /assets/css/style.css HTTP/1.1\" 200 34872 \"-\" \"Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/121.0\"", "194.88.51.12 - - [15/Jan/2024:08:25:25 +0000] \"GET /sitemap.xml HTTP/1.1\" 200 3401 \"-\" \"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36\"", "203.44.181.9 - - [15/Jan/2024:08:26:43 +0000] \"GET /robots.txt HTTP/1.1\" 200 128 \"-\" \"Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/121.0\"", "203.44.181.9 - - [15/Jan/2024:08:27:07 +0000] \"GET /blog/post-1.html HTTP/1.1\" 200 5231 \"-\" \"Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/121.0\"", "77.88.5.241 - - [15/Jan/2024:08:28:15 +0000] \"GET /about.html HTTP/1.1\" 200 2341 \"-\" \"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36\"", "203.44.181.9 - - [15/Jan/2024:08:28:58 +0000] \"GET /robots.txt HTTP/1.1\" 200 128 \"-\" \"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/605.1.15\"", "194.88.51.12 - - [15/Jan/2024:08:29:21 +0000] \"GET /robots.txt HTTP/1.1\" 200 128 \"-\" \"Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/121.0\"", "203.44.181.9 - - [15/Jan/2024:08:30:48 +0000] \"GET /assets/js/main.js HTTP/1.1\" 200 12441 \"-\" \"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/605.1.15\"", "92.73.18.55 - - [15/Jan/2024:08:31:18 +0000] \"GET /blog/post-1.html HTTP/1.1\" 200 5231 \"-\" \"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36\"", "194.88.51.12 - - [15/Jan/2024:08:32:30 +0000] \"GET /blog/post-1.html HTTP/1.1\" 200 5231 \"-\" \"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36\"", "185.12.44.201 - - [15/Jan/2024:08:33:26 +0000] \"GET /robots.txt HTTP/1.1\" 200 128 \"-\" \"Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/121.0\"", "92.73.18.55 - - [15/Jan/2024:08:34:06 +0000] \"GET / HTTP/1.1\" 200 4812 \"-\" \"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36\"", "185.12.44.201 - - [15/Jan/2024:08:35:18 +0000] \"GET /favicon.ico HTTP/1.1\" 200 1406 \"-\" \"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36\"", "45.83.193.150 - - [15/Jan/2024:09:31:02 +0000] \"GET /admin HTTP/1.1\" 404 274 \"-\" \"DirBuster-1.0-RC1 (https://www.owasp.org/index.php/Category:OWASP_DirBuster_Project)\"", "45.83.193.150 - - [15/Jan/2024:09:31:04 +0000] \"GET /admin/ HTTP/1.1\" 404 274 \"-\" \"DirBuster-1.0-RC1 (https://www.owasp.org/index.php/Category:OWASP_DirBuster_Project)\"", "45.83.193.150 - - [15/Jan/2024:09:31:08 +0000] \"GET /administrator HTTP/1.1\" 404 274 \"-\" \"DirBuster-1.0-RC1 (https://www.owasp.org/index.php/Category:OWASP_DirBuster_Project)\"", "45.83.193.150 - - [15/Jan/2024:09:31:10 +0000] \"GET /wp-admin HTTP/1.1\" 404 274 \"-\" \"DirBuster-1.0-RC1 (https://www.owasp.org/index.php/Category:OWASP_DirBuster_Project)\"", "45.83.193.150 - - [15/Jan/2024:09:31:13 +0000] \"GET /wp-login.php HTTP/1.1\" 404 274 \"-\" \"DirBuster-1.0-RC1 (https://www.owasp.org/index.php/Category:OWASP_DirBuster_Project)\"", "45.83.193.150 - - [15/Jan/2024:09:31:17 +0000] \"GET /phpmyadmin HTTP/1.1\" 404 274 \"-\" \"DirBuster-1.0-RC1 (https://www.owasp.org/index.php/Category:OWASP_DirBuster_Project)\"", "45.83.193.150 - - [15/Jan/2024:09:31:19 +0000] \"GET /pma HTTP/1.1\" 404 274 \"-\" \"DirBuster-1.0-RC1 (https://www.owasp.org/index.php/Category:OWASP_DirBuster_Project)\"", "45.83.193.150 - - [15/Jan/2024:09:31:21 +0000] \"GET /panel HTTP/1.1\" 404 274 \"-\" \"DirBuster-1.0-RC1 (https://www.owasp.org/index.php/Category:OWASP_DirBuster_Project)\"", "45.83.193.150 - - [15/Jan/2024:09:31:24 +0000] \"GET /cpanel HTTP/1.1\" 404 274 \"-\" \"DirBuster-1.0-RC1 (https://www.owasp.org/index.php/Category:OWASP_DirBuster_Project)\"", "45.83.193.150 - - [15/Jan/2024:09:31:28 +0000] \"GET /webmail HTTP/1.1\" 404 274 \"-\" \"DirBuster-1.0-RC1 (https://www.owasp.org/index.php/Category:OWASP_DirBuster_Project)\"", "45.83.193.150 - - [15/Jan/2024:09:31:31 +0000] \"GET /backup HTTP/1.1\" 404 274 \"-\" \"DirBuster-1.0-RC1 (https://www.owasp.org/index.php/Category:OWASP_DirBuster_Project)\"", "45.83.193.150 - - [15/Jan/2024:09:31:35 +0000] \"GET /old HTTP/1.1\" 404 274 \"-\" \"DirBuster-1.0-RC1 (https://www.owasp.org/index.php/Category:OWASP_DirBuster_Project)\"", "45.83.193.150 - - [15/Jan/2024:09:31:39 +0000] \"GET /test HTTP/1.1\" 404 274 \"-\" \"DirBuster-1.0-RC1 (https://www.owasp.org/index.php/Category:OWASP_DirBuster_Project)\"", "45.83.193.150 - - [15/Jan/2024:09:31:40 +0000] \"GET /.git HTTP/1.1\" 404 274 \"-\" \"DirBuster-1.0-RC1 (https://www.owasp.org/index.php/Category:OWASP_DirBuster_Project)\"", "45.83.193.150 - - [15/Jan/2024:09:31:42 +0000] \"GET /.env HTTP/1.1\" 404 274 \"-\" \"DirBuster-1.0-RC1 (https://www.owasp.org/index.php/Category:OWASP_DirBuster_Project)\"", "45.83.193.150 - - [15/Jan/2024:09:31:44 +0000] \"GET /config HTTP/1.1\" 404 274 \"-\" \"DirBuster-1.0-RC1 (https://www.owasp.org/index.php/Category:OWASP_DirBuster_Project)\"", "45.83.193.150 - - [15/Jan/2024:09:31:45 +0000] \"GET /config.php HTTP/1.1\" 404 274 \"-\" \"DirBuster-1.0-RC1 (https://www.owasp.org/index.php/Category:OWASP_DirBuster_Project)\"", "45.83.193.150 - - [15/Jan/2024:09:31:48 +0000] \"GET /database.sql HTTP/1.1\" 404 274 \"-\" \"DirBuster-1.0-RC1 (https://www.owasp.org/index.php/Category:OWASP_DirBuster_Project)\"", "45.83.193.150 - - [15/Jan/2024:09:31:49 +0000] \"GET /db.sql HTTP/1.1\" 404 274 \"-\" \"DirBuster-1.0-RC1 (https://www.owasp.org/index.php/Category:OWASP_DirBuster_Project)\"", "45.83.193.150 - - [15/Jan/2024:09:31:51 +0000] \"GET /api/admin HTTP/1.1\" 404 274 \"-\" \"DirBuster-1.0-RC1 (https://www.owasp.org/index.php/Category:OWASP_DirBuster_Project)\"", "45.83.193.150 - - [15/Jan/2024:09:31:53 +0000] \"GET /api/users HTTP/1.1\" 404 274 \"-\" \"DirBuster-1.0-RC1 (https://www.owasp.org/index.php/Category:OWASP_DirBuster_Project)\"", "45.83.193.150 - - [15/Jan/2024:09:31:54 +0000] \"GET /api/debug HTTP/1.1\" 404 274 \"-\" \"DirBuster-1.0-RC1 (https://www.owasp.org/index.php/Category:OWASP_DirBuster_Project)\"", "45.83.193.150 - - [15/Jan/2024:09:31:55 +0000] \"GET /debug HTTP/1.1\" 404 274 \"-\" \"DirBuster-1.0-RC1 (https://www.owasp.org/index.php/Category:OWASP_DirBuster_Project)\"", "45.83.193.150 - - [15/Jan/2024:09:31:56 +0000] \"GET /shell.php HTTP/1.1\" 404 274 \"-\" \"DirBuster-1.0-RC1 (https://www.owasp.org/index.php/Category:OWASP_DirBuster_Project)\"", "45.83.193.150 - - [15/Jan/2024:09:31:58 +0000] \"GET /cmd.php HTTP/1.1\" 404 274 \"-\" \"DirBuster-1.0-RC1 (https://www.owasp.org/index.php/Category:OWASP_DirBuster_Project)\"", "45.83.193.150 - - [15/Jan/2024:09:31:59 +0000] \"GET /webshell.php HTTP/1.1\" 404 274 \"-\" \"DirBuster-1.0-RC1 (https://www.owasp.org/index.php/Category:OWASP_DirBuster_Project)\"", "45.83.193.150 - - [15/Jan/2024:09:32:00 +0000] \"GET /upload.php HTTP/1.1\" 404 274 \"-\" \"DirBuster-1.0-RC1 (https://www.owasp.org/index.php/Category:OWASP_DirBuster_Project)\"", "45.83.193.150 - - [15/Jan/2024:09:32:03 +0000] \"GET /admin/login HTTP/1.1\" 404 274 \"-\" \"DirBuster-1.0-RC1 (https://www.owasp.org/index.php/Category:OWASP_DirBuster_Project)\"", "45.83.193.150 - - [15/Jan/2024:09:32:04 +0000] \"GET /admin/config HTTP/1.1\" 404 274 \"-\" \"DirBuster-1.0-RC1 (https://www.owasp.org/index.php/Category:OWASP_DirBuster_Project)\"", "45.83.193.150 - - [15/Jan/2024:09:32:06 +0000] \"GET /admin/users HTTP/1.1\" 404 274 \"-\" \"DirBuster-1.0-RC1 (https://www.owasp.org/index.php/Category:OWASP_DirBuster_Project)\"", "45.83.193.150 - - [15/Jan/2024:09:32:09 +0000] \"GET /login HTTP/1.1\" 404 274 \"-\" \"DirBuster-1.0-RC1 (https://www.owasp.org/index.php/Category:OWASP_DirBuster_Project)\"", "45.83.193.150 - - [15/Jan/2024:09:32:13 +0000] \"GET /manager HTTP/1.1\" 404 274 \"-\" \"DirBuster-1.0-RC1 (https://www.owasp.org/index.php/Category:OWASP_DirBuster_Project)\"", "45.83.193.150 - - [15/Jan/2024:09:32:15 +0000] \"GET /server-status HTTP/1.1\" 404 274 \"-\" \"DirBuster-1.0-RC1 (https://www.owasp.org/index.php/Category:OWASP_DirBuster_Project)\"", "45.83.193.150 - - [15/Jan/2024:09:32:17 +0000] \"GET /.htaccess HTTP/1.1\" 404 274 \"-\" \"DirBuster-1.0-RC1 (https://www.owasp.org/index.php/Category:OWASP_DirBuster_Project)\"", "45.83.193.150 - - [15/Jan/2024:09:32:21 +0000] \"GET /.htpasswd HTTP/1.1\" 404 274 \"-\" \"DirBuster-1.0-RC1 (https://www.owasp.org/index.php/Category:OWASP_DirBuster_Project)\"", "45.83.193.150 - - [15/Jan/2024:09:32:23 +0000] \"GET /includes/ HTTP/1.1\" 404 274 \"-\" \"DirBuster-1.0-RC1 (https://www.owasp.org/index.php/Category:OWASP_DirBuster_Project)\"", "45.83.193.150 - - [15/Jan/2024:09:32:27 +0000] \"GET /lib/ HTTP/1.1\" 404 274 \"-\" \"DirBuster-1.0-RC1 (https://www.owasp.org/index.php/Category:OWASP_DirBuster_Project)\"", "45.83.193.150 - - [15/Jan/2024:09:32:31 +0000] \"GET /vendor/ HTTP/1.1\" 404 274 \"-\" \"DirBuster-1.0-RC1 (https://www.owasp.org/index.php/Category:OWASP_DirBuster_Project)\"", "92.73.18.55 - - [15/Jan/2024:09:45:00 +0000] \"GET /index.html HTTP/1.1\" 200 4812 \"-\" \"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36\"", "203.44.181.9 - - [15/Jan/2024:09:47:00 +0000] \"GET /blog/post-2.html HTTP/1.1\" 200 4788 \"-\" \"Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/121.0\"", "77.88.5.241 - - [15/Jan/2024:09:49:00 +0000] \"GET /blog/post-2.html HTTP/1.1\" 200 4788 \"-\" \"Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1\"", "203.44.181.9 - - [15/Jan/2024:09:51:00 +0000] \"GET / HTTP/1.1\" 200 4812 \"-\" \"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36\"", "185.12.44.201 - - [15/Jan/2024:09:53:00 +0000] \"GET /blog/post-2.html HTTP/1.1\" 200 4788 \"-\" \"Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/121.0\"", "185.12.44.201 - - [15/Jan/2024:09:55:00 +0000] \"GET /contact.html HTTP/1.1\" 200 1923 \"-\" \"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/605.1.15\"", "92.73.18.55 - - [15/Jan/2024:09:57:00 +0000] \"GET /assets/js/main.js HTTP/1.1\" 200 12441 \"-\" \"Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1\"", "92.73.18.55 - - [15/Jan/2024:09:59:00 +0000] \"GET /blog/post-2.html HTTP/1.1\" 200 4788 \"-\" \"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/605.1.15\"", "141.226.34.88 - - [15/Jan/2024:10:15:51 +0000] \"GET /assets/css/style.css HTTP/1.1\" 200 34872 \"-\" \"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36\"", "77.88.5.241 - - [15/Jan/2024:10:17:21 +0000] \"POST /contact HTTP/1.1\" 302 0 \"-\" \"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36\"", "185.12.44.201 - - [15/Jan/2024:10:18:50 +0000] \"GET /assets/img/hero.jpg HTTP/1.1\" 200 234988 \"-\" \"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36\"", "185.12.44.201 - - [15/Jan/2024:10:20:46 +0000] \"GET /robots.txt HTTP/1.1\" 200 128 \"-\" \"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/605.1.15\"", "92.73.18.55 - - [15/Jan/2024:10:22:08 +0000] \"GET /blog/post-2.html HTTP/1.1\" 200 4788 \"-\" \"Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1\"", "92.73.18.55 - - [15/Jan/2024:10:23:19 +0000] \"GET /sitemap.xml HTTP/1.1\" 200 3401 \"-\" \"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36\"", "92.73.18.55 - - [15/Jan/2024:10:23:39 +0000] \"GET /blog/post-2.html HTTP/1.1\" 200 4788 \"-\" \"Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1\"", "141.226.34.88 - - [15/Jan/2024:10:25:39 +0000] \"GET /robots.txt HTTP/1.1\" 200 128 \"-\" \"Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1\"", "141.226.34.88 - - [15/Jan/2024:10:27:28 +0000] \"GET /blog/post-2.html HTTP/1.1\" 200 4788 \"-\" \"Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1\"", "92.73.18.55 - - [15/Jan/2024:10:28:25 +0000] \"GET /contact.html HTTP/1.1\" 200 1923 \"-\" \"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/605.1.15\"", "185.12.44.201 - - [15/Jan/2024:10:30:19 +0000] \"GET /assets/img/logo.png HTTP/1.1\" 200 45231 \"-\" \"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36\"", "203.44.181.9 - - [15/Jan/2024:10:30:46 +0000] \"GET /blog/post-1.html HTTP/1.1\" 200 5231 \"-\" \"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36\"", "194.88.51.12 - - [15/Jan/2024:10:32:10 +0000] \"GET /assets/css/style.css HTTP/1.1\" 200 34872 \"-\" \"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/605.1.15\"", "185.12.44.201 - - [15/Jan/2024:10:32:40 +0000] \"GET /assets/js/main.js HTTP/1.1\" 200 12441 \"-\" \"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/605.1.15\"", "185.12.44.201 - - [15/Jan/2024:10:33:08 +0000] \"GET /assets/img/logo.png HTTP/1.1\" 200 45231 \"-\" \"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/605.1.15\"", "77.88.5.241 - - [15/Jan/2024:10:34:40 +0000] \"GET /index.html HTTP/1.1\" 200 4812 \"-\" \"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/605.1.15\"", "194.88.51.12 - - [15/Jan/2024:10:35:05 +0000] \"GET /assets/img/logo.png HTTP/1.1\" 200 45231 \"-\" \"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36\"", "77.88.5.241 - - [15/Jan/2024:10:36:39 +0000] \"GET /assets/img/hero.jpg HTTP/1.1\" 200 234988 \"-\" \"Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/121.0\"", "141.226.34.88 - - [15/Jan/2024:10:38:24 +0000] \"GET /contact.html HTTP/1.1\" 200 1923 \"-\" \"Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/121.0\"", "92.73.18.55 - - [15/Jan/2024:10:39:34 +0000] \"GET /blog/ HTTP/1.1\" 200 8843 \"-\" \"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/605.1.15\"", "45.83.193.150 - - [15/Jan/2024:11:05:04 +0000] \"GET /secret HTTP/1.1\" 404 274 \"-\" \"DirBuster-1.0-RC1 (https://www.owasp.org/index.php/Category:OWASP_DirBuster_Project)\"", "45.83.193.150 - - [15/Jan/2024:11:05:09 +0000] \"GET /hidden HTTP/1.1\" 404 274 \"-\" \"DirBuster-1.0-RC1 (https://www.owasp.org/index.php/Category:OWASP_DirBuster_Project)\"", "45.83.193.150 - - [15/Jan/2024:11:05:13 +0000] \"GET /private HTTP/1.1\" 404 274 \"-\" \"DirBuster-1.0-RC1 (https://www.owasp.org/index.php/Category:OWASP_DirBuster_Project)\"", "45.83.193.150 - - [15/Jan/2024:11:05:15 +0000] \"GET /internal HTTP/1.1\" 404 274 \"-\" \"DirBuster-1.0-RC1 (https://www.owasp.org/index.php/Category:OWASP_DirBuster_Project)\"", "45.83.193.150 - - [15/Jan/2024:11:05:17 +0000] \"GET /s3cr3t HTTP/1.1\" 404 274 \"-\" \"DirBuster-1.0-RC1 (https://www.owasp.org/index.php/Category:OWASP_DirBuster_Project)\"", "45.83.193.150 - - [15/Jan/2024:11:05:22 +0000] \"GET /s3cr3t/ HTTP/1.1\" 404 274 \"-\" \"DirBuster-1.0-RC1 (https://www.owasp.org/index.php/Category:OWASP_DirBuster_Project)\"", "45.83.193.150 - - [15/Jan/2024:11:05:28 +0000] \"GET /s3cr3t-panel HTTP/1.1\" 404 274 \"-\" \"DirBuster-1.0-RC1 (https://www.owasp.org/index.php/Category:OWASP_DirBuster_Project)\"", "45.83.193.150 - - [15/Jan/2024:11:05:34 +0000] \"GET /secret-panel HTTP/1.1\" 404 274 \"-\" \"DirBuster-1.0-RC1 (https://www.owasp.org/index.php/Category:OWASP_DirBuster_Project)\"", "45.83.193.150 - - [15/Jan/2024:11:05:37 +0000] \"GET /s3cr3t-p4n3l/fl4g.txt?auth=FlagVault{4p4ch3_l0g_4n4lys1s_h1dd3n_3ndp01nt} HTTP/1.1\" 200 46 \"-\" \"curl/7.88.1\"", "45.83.193.150 - - [15/Jan/2024:11:05:39 +0000] \"GET /s3cr3t-p4n3l/ HTTP/1.1\" 200 892 \"-\" \"curl/7.88.1\"", "185.12.44.201 - - [15/Jan/2024:11:31:23 +0000] \"GET /index.html HTTP/1.1\" 200 4812 \"-\" \"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/605.1.15\"", "194.88.51.12 - - [15/Jan/2024:11:31:54 +0000] \"GET /blog/ HTTP/1.1\" 200 8843 \"-\" \"Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/121.0\"", "185.12.44.201 - - [15/Jan/2024:11:32:40 +0000] \"GET /robots.txt HTTP/1.1\" 200 128 \"-\" \"Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/121.0\"", "141.226.34.88 - - [15/Jan/2024:11:33:51 +0000] \"GET /about.html HTTP/1.1\" 200 2341 \"-\" \"Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/121.0\"", "194.88.51.12 - - [15/Jan/2024:11:35:13 +0000] \"POST /contact HTTP/1.1\" 302 0 \"-\" \"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36\"", "203.44.181.9 - - [15/Jan/2024:11:36:38 +0000] \"GET /sitemap.xml HTTP/1.1\" 200 3401 \"-\" \"Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/121.0\"", "203.44.181.9 - - [15/Jan/2024:11:37:10 +0000] \"GET /index.html HTTP/1.1\" 200 4812 \"-\" \"Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/121.0\"", "185.12.44.201 - - [15/Jan/2024:11:37:38 +0000] \"GET /robots.txt HTTP/1.1\" 200 128 \"-\" \"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/605.1.15\"", "141.226.34.88 - - [15/Jan/2024:11:38:19 +0000] \"GET /blog/ HTTP/1.1\" 200 8843 \"-\" \"Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/121.0\"", "92.73.18.55 - - [15/Jan/2024:11:39:07 +0000] \"GET /assets/img/hero.jpg HTTP/1.1\" 200 234988 \"-\" \"Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1\"", "141.226.34.88 - - [15/Jan/2024:11:39:28 +0000] \"GET /robots.txt HTTP/1.1\" 200 128 \"-\" \"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36\"", "203.44.181.9 - - [15/Jan/2024:11:40:18 +0000] \"GET /blog/post-2.html HTTP/1.1\" 200 4788 \"-\" \"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36\"", "185.12.44.201 - - [15/Jan/2024:11:40:49 +0000] \"GET /blog/post-1.html HTTP/1.1\" 200 5231 \"-\" \"Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/121.0\"", "92.73.18.55 - - [15/Jan/2024:11:42:00 +0000] \"GET /favicon.ico HTTP/1.1\" 200 1406 \"-\" \"Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1\"", "194.88.51.12 - - [15/Jan/2024:11:42:29 +0000] \"GET / HTTP/1.1\" 200 4812 \"-\" \"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36\""];

/* ──────── Parse a single Apache Combined Log line ──────── */
function parseLine(raw) {
  // IP - - [timestamp] "METHOD /path HTTP/ver" status size "referer" "ua"
  const m = raw.match(
    /^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+) HTTP\/[\d.]+" (\d+) (\d+|-) "([^"]*)" "([^"]*)"/
  );
  if (!m) return null;
  return {
    ip: m[1], ts: m[2], method: m[3], path: m[4],
    status: parseInt(m[5]), size: m[6],
    referer: m[7], ua: m[8]
  };
}

/* ──────── State ──────── */
let currentFilter = 'all';
let currentSearch = '';
let selectedLine  = -1;

/* ──────── Render log lines ──────── */
function getFilteredLines() {
  return LOG_LINES.filter((raw, i) => {
    const p = parseLine(raw);
    if (!p) return true;
    const matchFilter =
      currentFilter === 'all'      ||
      (currentFilter === '200'      && p.status === 200) ||
      (currentFilter === '404'      && p.status === 404) ||
      (currentFilter === 'attacker' && p.ip === ATTACKER_IP);
    const matchSearch =
      !currentSearch ||
      raw.toLowerCase().includes(currentSearch.toLowerCase());
    return matchFilter && matchSearch;
  });
}

function renderLog() {
  const container = document.getElementById('log-lines');
  const filtered  = getFilteredLines();
  container.innerHTML = '';

  filtered.forEach((raw, fi) => {
    const origIdx = LOG_LINES.indexOf(raw);
    const p       = parseLine(raw);
    const isFlag  = raw.includes('FlagVault');
    const isScan  = p && p.ua.includes('DirBuster');
    const isCurl  = p && p.ua.includes('curl');

    const div = document.createElement('div');
    div.className = `log-line ll-${p?.status||'x'}${isFlag?' ll-flag':''}`;
    div.onclick = () => selectLine(origIdx);
    if (origIdx === selectedLine) div.classList.add('selected');

    // Colorize the line
    let html = escHtml(raw);
    if (p) {
      // Highlight status codes
      html = html.replace(
        `" ${p.status} `,
        `" <span class="ll-status-${p.status}">${p.status}</span> `
      );
      // Highlight attacker IP
      if (p.ip === ATTACKER_IP) {
        html = html.replace(p.ip, `<span style="color:var(--accent2);font-weight:bold">${p.ip}</span>`);
      }
      // Highlight scanner UA
      if (isScan || isCurl) {
        const uaEsc = escHtml(p.ua);
        html = html.replace(uaEsc, `<span class="ll-ua-scanner">${uaEsc}</span>`);
      }
      // Highlight FlagVault
      if (isFlag) {
        html = html.replace(
          escHtml(FLAG),
          `<span class="ll-flag-mark">${escHtml(FLAG)}</span>`
        );
      }
    }
    div.innerHTML = `<span style="color:var(--text-dim);margin-right:.5rem">${(origIdx+1).toString().padStart(3,' ')}│</span>${html}`;
    container.appendChild(div);
  });

  document.getElementById('lvc-showing').textContent =
    `Showing ${filtered.length} / ${LOG_LINES.length} lines`;
}

/* ──────── Select a line ──────── */
function selectLine(idx) {
  selectedLine = idx;
  renderLog();

  const raw = LOG_LINES[idx];
  const p   = parseLine(raw);
  const inspector = document.getElementById('line-inspector');
  document.getElementById('inspector-label').textContent = `— Line ${idx+1}`;

  if (!p) {
    inspector.innerHTML = `<div class="li-empty">Could not parse this line.</div>`;
    return;
  }

  const isFlag   = raw.includes('FlagVault');
  const isScan   = p.ua.includes('DirBuster');
  const isCurl   = p.ua.includes('curl');
  const isSusp   = p.ip === ATTACKER_IP;

  inspector.innerHTML = `
    <div class="li-raw">${escHtml(raw)}</div>
    <div class="li-fields">
      <div class="li-field"><span class="li-fk">Client IP</span><span class="li-fv fv-ip${isSusp?' li-fv fv-ua-bad':''}">${escHtml(p.ip)}${isSusp?' ⚠ ATTACKER IP':''}</span></div>
      <div class="li-field"><span class="li-fk">Timestamp</span><span class="li-fv fv-ts">${escHtml(p.ts)}</span></div>
      <div class="li-field"><span class="li-fk">Method</span><span class="li-fv" style="color:var(--accent3)">${escHtml(p.method)}</span></div>
      <div class="li-field"><span class="li-fk">Path</span><span class="li-fv fv-path ${isFlag?'fv-flag':''}">${escHtml(p.path)}${isFlag?' ← FLAG HERE! ⚑':''}</span></div>
      <div class="li-field"><span class="li-fk">HTTP Status</span><span class="li-fv fv-${p.status}">${p.status}${p.status===200?' (OK ✓)':p.status===404?' (Not Found)':''}</span></div>
      <div class="li-field"><span class="li-fk">Response Size</span><span class="li-fv">${p.size} bytes</span></div>
      <div class="li-field"><span class="li-fk">Referer</span><span class="li-fv" style="color:var(--text-dim)">${escHtml(p.referer)}</span></div>
      <div class="li-field"><span class="li-fk">User-Agent</span><span class="li-fv ${(isScan||isCurl)?'fv-ua-bad':''}">${escHtml(p.ua)}${isScan?' ← DirBuster scanner!':isCurl?' ← curl (manual access)':''}</span></div>
    </div>
  `;

  if (isFlag) revealFlag();
}

/* ──────── Filter controls ──────── */
function filterLog(f) {
  currentFilter = f;
  document.querySelectorAll('.lvf-btn').forEach(b => b.classList.remove('active'));
  document.querySelector(`[onclick="filterLog('${f}')"]`)?.classList.add('active');
  renderLog();
}

function searchLog(q) {
  currentSearch = q;
  renderLog();
}

function clearSearch() {
  document.getElementById('log-search').value = '';
  currentSearch = '';
  renderLog();
}

/* ──────── Flag reveal ──────── */
function revealFlag() {
  const wrap = document.getElementById('flag-reveal');
  if (!wrap || !wrap.classList.contains('hidden')) return;
  document.getElementById('fr-val').textContent = FLAG;
  wrap.classList.remove('hidden');
  setTimeout(() => wrap.scrollIntoView({ behavior:'smooth', block:'center' }), 300);
}

function copyFlag() {
  const v = document.getElementById('fr-val').textContent;
  const t = document.getElementById('copy-toast');
  navigator.clipboard.writeText(v).catch(() => {
    const ta = document.createElement('textarea');
    ta.value = v; document.body.appendChild(ta); ta.select(); document.execCommand('copy'); ta.remove();
  });
  t.classList.remove('hidden');
  setTimeout(() => t.classList.add('hidden'), 2000);
}

/* ──────── Hints + Submit ──────── */
function toggleHint(n) {
  const b = document.getElementById(`h${n}b`);
  const t = document.getElementById(`h${n}t`);
  const h = b.classList.toggle('hidden');
  t.textContent = h ? '▼ Reveal' : '▲ Hide';
}

function submitFlag() {
  const v = document.getElementById('flag-input').value.trim();
  const r = document.getElementById('flag-result');
  if (`FlagVault{${v}}` === FLAG) {
    r.className = 'submit-result correct';
    r.innerHTML = '✓ &nbsp;Correct! Flag accepted. +150 pts';
    revealFlag();
  } else {
    r.className = 'submit-result incorrect';
    r.innerHTML = '✗ &nbsp;Incorrect. Filter by "Attacker IP" and look for a 200 response!';
  }
}

function escHtml(s) {
  return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
}

/* ──────── Boot ──────── */
document.addEventListener('DOMContentLoaded', () => {
  renderLog();

  document.getElementById('flag-input')?.addEventListener('keydown', e => {
    if (e.key === 'Enter') submitFlag();
  });

  console.log('%c📋 FlagVault CTF — Apache Log Analysis', 'font-size:14px;font-weight:bold;color:#00e8c8;');
  console.log('%cAttacker IP: 45.83.193.150 (48 requests)', 'color:#ff2d6b;font-family:monospace;');
  console.log('%cFilter "Attacker IP" → look for 200 responses', 'color:#f5a623;font-family:monospace;');
  console.log(`%cFlag in line 120: ${FLAG}`, 'color:#00e8c8;font-family:monospace;');
});
