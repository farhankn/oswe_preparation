# Resources and Support Material

## Official OffSec material

Not opened from this session, so read them directly.

- [WEB-300 syllabus (PDF)](https://manage.offsec.com/app/uploads/2026/03/WEB-300_Syllabus.pdf)
- [OSWE exam guide](https://help.offsec.com/hc/en-us/articles/360046869951-WEB-300-Advanced-Web-Attacks-and-Exploitation-OSWE-Exam-Guide)

A search summary of the exam guide gave 47h45m for the exam, a further 24h for the report,
and 85 of 100 points to pass. Confirm these in the guide before booking.

## Practice by topic (PortSwigger Web Security Academy, free)

| Topic | Start here |
|---|---|
| Authentication bypass | [Authentication](https://portswigger.net/web-security/authentication) |
| SQL injection | [SQL injection](https://portswigger.net/web-security/sql-injection) |
| Cross-site scripting | [XSS](https://portswigger.net/web-security/cross-site-scripting) |
| File upload | [File upload](https://portswigger.net/web-security/file-upload) |
| XXE | [XXE](https://portswigger.net/web-security/xxe) |
| SSRF | [SSRF](https://portswigger.net/web-security/ssrf) |
| Template injection | [SSTI](https://portswigger.net/web-security/server-side-template-injection) |
| Deserialization | [Insecure deserialization](https://portswigger.net/web-security/deserialization) |
| Prototype pollution | [Learning path](https://portswigger.net/web-security/learning-paths/prototype-pollution) |
| WebSockets | [WebSockets](https://portswigger.net/web-security/websockets) |
| JWT (extra) | [JWT attacks](https://portswigger.net/web-security/jwt) |

## More vulnerable apps with source

| App | Language / focus |
|---|---|
| [Chat.JS](https://github.com/bmdyy/chat.js) | Node.js: NoSQL injection, deserialization |
| [TESTR](https://github.com/bmdyy/testr) | Python: XSS, command injection |
| [ORDER](https://github.com/bmdyy/order) | Python: blind SQL injection in ORDER BY |
| [WebGoat](https://github.com/WebGoat/WebGoat) | Java |
| [Juice Shop](https://github.com/juice-shop/juice-shop) | JavaScript / TypeScript |
| [DVWA](https://github.com/digininja/DVWA) | PHP |
| [PyGoat](https://github.com/adeyosemanputra/pygoat) | Python |
| [secDevLabs](https://github.com/globocom/secDevLabs) | Mixed: exploit, then patch |
| [Vulnerable JavaScript Application](https://github.com/agarwal-prakhar/Vulnerable-JavaScript-Application) | JavaScript code review |
| [DeserLab](https://github.com/NickstaDB/DeserLab) | Java deserialization |

## Tools

| Purpose | Tool |
|---|---|
| Java gadget chains | [ysoserial](https://github.com/frohoff/ysoserial) |
| .NET gadget chains | [ysoserial.net](https://github.com/pwntester/ysoserial.net) |
| PHP gadget chains | [PHPGGC](https://github.com/ambionics/phpggc) |
| .NET decompile / debug | [ILSpy](https://github.com/icsharpcode/ILSpy), [dnSpyEx](https://github.com/dnSpyEx/dnSpy) |
| Java decompile | [JD-GUI](https://github.com/java-decompiler/jd-gui) |
| Static search | [Semgrep](https://github.com/semgrep/semgrep) (practice only; check the exam guide for allowed tools) |
| Testing methodology | [OWASP WSTG](https://github.com/OWASP/wstg) |

## Suggested 12-week plan

A suggestion to adapt, not an official schedule.

| Weeks | Focus | Done when |
|---|---|---|
| 1-2 | Python `requests`, debuggers, query logging | [Exploit template](scripts/exploit_template.py) logs in to a lab app |
| 3-4 | SQL injection, type juggling, weak randomness | You have scripted a blind extraction |
| 5-6 | XSS, CSRF, CORS, file upload | One XSS-to-RCE chain works unattended |
| 7-8 | Deserialization, XXE | A working chain in two languages |
| 9-10 | SSTI, prototype pollution, SSRF, command injection | Filter bypass done by hand |
| 11 | [TUDO](https://github.com/bmdyy/tudo) as a timed mock | One-shot script and short report |
| 12 | Gaps, notes, rest | Templates ready |
