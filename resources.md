# Resources and Plan

## Official OffSec pages

Read these directly; they override anything written here.

- [WEB-300 syllabus (PDF)](https://manage.offsec.com/app/uploads/2026/03/WEB-300_Syllabus.pdf)
- [OSWE exam guide](https://help.offsec.com/hc/en-us/articles/360046869951-WEB-300-Advanced-Web-Attacks-and-Exploitation-OSWE-Exam-Guide) (duration, scoring, allowed tools, report rules)
- [Blogging and sharing rules](https://help.offsec.com/hc/en-us/articles/360040153912-Can-I-blog-about-any-OffSec-courses-I-have-taken)

## Tools

Check the exam guide before relying on any tool during the exam.

| Purpose | Tool |
|---|---|
| Java gadget chains | [ysoserial](https://github.com/frohoff/ysoserial), [SerialBrute](https://github.com/NickstaDB/SerialBrute) |
| .NET gadget chains | [ysoserial.net](https://github.com/pwntester/ysoserial.net) |
| PHP gadget chains | [PHPGGC](https://github.com/ambionics/phpggc) |
| .NET decompile / debug | [ILSpy](https://github.com/icsharpcode/ILSpy), [dnSpyEx](https://github.com/dnSpyEx/dnSpy) |
| Java decompile | [JD-GUI](https://github.com/java-decompiler/jd-gui), [JADX](https://github.com/skylot/jadx) |
| Static search (practice) | [Semgrep](https://github.com/semgrep/semgrep) |
| Methodology | [OWASP WSTG](https://github.com/OWASP/wstg) |
| Report template | [noraj's Markdown template](https://github.com/noraj/OSCP-Exam-Report-Template-Markdown) |

## Suggested 12-week plan

A suggestion to adapt, not an official schedule.

| Weeks | Focus | Done when |
|---|---|---|
| 1-2 | Python `requests`, debuggers, query logging | A script logs in to a practice app |
| 3-4 | SQL injection, type juggling, weak randomness | You have scripted a blind extraction |
| 5-6 | XSS, CSRF, CORS, file upload | A browser-based chain works unattended |
| 7-8 | Deserialization, XXE | A working chain in two languages |
| 9-10 | SSTI, prototype pollution, SSRF, command injection | You can explain each fix |
| 11 | [TUDO](https://github.com/bmdyy/tudo) as a timed mock | One script and a short report |
| 12 | Gaps, notes, rest | Templates ready |
