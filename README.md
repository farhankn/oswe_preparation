# OSWE Preparation

A study guide for OffSec's Advanced Web Attacks and Exploitation course (AWAE / WEB-300)
and the OSWE exam, merged from community resources. See [CREDITS.md](CREDITS.md) for the authors.

## Contents

| File | What is in it |
|---|---|
| [syllabus.md](syllabus.md) | Module and exercise checklist |
| [reading.md](reading.md) | Reading list by vulnerability class |
| [deserialization.md](deserialization.md) | Java, .NET, PHP and Node.js deserialization |
| [code-review.md](code-review.md) | White-box review workflow and sinks |
| [code-snippets.md](code-snippets.md) | Exploit scripts and shell handling |
| [practice-labs.md](practice-labs.md) | Vulnerable apps, VMs and exploit references |
| [resources.md](resources.md) | Official links, topic labs, tools and a 12-week plan |
| [vulhub-htb-machines.md](vulhub-htb-machines.md) | HackTheBox and VulnHub notes |

## Study path

**1. Prerequisites** (after [shreyaschavhan](https://github.com/shreyaschavhan/oswe-awae-pre-preperation-plan-and-notes) and [M507](https://github.com/M507/AWAE-Preparation))
- Read and write code, ideally with some PHP, Java, C# and JavaScript
- Linux, a web proxy, SQL, regular expressions, Python scripting

**2. Foundations**
- Work through [reading.md](reading.md), with [PortSwigger Web Security Academy](https://portswigger.net/web-security/all-labs) for practice

**3. Course** (after [deletehead](https://github.com/deletehead/awae_oswe_prep))
- First pass: videos, notes, main exercises
- Second pass: all exercises and Extra Miles, with your own tooling

**4. White-box practice**
- Chain a full exploit on [TUDO](https://github.com/bmdyy/tudo), then continue with [practice-labs.md](practice-labs.md)

**5. Exam readiness**
- Go through the checklist below

## Exam strategy

From [z-r0crypt](https://z-r0crypt.github.io/posts/2020-01-22-oswe-awae-prep/), who reports passing in 2020:

- Finding bugs means reading code, so get fast at PHP, Java and .NET before registering.
- Every exploit should run from unauthenticated to RCE in one script.
- Do each lab machine twice: once to understand it, once to automate it.
- Plan to sleep during the exam.

## Exam checklist

Advice drawn from [computer-engineer](https://github.com/computer-engineer/WhiteboxPentest) and [wetw0rk](https://github.com/wetw0rk/AWAE-PREP).

- [ ] Exploit skeleton and report template ready
- [ ] Comfortable with a debugger in every course language
- [ ] Can turn on database query logging quickly
- [ ] Can multithread a blind SQL injection script
- [ ] Habit of listing all routes before going deep on one
- [ ] Notes kept for every finding, and breaks planned

Check the current rules in OffSec's official OSWE exam guide, as community advice goes out of date.

## Quick references

- [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings)
- [PortSwigger SQL injection cheat sheet](https://portswigger.net/web-security/sql-injection/cheat-sheet)
- [Java Deserialization Cheat Sheet](https://github.com/GrrrDog/Java-Deserialization-Cheat-Sheet)
- [PHP object injection cheat sheet](https://nitesculucian.github.io/2018/10/05/php-object-injection-cheat-sheet/)
- [Report template](https://github.com/noraj/OSCP-Exam-Report-Template-Markdown)
