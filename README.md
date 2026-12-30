<div align="center">

# 🎯 OSWE / AWAE Preparation Guide

**One place to prepare for OffSec's WEB-300 (AWAE) course and the OSWE exam:**
study path, checklists, reading lists, practice labs and exploit script starters.

[![Stars](https://img.shields.io/github/stars/farhankn/oswe_preparation?style=social)](https://github.com/farhankn/oswe_preparation/stargazers)
[![Forks](https://img.shields.io/github/forks/farhankn/oswe_preparation?style=social)](https://github.com/farhankn/oswe_preparation/forks)

![PRs welcome](https://img.shields.io/badge/PRs-welcome-brightgreen)
![Focus](https://img.shields.io/badge/focus-white--box%20web%20security-blue)
![Last commit](https://img.shields.io/github/last-commit/farhankn/oswe_preparation)

[Quick start](#-quick-start) · [What's inside](#-whats-inside) · [Study path](#-study-path) · [Exam tips](#-exam-strategy) · [Contribute](#-contributing)

</div>

---

⭐ **If this guide helps your preparation, please star the repository.** It helps other students find it.

## ✨ Why use this guide

- **A path, not just a link dump.** Prerequisites, foundations, course, practice, exam.
- **Trackable.** A module and exercise checklist you can tick off in your own fork.
- **Hands-on.** An exploit skeleton and a callback server ready to adapt.
- **White-box first.** A source review workflow and search patterns for risky code.
- **Credited.** Community sources are named in [CREDITS.md](CREDITS.md).

## 🚀 Quick start

Fork the repository to track your own progress, then:

```bash
git clone https://github.com/farhankn/oswe_preparation.git
cd oswe_preparation
pip install requests

# serve payloads and log callbacks (XSS, CSRF, XXE)
mkdir -p payloads
python3 scripts/callback_server.py 8000
```

Want a target? [TUDO](https://github.com/bmdyy/tudo) is a vulnerable PHP app made for this style of practice:

```bash
git clone https://github.com/bmdyy/tudo.git && cd tudo && docker compose up -d
# open http://localhost:8000 (stop the callback server first, or give it another port)
```

## 📚 What's inside

| | Page | What you get |
|---|---|---|
| ✅ | [Syllabus checklist](syllabus.md) | Modules, exercises and Extra Miles to tick off |
| 📖 | [Reading list](reading.md) | Articles, papers and videos by vulnerability class |
| 🧬 | [Deserialization](deserialization.md) | Java, .NET, PHP and Node.js |
| 🔍 | [Code review cheat sheet](code-review.md) | Workflow, dangerous sinks, `grep` patterns, query logging |
| 🐍 | [Code snippets](code-snippets.md) | Threaded extraction, HTTPS server, shell upgrade |
| 🧪 | [Practice labs](practice-labs.md) | Vulnerable apps, VMs and exploit references |
| 🧰 | [Resources and 12-week plan](resources.md) | Official links, labs by topic, tools, schedule |
| 🖥️ | [HTB and VulnHub notes](vulhub-htb-machines.md) | Which machines need source review |
| ⚙️ | [Scripts](scripts/) | [Exploit skeleton](scripts/exploit_template.py) and [callback server](scripts/callback_server.py) |

## 🧠 Topics covered

`SQL injection` · `XSS` · `CSRF` · `Authentication bypass` · `File upload` · `PHP type juggling` ·
`Deserialization` · `XXE` · `SSTI` · `SSRF` · `JavaScript injection` · `Prototype pollution` ·
`WebSockets` · `Source code auditing`

## 🗺️ Study path

```mermaid
flowchart LR
    A[Prerequisites] --> B[Foundations] --> C[Course and labs] --> D[White-box practice] --> E[Exam]
```

| Step | What to do |
|---|---|
| **1. Prerequisites** | Read and write code (ideally some PHP, Java, C#, JavaScript). Know Linux, a web proxy, SQL, regex and Python |
| **2. Foundations** | Work through the [reading list](reading.md) with [PortSwigger Web Security Academy](https://portswigger.net/web-security/all-labs) |
| **3. Course and labs** | First pass: videos, notes, main exercises. Second pass: all exercises and Extra Miles, with your own tooling |
| **4. White-box practice** | Chain a full exploit on [TUDO](https://github.com/bmdyy/tudo), then try more [practice labs](practice-labs.md) |
| **5. Exam** | Use the strategy and checklist below |

Prerequisites draw on [shreyaschavhan](https://github.com/shreyaschavhan/oswe-awae-pre-preperation-plan-and-notes)
and [M507](https://github.com/M507/AWAE-Preparation); the two-pass approach is from
[deletehead](https://github.com/deletehead/awae_oswe_prep).

## 💡 Exam strategy

From [z-r0crypt](https://z-r0crypt.github.io/posts/2020-01-22-oswe-awae-prep/), who reports passing in 2020:

- Finding bugs means reading code, so get fast at PHP, Java and .NET before registering.
- Every exploit should run from unauthenticated to RCE in one script.
- Do each lab machine twice: once to understand it, once to automate it.
- Plan to sleep during the exam.

## 📝 Exam checklist

Advice drawn from [computer-engineer](https://github.com/computer-engineer/WhiteboxPentest) and [wetw0rk](https://github.com/wetw0rk/AWAE-PREP).

- [ ] Exploit skeleton and report template ready
- [ ] Comfortable with a debugger in every course language
- [ ] Can turn on database query logging quickly
- [ ] Can multithread a blind SQL injection script
- [ ] Habit of listing all routes before going deep on one
- [ ] Notes kept for every finding, and breaks planned

> Check the current rules in OffSec's official OSWE exam guide, as community advice goes out of date.

## 🔗 Quick references

- [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings)
- [PortSwigger SQL injection cheat sheet](https://portswigger.net/web-security/sql-injection/cheat-sheet)
- [Java Deserialization Cheat Sheet](https://github.com/GrrrDog/Java-Deserialization-Cheat-Sheet)
- [PHP object injection cheat sheet](https://nitesculucian.github.io/2018/10/05/php-object-injection-cheat-sheet/)
- [Report template](https://github.com/noraj/OSCP-Exam-Report-Template-Markdown)

## ❓ FAQ

**Is this official OffSec material?**
No. It is a community guide, not affiliated with or endorsed by OffSec. It lists module and exercise titles for tracking, but no course material or exam content.

**Is it enough to pass?**
No guide is. Use it alongside the official course and put the time into the labs.

**Where do I start if I have only done black-box testing?**
Start with the [code review cheat sheet](code-review.md), then work through TUDO with the source open.

## 🤝 Contributing

Contributions are welcome:

1. Fork the repository and create a branch.
2. Add a resource, fix a dead link or improve a script.
3. Credit the original author.
4. Open a pull request.

Please don't submit official course material or exam content.

## ⚠️ Disclaimer

For education and authorised testing only. Attack only systems you own or have written permission to test.

## 🙏 Credits

Built on the work of many authors. See [CREDITS.md](CREDITS.md), and please star their repositories too.

---

<div align="center">

**Found this useful? [⭐ Star the repository](https://github.com/farhankn/oswe_preparation) and share it with your study group.**

</div>
