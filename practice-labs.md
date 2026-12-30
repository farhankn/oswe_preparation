# Practice Labs

Run vulnerable targets only on an isolated machine or network.

## Start here

| Lab | What you practise | Source |
|---|---|---|
| [TUDO](https://github.com/bmdyy/tudo) | White-box PHP chain: auth bypass, privilege escalation, RCE. `docker compose up -d` | bmdyy |
| [ATutor & DotNetNuke Docker labs](https://github.com/svdwi/OSWE-Labs-Poc) | Local copies of course-style targets | svdwi (listed by Xcatolin) |
| [OSWE_LAB_PREP](https://github.com/passioncoder5/OSWE_LAB_PREP) | Type juggling, blind SQLi, Java deserialization. Treat its Docker Hub images as untrusted | passioncoder5 |

## More targets

From the [snoopysecurity/OSWE-Prep](https://github.com/snoopysecurity/OSWE-Prep) lab list:

| Target | Topic |
|---|---|
| [SecureCode 1](https://www.vulnhub.com/entry/securecode-1,651/) | White-box chain |
| [/dev/random: Pipe](https://www.vulnhub.com/entry/devrandom-pipe,124/) | PHP deserialization |
| [java-deserialize-webapp](https://github.com/hvqzao/java-deserialize-webapp) | Java deserialization |
| [XXE-study](https://github.com/HLOverflow/XXE-study) | XXE |
| [pwnworks .NET](https://github.com/abhisek/pwnworks/tree/master/challenges/dotnet-deserialization) | .NET deserialization |
| [From SQLi to Shell (PostgreSQL)](https://pentesterlab.com/exercises/from_sqli_to_shell_pg_edition/course) | SQL injection |
| [Template injection workshop](https://gosecure.github.io/template-injection-workshop/) | SSTI |
| [XXE workshop](https://gosecure.github.io/xxe-workshop/) | XXE |

## HackTheBox and VulnHub

- [Machine notes with source review requirements](vulhub-htb-machines.md)
- [s0j0hn/AWAE-OSWE-Prep](https://github.com/s0j0hn/AWAE-OSWE-Prep): Python solve scripts for several HTB machines (spoilers, GPL-3.0)

## Exploit references for course-style targets

Try each target yourself before reading these.

- [Xcatolin/OSWE-Prep](https://github.com/Xcatolin/OSWE-Prep): ATutor, ManageEngine, Bassmaster, DotNetNuke, ERPNext, openCRX, openITCOCKPIT, TUDO
- [timip/OSWE](https://github.com/timip/OSWE) and [zer0byte/AWAE-OSWP](https://github.com/zer0byte/AWAE-OSWP): CVEs, installers and write-ups per module
- [sailay1996/offsec_WE](https://github.com/sailay1996/offsec_WE): older CVE case studies (2010 to 2012)
