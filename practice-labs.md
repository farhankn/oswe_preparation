# Practice Labs

Third-party targets only. Run them on an isolated machine or network. Solutions are deliberately not linked.

## White-box apps

| App | Language / focus |
|---|---|
| [TUDO](https://github.com/bmdyy/tudo) | PHP: a full chain, start here |
| [Chat.JS](https://github.com/bmdyy/chat.js) | Node.js: NoSQL injection, deserialization |
| [TESTR](https://github.com/bmdyy/testr) | Python: XSS, command injection |
| [ORDER](https://github.com/bmdyy/order) | Python: blind SQL injection in ORDER BY |
| [WebGoat](https://github.com/WebGoat/WebGoat) | Java |
| [Juice Shop](https://github.com/juice-shop/juice-shop) | JavaScript / TypeScript |
| [DVWA](https://github.com/digininja/DVWA) | PHP |
| [PyGoat](https://github.com/adeyosemanputra/pygoat) | Python |
| [secDevLabs](https://github.com/globocom/secDevLabs) | Mixed: exploit, then patch |
| [Vulnerable JavaScript Application](https://github.com/agarwal-prakhar/Vulnerable-JavaScript-Application) | JavaScript code review |
| [Vulnerable-nodejs](https://github.com/xuezzou/Vulnerable-nodejs) | Node.js |
| [OSWE_LAB_PREP](https://github.com/passioncoder5/OSWE_LAB_PREP) | Type juggling, blind SQLi, Java deserialization (treat its Docker images as untrusted) |

## Topic targets

| Target | Topic |
|---|---|
| [DeserLab](https://github.com/NickstaDB/DeserLab), [java-deserialize-webapp](https://github.com/hvqzao/java-deserialize-webapp), [JavaDeserH2HC](https://github.com/joaomatosf/JavaDeserH2HC) | Java deserialization |
| [pwnworks .NET](https://github.com/abhisek/pwnworks/tree/master/challenges/dotnet-deserialization) | .NET deserialization |
| [/dev/random: Pipe](https://www.vulnhub.com/entry/devrandom-pipe,124/) | PHP deserialization |
| [XXE-study](https://github.com/HLOverflow/XXE-study), [XXE workshop](https://gosecure.github.io/xxe-workshop/) | XXE |
| [Template injection workshop](https://gosecure.github.io/template-injection-workshop/) | SSTI |
| [From SQLi to Shell (PostgreSQL)](https://pentesterlab.com/exercises/from_sqli_to_shell_pg_edition/course) | SQL injection |
| [SecureCode 1](https://www.vulnhub.com/entry/securecode-1,651/) | White-box chain |
| [247CTF](https://247ctf.com/), [websec.fr](https://websec.fr/) | Web challenges |

## HackTheBox and VulnHub machines

Summarised from [klezvirus's review](https://klezvirus.github.io/posts/HTB-Vulnhub-Review/) of how much source analysis each needs.

| Machine | Platform | Source review | Worth knowing |
|---|---|---|---|
| Blocky | HTB | Decompile a JAR | One of the two HTB picks klezvirus found relevant |
| Arkham | HTB | Documentation reading | Java deserialization; the other pick |
| Falafel, Popcorn, Vault | HTB | None | Upload and black-box skills |
| Pipe | VulnHub | A few PHP files | PHP deserialization |
| Raven 2 | VulnHub | A mail library | Debugging PHP |
| Homeless, Ted | VulnHub | Some PHP files | Hashing; file inclusion |
| Flick 2 | VulnHub | Decompiled APK | APIs |
