# Reading List

One list, grouped by topic. Read the matching section of the [study guide](guide.md) first.
Compiled from [M507](https://github.com/M507/AWAE-Preparation), [snoopysecurity](https://github.com/snoopysecurity/OSWE-Prep),
[saunders-jake](https://github.com/saunders-jake/oswe-resources) and [z-r0crypt](https://z-r0crypt.github.io/posts/2020-01-22-oswe-awae-prep/).
Many articles are old, and not every link has been tested.

## Source code review
- [PentesterLab: code review](https://pentesterlab.com/exercises/codereview/course)
- [Secure Coding Dojo](https://trendmicro.github.io/SecureCodingDojo/codereview101/)
- [Hacker101: source code review](https://www.hacker101.com/sessions/source_review.html)
- [Static code analysis write-ups](https://shells.systems/category/static-code-analysis/)
- [Video: bug hunting with static analysis](https://www.youtube.com/watch?v=Sb011qfbMkQ)
- [mr_me's research blog](https://srcincite.io/blog/)
- [Sonar research blog](https://www.sonarsource.com/blog/)

## Authentication, sessions and access control
- [OWASP: forgot password](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html)
- [Testing password reset functions](http://imranparay.blogspot.com/2018/09/testing-password-reset-functionalities.html)
- [Weak reset tokens leading to mass takeover](https://blog.appsecco.com/mass-account-pwning-or-how-we-hacked-multiple-user-accounts-using-weak-reset-tokens-for-passwords-c2d6c0831377)
- [Testing horizontal and vertical authorization](https://pentest.blog/how-to-test-horizontal-vertical-authorization-issues-in-web-application/)
- [Hijacking sessions with socat](https://popped.io/hijacking-sessions-using-socat/)

## XSS, CSRF and WebSockets
- [PortSwigger: XSS](https://portswigger.net/web-security/cross-site-scripting)
- [Persistent XSS](https://www.acunetix.com/blog/articles/persistent-xss/)
- [XMLHttpRequest standard](https://xhr.spec.whatwg.org/)
- [OWASP: CSRF prevention](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)
- [PortSwigger: WebSockets](https://portswigger.net/web-security/websockets)
- [Cross-site WebSocket hijacking](https://www.notsosecure.com/how-cross-site-websocket-hijacking-could-lead-to-full-session-compromise/)
- [Video: hacking with WebSockets](https://www.youtube.com/watch?v=-ALjHUqSz_Y)

## SQL injection
- [PortSwigger cheat sheet](https://portswigger.net/web-security/sql-injection/cheat-sheet)
- [PentestMonkey cheat sheets](http://pentestmonkey.net/category/cheat-sheet/sql-injection)
- [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/SQL%20Injection)
- [Blind SQL injection](https://www.acunetix.com/websitesecurity/blind-sql-injection/)
- [PostgreSQL injection techniques](https://pulsesecurity.co.nz/articles/postgres-sqli)
- [Paper: PostgreSQL injection](https://www.infigo.hr/files/INFIGO-TD-2009-04_PostgreSQL_injection_ENG.pdf)
- [Having fun with PostgreSQL](http://www.leidecker.info/pgshell/Having_Fun_With_PostgreSQL.txt)
- [Blind PostgreSQL injection tutorial](https://dotcppfile.wordpress.com/2014/07/12/blind-postgresql-sql-injection-tutorial/)
- [SQL injection to RCE on MSSQL](https://medium.com/@notsoshant/a-not-so-blind-rce-with-sql-injection-13838026331e)

## File upload
- [Paper: upload restriction bypasses](https://www.exploit-db.com/docs/english/45074-file-upload-restrictions-bypass.pdf)
- [PortSwigger: file upload](https://portswigger.net/web-security/file-upload)

## PHP type juggling
- [PHP comparison tables](https://www.php.net/manual/en/types.comparisons.php)
- [OWASP: PHP magic tricks](https://owasp.org/www-pdf-archive/PHPMagicTricks-TypeJuggling.pdf)
- [Introduction to type juggling](https://medium.com/@Q2hpY2tlblB3bnk/php-type-juggling-c34a10630b10)
- [Type juggling, object injection and SQL injection](https://foxglovesecurity.com/2017/02/07/type-juggling-and-php-object-injection-and-sqli-oh-my/)
- [Magic hashes](https://github.com/spaze/hashes)

## Deserialization: general
- [OWASP cheat sheet](https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html)
- [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Insecure%20Deserialization)
- [Paper: deserialization vulnerabilities](https://www.exploit-db.com/docs/english/44756-deserialization-vulnerability.pdf)
- [Serialization: a hidden threat](https://klezvirus.github.io/posts/Serialization-A-hidden-threat/)

## Deserialization: Java
- [Understanding and practising Java deserialization](https://diablohorn.com/2017/09/09/understanding-practicing-java-deserialization-exploits/)
- [Understanding Java deserialization](https://nytrosecurity.com/2018/05/30/understanding-java-deserialization/)
- [Blind Java deserialization](https://www.n00py.io/2017/11/exploiting-blind-java-deserialization-with-burp-and-ysoserial/)
- [Java Deserialization Cheat Sheet](https://github.com/GrrrDog/Java-Deserialization-Cheat-Sheet)
- [Video: Matthias Kaiser on Java deserialization](https://www.youtube.com/watch?v=VviY3O-euVQ)

## Deserialization: .NET
- [Paper: Are you my type?](https://media.blackhat.com/bh-us-12/Briefings/Forshaw/BH_US_12_Forshaw_Are_You_My_Type_WP.pdf)
- [Paper: Friday the 13th, JSON attacks](https://www.blackhat.com/docs/us-17/thursday/us-17-Munoz-Friday-The-13th-JSON-Attacks-wp.pdf)
- [Video: attacking .NET serialization](https://www.youtube.com/watch?v=eDfGpu3iE4Q)
- [NCC Group whitepaper](https://www.nccgroup.trust/globalassets/our-research/uk/images/whitepaper-new.pdf)
- [ViewState deserialization](https://soroush.secproject.com/blog/2019/04/exploiting-deserialisation-in-asp-net-via-viewstate/)

## Deserialization: PHP and Node.js
- [What is PHP object injection](https://blog.ripstech.com/2018/php-object-injection/)
- [Phar deserialization](https://medium.com/@knownsec404team/extend-the-attack-surface-of-php-deserialization-vulnerability-via-phar-d6455c6a1066)
- [Video: PHP object injection](https://www.youtube.com/watch?v=HaW15aMzBUM)
- [Video: Phar files](https://www.youtube.com/watch?v=fHZKSCMWqF4)
- [Node.js deserialization](https://opsecx.com/index.php/2017/02/08/exploiting-node-js-deserialization-bug-for-remote-code-execution/)

## JavaScript and Node.js
- [Server-side JavaScript injection](https://ckarande.gitbooks.io/owasp-nodegoat-tutorial/content/tutorial/a1_-_server_side_js_injection.html)
- [Why setTimeout with strings is eval](https://idiallo.com/javascript/settimeout-and-setinterval-and-setevil)
- [Escaping Node.js sandboxes](https://blog.netspi.com/escape-nodejs-sandboxes/)
- [Remote debugging Node.js in VS Code](https://maikthulhu.github.io/2019-05-17-remote-debugging-node-vscode/)
- [Node.js security course](https://github.com/ajinabraham/Node.Js-Security-Course)
- [PortSwigger: prototype pollution path](https://portswigger.net/web-security/learning-paths/prototype-pollution)

## XXE, SSTI and SSRF
- [A deep dive into XXE](https://www.synack.com/blog/a-deep-dive-into-xxe-injection/)
- [PortSwigger: XXE](https://portswigger.net/web-security/xxe)
- [PortSwigger research: template injection](https://portswigger.net/research/server-side-template-injection)
- [Video: template injection, albinowax](https://www.youtube.com/watch?v=3cT0uE7Y87s)
- [Jinja2 filter bypasses](https://0day.work/jinja2-template-injection-filter-bypasses/)
- [PortSwigger: SSRF](https://portswigger.net/web-security/ssrf)
