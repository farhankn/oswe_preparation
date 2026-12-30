# Skills Checklist

A self-assessment by skill. It is not the course outline: for that, see the
[official WEB-300 syllabus](https://manage.offsec.com/app/uploads/2026/03/WEB-300_Syllabus.pdf).
Each topic is explained in the [study guide](guide.md). Fork the repository and tick as you go.

## Foundations
- [ ] Send, inspect and replay HTTP requests through a proxy
- [ ] Script a login and a multi-step flow with Python `requests`
- [ ] Attach a debugger to PHP, Java, .NET and Node.js apps
- [ ] Decompile Java and .NET binaries
- [ ] Turn on database query logging
- [ ] Map an unfamiliar app's routes and authentication checks

## Authentication and session
- [ ] Find a flaw in a login or password reset flow from source
- [ ] Recognise predictable tokens and weak randomness
- [ ] Explain type juggling and fix it
- [ ] Explain same-origin policy, CORS and `SameSite`
- [ ] Turn a stored XSS into an authenticated action in your own lab

## Injection
- [ ] Find SQL injection from source, including filtered input
- [ ] Script boolean and time-based blind extraction
- [ ] Explain how database features can lead to file access or code execution
- [ ] Spot command and code injection
- [ ] Identify a template engine and test for template injection

## Data handling
- [ ] Spot unsafe deserialization in Java, .NET, PHP and Node.js
- [ ] Explain XXE and configure a parser safely
- [ ] Bypass a weak upload filter in a practice app, then fix it
- [ ] Explain prototype pollution and find an unsafe merge
- [ ] Explain SSRF, including blind SSRF

## Exam readiness
- [ ] Chain several bugs into one automated script
- [ ] Write a report another person can reproduce
- [ ] Read the current exam guide from start to finish
