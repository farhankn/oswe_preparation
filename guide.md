# Study Guide: Vulnerability Classes Explained

General explanations with made-up examples, written for this guide. None come from OffSec material.
For each topic: what goes wrong, what to look for in source, how to fix it, and where to practise.

**Contents:** [Method](#method) · [Authentication](#authentication-and-password-reset) ·
[Type juggling](#php-type-juggling) · [SQL injection](#sql-injection) · [XSS](#cross-site-scripting) ·
[CSRF and CORS](#csrf-and-cors) · [File upload](#file-upload) · [Command injection](#command-and-code-injection) ·
[Deserialization](#insecure-deserialization) · [XXE](#xml-external-entities) · [SSTI](#server-side-template-injection) ·
[SSRF](#server-side-request-forgery) · [Prototype pollution](#prototype-pollution) · [Chaining](#chaining)

## Method

White-box testing works from **source** (input you control) to **sink** (a dangerous operation).
Ask three things at every step: can I control it, what changes it on the way, and can I reach it
without logging in? The [code review cheat sheet](code-review.md) has the workflow and search patterns.

## Authentication and password reset

**What goes wrong:** the app trusts something the attacker can predict, set or skip.

```python
# Vulnerable: the "random" token depends on the clock
random.seed(int(time.time()))
token = str(random.randint(100000, 999999))

# Fixed
token = secrets.token_urlsafe(32)
```

**Look for:** how tokens are generated, whether they expire and are single use, routes missing an
auth check, and user IDs taken from the request.
**Practise:** [Authentication](https://portswigger.net/web-security/authentication)

## PHP type juggling

**What goes wrong:** `==` converts values before comparing. Two strings that look like
scientific notation are compared as numbers, so `"0e123" == "0e456"` is true.
PHP 8 changed how numbers compare with non-numeric strings, so check the version.

```php
if ($given == $expected) { }              // vulnerable
if (hash_equals($expected, $given)) { }     // fixed
```

**Look for:** `==`, `!=`, `switch`, and `in_array` without strict mode, near tokens and hashes.

## SQL injection

**What goes wrong:** input becomes part of the query's structure.

```python
cur.execute(f"SELECT id FROM books WHERE title = '{title}'")   # vulnerable
cur.execute("SELECT id FROM books WHERE title = %s", (title,))  # fixed
```

**Blind injection:** with no data in the response, you ask true or false questions and read the
answer from the content, status or timing.
**Look for:** string-built queries, hand-written escaping, and places parameters cannot go, such as
`ORDER BY` column names (use an allow list).
**Practise:** [SQL injection](https://portswigger.net/web-security/sql-injection)

## Cross-site scripting

**What goes wrong:** input is rendered as markup or script. It can be reflected, stored or DOM-based.
It matters because the script runs with the victim's session.

```javascript
box.innerHTML = comment;     // vulnerable
box.textContent = comment;   // fixed
```

**Look for:** unescaped template output, `innerHTML`, `document.write`, `eval`, and data shown to administrators.
**Practise:** [XSS](https://portswigger.net/web-security/cross-site-scripting)

## CSRF and CORS

**What goes wrong:** with **CSRF**, another site makes the victim's browser send a state-changing
request with their cookies. With bad **CORS**, another site can also *read* responses, typically when
the server echoes any `Origin` and allows credentials.

**Fix:** anti-CSRF tokens, `SameSite` cookies, and an exact allow list of origins.
**Look for:** state changes without a token, and origin checks using "contains" or "ends with".

## File upload

**What goes wrong:** the server stores a file that it, or a browser, later treats as code.
**Look for:** block lists of extensions, trust in `Content-Type`, user-controlled paths, archive
extraction without path checks, and uploads inside the web root.
**Fix:** allow list, generated file names, storage outside the web root.
**Practise:** [File upload](https://portswigger.net/web-security/file-upload)

## Command and code injection

**What goes wrong:** input reaches a shell or an evaluator.

```python
os.system("ping -c 1 " + host)                  # vulnerable
subprocess.run(["ping", "-c", "1", "--", host])  # safer: no shell
```

**Look for:** `eval`, `Function`, `system`, `exec`, and shell calls built from strings. Validate input as well.

## Insecure deserialization

**What goes wrong:** the app rebuilds objects from untrusted bytes. Code in existing classes can run
during the rebuild; a chain of such classes is called a gadget chain.

| Language | Risky | Safer |
|---|---|---|
| Java | `ObjectInputStream.readObject`, `XMLDecoder` | Plain data formats, strict class filters |
| .NET | `BinaryFormatter`, `TypeNameHandling` other than `None` | `System.Text.Json` with fixed types |
| PHP | `unserialize`, `phar://` paths | `json_decode` |
| Python | `pickle`, `yaml.load` with an unsafe loader | `json`, `yaml.safe_load` |
| Node.js | libraries that revive functions | `JSON.parse` |

**Look for:** where the data comes from (cookies, hidden fields, queues) and which libraries are loaded.
**Practise:** [Insecure deserialization](https://portswigger.net/web-security/deserialization)

## XML external entities

**What goes wrong:** the XML parser resolves entities that point to files or URLs. If the response does
not show the result, data may still leave through an outbound request (blind XXE).
**Fix:** disable DTDs, or at least external entities.
**Look for:** parser factories created with default settings, and XML hidden in uploads such as SVG or office files.
**Practise:** [XXE](https://portswigger.net/web-security/xxe)

## Server-side template injection

**What goes wrong:** input becomes part of the template itself, not just a value in it.

```python
render_template_string("Hello " + name)               # vulnerable
render_template_string("Hello {{ name }}", name=name)  # fixed
```

A harmless probe such as `{{7*7}}` showing `49` suggests the input is evaluated.
**Look for:** templates stored in a database or built by concatenation.
**Practise:** [SSTI](https://portswigger.net/web-security/server-side-template-injection)

## Server-side request forgery

**What goes wrong:** the server fetches a URL you choose, reaching internal services you cannot.
Blind SSRF returns nothing useful, so you infer results from errors or timing.
**Look for:** webhooks, previews, importers and PDF renderers.
**Fix:** allow list of destinations, checked after DNS resolution and redirects.
**Practise:** [SSRF](https://portswigger.net/web-security/ssrf)

## Prototype pollution

**What goes wrong:** a recursive merge lets a key such as `__proto__` change the prototype shared by
JavaScript objects. The impact depends on code that later reads the polluted property.
**Fix:** reject `__proto__`, `constructor` and `prototype` keys, or use `Map` or `Object.create(null)`.
**Practise:** [Prototype pollution](https://portswigger.net/web-security/prototype-pollution)

## Chaining

One bug is rarely the whole path. A typical shape is **get in** (authentication bypass), then
**run code** (upload, template, deserialization, database feature). Script each step as a function and
check its result before the next; see the [exploit skeleton](scripts/exploit_template.py).

## Writing it up

For every finding record: location in the source, why it is exploitable, steps to reproduce, the script,
impact and fix. Exam report rules are set by OffSec's exam guide. Keep reports private.
