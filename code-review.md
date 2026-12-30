# White-box Code Review Cheat Sheet

The workflow follows ideas in
[computer-engineer/WhiteboxPentest](https://github.com/computer-engineer/WhiteboxPentest),
rewritten here. The sink table is a starting point, not a complete list.

## Workflow

1. **Set up first:** remote debugger and database query logging.
2. **Identify the stack:** language and version, framework, database, template engine, OS, service user.
3. **List every route**, and mark those reachable without authentication.
4. **Prioritise:** unauthenticated routes, login, password reset, registration, uploads.
5. **Trace input to sinks**, both ways: from the request forward, and from a grep hit backward.
6. **Record every finding**, even minor ones. You may need it to build a chain.

## Sinks to search for

| Class | PHP | Java | C# / .NET | JavaScript / Python |
|---|---|---|---|---|
| Command / code execution | `system` `exec` `shell_exec` `passthru` `popen` `eval` | `Runtime.exec` `ProcessBuilder` `ScriptEngine.eval` | `Process.Start` | `eval` `Function` `child_process` / `os.system` `subprocess` |
| Deserialization | `unserialize`, `phar://` | `readObject` `XMLDecoder` | `BinaryFormatter` `XmlSerializer` `TypeNameHandling` | `node-serialize` / `pickle.loads` `yaml.load` |
| SQL | string-built `query(` | `createStatement`, concatenated queries | `SqlCommand` with concatenation | template-string or f-string SQL |
| File access | `include` `require` `move_uploaded_file` | `FileOutputStream` `getRealPath` | `File.WriteAllBytes` `SaveAs` | `fs.writeFile` / `open` |
| Templates (SSTI) | `Twig` `Smarty` from strings | FreeMarker, Velocity | Razor from strings | `pug` `ejs` / Jinja2 `from_string` |

## Also check

- **Loose comparison (PHP):** `==`, `!=`, `in_array` without strict mode.
- **Weak randomness:** `java.util.Random`, `rand`, `mt_rand`, `Math.random`, time-based seeds.
- **XML parsers** that allow external entities.
- **JavaScript:** recursive merge or path-set helpers (prototype pollution), DOM sinks such as `innerHTML`.
- **Access control:** object IDs taken from the request (IDOR), permissive CORS, missing CSRF tokens.

## Search patterns

Starting points for `grep -rnE`, informed by
[jorgectf's notes](https://jorgectf.gitbook.io/awae-oswe-preparation-resources/). Expect false positives.

```bash
# Java deserialization
grep -rnE 'readObject|XMLDecoder|XStream|fromXML|enableDefaultTyping|@JsonTypeInfo' .
# .NET deserialization
grep -rnE '(Binary|ObjectState|Los|Soap)Formatter|TypeNameHandling|SimpleTypeResolver|XmlSerializer' .
# PHP deserialization and loose comparison
grep -rnE 'unserialize\(|phar://|strcmp\(.*==[^=]|md5\(.*==[^=]' --include='*.php' .
```

## Query logging

| Database | Setting |
|---|---|
| MySQL / MariaDB | `general_log=1` and `general_log_file=...` in the config, then restart |
| PostgreSQL | `log_statement = 'all'` in `postgresql.conf`, then restart |

More dangerous-function lists: [Cryin/JavaID](https://github.com/Cryin/JavaID),
[cldrn/InsecureProgrammingDB](https://github.com/cldrn/InsecureProgrammingDB).
