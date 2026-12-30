# OS Command Injection & Argument Injection (`CWE-78` / `CWE-88`) — Deep

> Sources: HackTricks (`pentesting-web/command-injection.html`), OWASP WSTG-INPV-12, PortSwigger OS Command Injection, GTFOBins / Argument Injection research, Commix & Nuclei methodologies.
> Tools: **Janus `command_surface`** (`command_surface_passive`, `command_surface_active`), **commix**, **nuclei**, **httpx**.

## What
- **OS Command Injection (`CWE-78`):** Untrusted user input is concatenated into a shell interpreter string (`system()`, `/bin/sh -c`, `subprocess(..., shell=True)`, `child_process.exec`, `cmd.exe /c`), letting command separators break out and execute arbitrary OS commands.
- **Argument / Flag Injection (`CWE-88`):** Even when shells are avoided (`execve` / `subprocess.run([...], shell=False)`), user input beginning with `-` / `--` is parsed by the underlying utility (`git`, `curl`, `tar`, `rsync`, `ssh`, `find`) as an option flag, leading to arbitrary file read/write or command execution via GTFOBins flags (`tar --checkpoint-action=exec=...`, `git -c core.pager=...`, `curl --config`/`-o`, `rsync -e`, `ssh -o ProxyCommand=...`, `find -exec`).

---

## 1. Command Chaining Separators & Polyglots

| Syntax | Unix Shell (`sh`/`bash`) | Windows (`cmd.exe`) | Notes |
| --- | --- | --- | --- |
| `;` | Sequential | No | Fails in quoted args unless closed first |
| `&` / `&&` | Background / AND | Command sep / AND | Works across Linux + Windows |
| `\|` / `\|\|` | Pipe / OR | Pipe / OR | Executes 2nd command if 1st fails (`\|\|`) |
| `\n` (`%0a`) | Statement separator | No (PS yes) | High bypass rate where `;`/`&` are filtered |
| `` `cmd` `` / `$(cmd)` | Subshell eval | No (PS `$(...)` yes) | Executes even inside `"..."` double quotes |
| `';...;#` / `";...;#` | Quote breakout + comment | `& cmd & ::` | Closes single/double quotes and swallows trailing args |

**Benign Concatenation & Arithmetic Proof:**
Never trust raw string reflection — confirm real shell execution via shell-evaluated tokens absent from input and negative controls:
- Concatenation quote stripping: `;echo ar7k9z''_cmd9x;` / `ar7k9z$(echo _cmd9x)` -> outputs `ar7k9z_cmd9x` cleanly without `''` or `$(echo`.
- POSIX arithmetic: `ar7$((1337+3004))z` -> `ar74341z` (Windows `cmd.exe`: `& cmd /c set /a 1337+3004 &` -> `4341`).
- Windows caret escape: `& echo ar7k9z^_cmd9x &` -> `cmd.exe` strips `^`, printing `ar7k9z_cmd9x`.

---

## 2. HackTricks Filter & WAF Restriction Bypasses

1. **Space Bypasses:**
   - `${IFS}` / `$IFS$9`: `;e'c'h'o'${IFS}ar7k9z""_cmd9x;`
   - Tab (`%09` / `\t`) & Bash brace expansion: `;{printf,ar7k9z%s,_cmd9x};`
   - Input redirection `<` and env slicing: `${PATH:0:1}` -> `/`, `${LS_COLORS:10:1}`
2. **Command-Name & Keyword Bypasses:**
   - Empty quotes & backslashes: `e'c'h'o'`, `e"c"ho`, `\e\c\h\o`
   - Uninitialized variable splitting: `e${u}cho ar7k9z${u}_cmd9x`
   - Wildcard / globbing: `/b?n/e*o`, `/???/c?t`
   - ANSI-C hex/octal: `$'\x65\x63\x68\x6f'` (`echo`), `$'\151\144'`
   - Runtime Base64 decode pipe: `printf Y... | base64 -d | sh` (PowerShell: `-EncodedCommand`)
3. **Windows `cmd.exe` & PowerShell Obfuscation:**
   - Caret `^` insertion (`e^c^h^o`), `%COMSPEC%` / `%USERNAME%` env slicing (`%windir:~0,1%`), PowerShell subexpression `$(...)`, `Start-Sleep -Seconds 2`, `Invoke-WebRequest`.

---

## 3. Argument / Flag Injection (`CWE-88`, Non-Shell Sinks)

When `;`, `|`, and `${IFS}` fail cleanly, probe option flags on utility parameters (`repo`, `url`, `file`, `host`, `branch`, `args`):
1. Send negative control (`ar7k9z_ctrl`) confirming no CLI `usage:` / `unrecognized option` text appears.
2. Send `--help` and `--ar-invalid-flag-9x`. Usage banners or unknown-flag parser errors prove the target binary evaluates user values as CLI options.
3. Map confirmed binary to GTFOBins option vectors (`git -c`, `curl -o`/`--config`, `tar --checkpoint-action`, `rsync -e`, `ssh -o ProxyCommand`, `find -exec`).

---

## 4. Blind Channels (Time-Based & OOB)

- **Time-Based (Jitter-Resistant 3-Step Verification):** Only when baseline `< 0.8s`:
  1. Probe `;sleep 2;` / `;sleep${IFS}2;` / `;{sleep,2};` / `$(sleep 2)` / `& ping -n 3 127.0.0.1 >nul &` -> delay `>= max(1.8s, 3 * base)`.
  2. Immediately confirm **0-second control** (`;sleep 0;` / `ping -n 1`) runs `< threshold * 0.55`.
  3. Repeat 2s delay probe (`>= threshold`) to eliminate network jitter FPs.
- **Blind OOB (`ctx.oob.active`):** Send benign lookup tokens (`;curl${IFS}<oob_url>;`, `;nslookup${IFS}<oob_host>;`, `& nslookup <oob_host> &`) and correlate OOB callbacks without reading sensitive host data.

---

## Remediation
1. **Eliminate Shell Interpreters:** Pass argv lists directly to OS APIs (`subprocess.run([...], shell=False)`, Node `execFile`, Java `ProcessBuilder`), or replace CLI utilities with native language libraries.
2. **Prevent Argument Injection (`CWE-88`):** Insert `--` before positional user arguments (`git clone -- "$repo"`, `tar -xf archive.tar -- "$file"`) and reject leading hyphens (`value.startswith("-")`).
3. **Strict Input Allowlisting:** Validate hostnames, integers, or filenames against tight character allowlists rather than fragile character blacklists.
