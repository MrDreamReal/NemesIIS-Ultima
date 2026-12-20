# WinSxS Carrier Path Reference

The WinSxS directory name has a content-hash suffix that cannot be derived offline. The tool ships a table of known paths.

---

## Format

C:\Windows\WinSxS{arch}netfx4-aspnet_webadmin_b03f5f7f11d50a3a{ver}none{hash}\default.aspx
text


- `{arch}` — `amd64`, `x86`, `arm64`
- `{ver}` — .NET Framework build (e.g., `4.0.15912.0`)
- `{hash}` — content hash (16 hex chars, cannot be derived)

---

## Enumerating the local table

```bash
python3 nemesiis_ultima.py paths

Prints the built-in table and the try order.
Getting the path from a target

If you have code execution on the target:
powershell

Get-ChildItem C:\Windows\WinSxS -Directory -Filter *aspnet_webadmin* |
    Select-Object -ExpandProperty Name

From cmd:
cmd

dir C:\Windows\WinSxS\*aspnet_webadmin* /b

Compare against the tool's table. If missing, pass it explicitly:
bash

python3 nemesiis_ultima.py check -t http://TARGET --winsxs <name>

Or from a file:
bash

python3 nemesiis_ultima.py check -t http://TARGET --winsxs-file my_paths.txt

Testing a specific path
bash

python3 nemesiis_ultima.py check -t http://TARGET \
    --page-path "Windows/WinSxS/<dir>/default.aspx"

Bypasses enumeration.
Non-default pages

Some carriers are not default.aspx:

    msil_microsoft-windows-p..ccess-web.resources_... → logon.aspx (PowerShell Web Access)

    amd64_ram-site-... → Logon.aspx, RDP.aspx, files.aspx, Browser.aspx (RD Web Access)

Useful when the default.aspx carriers are patched or recompressed. The tool tries them after the default set.

Use --short-names on 2012 R2 with .NET 4.8 for the 8.3 short-name variants.
