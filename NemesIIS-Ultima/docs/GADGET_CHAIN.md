# The Three-Gadget Chain

Technical breakdown of CVE-2026-142748.

---

## Overview

The vulnerability is a chain of three independent bugs in IIS + .NET Framework.

Gadget A legacy path handling treats "..." as ".."
Gadget B cookieless session pointer dangling smuggles "\..\.." into PathInfo
Gadget C VBCodeGenerator doesn't escape filenames
text


---

## Gadget A — Legacy path handling

`FileUtil.IsSuspiciousPhysicalPath()` has two branches:

- **Strong branch** (path > 259 chars OR contains colon): checks `"\\.."` correctly
- **Weak branch** (short path, no colon): checks `".."` — treats `"..."` as `".."`

The exploit path forces the weak branch via the colon (Gadget B's `:` smuggled into the path). Once on the weak branch, `"..."` is accepted as `".."`.

**Enabled by default on .NET ≤ 4.6.2.** On 4.7+, `UseLegacyPathHandling` is `false` by default.

---

## Gadget B — Cookieless session pointer dangling

`aspnet_filter.dll` handles cookieless sessions using `savedQuery` pointer. When the URL contains `/(X(A))/`:

1. `/(X(A))/` marks the cookieless session token
2. The path after `/(X(A))/` is processed
3. `/..?` inside the path causes `savedQuery` to dangle — the filter's `PathInfo` gets the part after `/..` as path (not query)
4. This smuggles `\..\..\` into the physical path

`Request.Path` normalizes to `/` — so IIS's colon/length check passes.

**Prerequisite:** `aspnet_filter.dll` installed (comes with ASP.NET 4.x feature).

---

## Gadget C — VBCodeGenerator filename escape

When ASP.NET compiles a page, it generates:

```vb
#ExternalSource("C:\...\file.aspx", 1)

The filename comes from VBCodeGenerator.GenerateLinePragmaStart(). It does not escape the filename — it interpolates the path into the string literal.

The exploit path contains a Unicode right double quote U+201D (”). In VB.NET:
vb

#ExternalSource(".../file” , 1)
#If P=0
End Sub
Shared Sub New
...

The ” closes the string literal early. The rest becomes VB code:

    #If P=0 ... #End If — conditional compilation

    Shared Sub New — the ASP.NET page's static constructor

    The payload runs inside Shared Sub New, then ASP.NET raises its exception

The Shared Sub New runs before ASP.NET checks for the leading .. error. Even though the path raises an exception, the code already executed.

Prerequisite: The carrier file must be VB.NET-compilable. A DCS-compressed default.aspx (from WinSxS) has no language="cs" directive, so ASP.NET compiles it as VB.NET by default.
The carrier file

The vulnerable file is a DCS-compressed default.aspx from WinSxS:
text

C:\Windows\WinSxS\{arch}_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.{ver}_none_{hash}\default.aspx

    DCS format (header 44 43 53 01 = DCS\x01)

    No Language directive — ASP.NET compiles as VB.NET

    Not executable itself — a static file that ASP.NET compiles on first access

The directory hash depends on the .NET Framework build, Windows version, and architecture. The tool enumerates known paths.
Attack flow
text

1. GET /(X(A))/<VB_payload>/...*8/Windows/WinSxS/<dir>/default.aspx/s*42/..?\..*14?x

2. Gadget B: /(X(A))/ starts cookieless filter, /..? creates dangling pointer
3. Gadget A: Request.Path normalizes to "/" (bypass), PathInfo keeps full traversal
4. Gadget C: VBCodeGenerator generates #ExternalSource with the payload
5. VB.NET compiles the file. The ” in the filename closes the string early.
6. Shared Sub New runs the injected code (writes marker, executes command)
7. ASP.NET raises the "leading .." exception. 500 returned.
8. The code already ran.

Fixed version

The December 2026 .NET Framework CU fixes the escaping in VBCodeGenerator — the filename is now escaped before interpolation into #ExternalSource. This breaks Gadget C.

Pre-fix builds:

    4.8.1: < 4.8.9366.0 (with OS-dependent window on Windows 11 26H2 requiring .10011)

    4.8: < 4.8.4813.0

    4.7: < 4.7.4152.0

    3.5: < 2.0.50727.9192 (OS-dependent)

Check with:
bash

python3 nemesiis_ultima.py audit -t http://TARGET

References

    Searchlight Cyber — technical analysis of CVE-2026-142748

    NVD — https://nvd.nist.gov/vuln/detail/CVE-2026-142748

    MSRC — December 2026 .NET Framework security update
    
