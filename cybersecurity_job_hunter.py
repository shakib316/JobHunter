#!/usr/bin/env python3
"""CyberJobHunter: scheduled discovery, enrichment, scoring and JSON/CSV publishing."""
from __future__ import annotations
import csv, json, re, time, hashlib, html
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse, urlencode, parse_qs, unquote, urljoin
import xml.etree.ElementTree as ET
import requests
from bs4 import BeautifulSoup
from ddgs import DDGS

ROOT=Path(__file__).resolve().parent
DOCS=ROOT/"docs"; DATA=DOCS/"data"; ARCHIVE=DATA/"archive"
MAX_RESULTS=15
HEADERS={"User-Agent":"Mozilla/5.0 (compatible; CyberJobHunter/2.0; +https://github.com/shakib316/JobHunter)"}
VENDORS=["Palo Alto Networks","CrowdStrike","Microsoft Security","Google Cloud Security","SentinelOne","Darktrace","Fortinet","Cisco Security","Check Point Software","IBM Security","Zscaler","Vectra AI","CyberArk","Okta","Cloudflare","Proofpoint","Trellix","Sophos","Rapid7","Elastic","Arctic Wolf","ReliaQuest","Exabeam","Securonix","Abnormal Security","Recorded Future","Tenable","Qualys","Wiz","Akamai","Bitdefender","Trend Micro","BlackBerry Cylance","Cybereason","eSentire","Huntress","Expel","Dropzone AI","Torq","Simbian","Prophet Security","Radiant Security","Stellar Cyber","Lakera","Protect AI","HiddenLayer","Mindgard","Robust Intelligence","Netskope","SparkCognition"]
GCCS=["Deutsche Börse Group","Vanguard","Charles Schwab","UBS","HSBC","Voya Financial","T-Mobile","DoorDash","Billtrust","Sanofi","JLL","Acumatica","Blackbaud","Regeneron","Amgen","Eli Lilly","Citizens Financial Group","Nationwide","HCA Healthcare","Western Union","Costco","Marriott","DAZN","Agilent","McDonald's","Micron","Mattel","S&P Global","State Street","Wells Fargo","Synchrony","Salesforce","Google","Amazon","Microsoft"]
ROLES=["security engineer","cybersecurity engineer","cyber security engineer","senior security engineer","staff security engineer","security platform engineer","security infrastructure engineer","siem engineer","soar engineer","detection engineer","detection and response engineer","security content engineer","security analytics engineer","threat detection engineer","security automation engineer","security operations engineer","soc engineer","soc analyst","security analyst","incident response engineer","threat hunter","cloud security engineer","cloud security analyst","security architect","product security engineer","application security engineer","devsecops engineer","security consultant","security lead","cyber security lead","security engineering manager","ai security engineer"]
SKILLS=["Google SecOps","Chronicle","Splunk","Splunk ES","SOAR","SIEM","YARA-L","BindPlane","Cribl","Microsoft Sentinel","CrowdStrike","NG SIEM","detection engineering","detection rules","incident response","log ingestion","log parsing","normalization","alert tuning","vulnerability management","cloud infrastructure","cloud security","threat hunting","AWS","Azure","GCP","KQL","Python","EDR","XDR","Kubernetes"]
LOCATIONS=["Remote","Hyderabad","Gurugram","Gurgaon","Delhi","Noida"]
HYDERABAD_WATCHLIST=[
    ("Providence India","Lead Cybersecurity Engineer / SIEM Lead Engineer","Hyderabad, Telangana, India","https://in.linkedin.com/jobs/view/lead-cybersecurity-engineer-at-providence-india-4412775180","LinkedIn","Not specified","LinkedIn listing surfaced 22 Nov 2026; confirm active status and full requirements."),
    ("HCLTech","Track Manager - Security Investigations, SIEM","Hyderabad, Telangana, India","https://careers.hcltech.com/job/Track-Manager-Security-Investigations%2C-SIEM/175830-en_US/","Employer careers","Not specified","HCLTech employer careers listing; confirm active status and experience requirements."),
    ("S&P Global","Threat Detection Engineer","Hyderabad, Telangana, India","https://careers.spglobal.com/jobs/332493?lang=en-us","Employer careers","5+ years","S&P Global employer careers listing; confirm active status and full requirements."),
    ("Vanguard","AI Investigations & Enforcement Analyst","Hyderabad, Telangana, India","https://www.vanguardjobs.com/job/24102457/ai-investigations-enforcement-analyst-hyderabad-in/","Employer careers","5+ years","Official Vanguard vacancy; posted 27 Nov 2026; security investigations, telemetry correlation and response."),
    ("Vanguard","Cloud Security Engineer, Specialist - AWS Cloud Engineer","Hyderabad, Telangana, India","https://www.vanguardjobs.com/job/24253590/cloud-security-engineer-specialist-aws-cloud-engineer-es-f-hyderabad-in/","Employer careers","5+ years","Official Vanguard vacancy; posted 25 Nov 2026; AWS/Azure cloud security, SIEM and incident response."),
    ("Vanguard","Cloud Security Engineer, Specialist - IAM AWS Cloud Java","Hyderabad, Telangana, India","https://www.vanguardjobs.com/job/24231072/cloud-security-engineer-specialist-iam-aws-cloud-java-hyderabad-in/","Employer careers","Not specified","Official Vanguard vacancy; posted 19 Nov 2026; cloud security platform and IAM."),
    ("S&P Global","Network Security Engineer","Hyderabad, Telangana, India","https://careers.spglobal.com/jobs/332726?lang=en-us","Employer careers","7+ years","Official S&P Global vacancy; posted 5 Nov 2026; enterprise firewalls, VPN, segmentation and incident response."),

]
BAD=re.compile(r"documentation|product overview|pricing|course|certification|tutorial|complete guide|how[- ]to|interview questions|salary guide|what is |definition|career opportunities|job portal|job search|open positions|job openings|announces intent to acquire|acquisition|press release|news release|launch(?:es|ed)? (?:a |the )?(?:new )?(?:technology|innovation|security) (?:center|centre|platform)|innovation center|technology center|linkedin\\.com/(in|company)/",re.I)
def clean(s): return re.sub(r"\s+"," ",str(s or "")).strip()
def format_posted_date(value):
    """Normalize source-provided dates without guessing missing publication dates."""
    if value in (None, "", "Not specified"): return "Not specified"
    try:
        if isinstance(value, (int, float)) or (isinstance(value, str) and value.strip().isdigit()):
            stamp=float(value)
            if stamp > 10_000_000_000: stamp /= 1000
            if stamp > 0: return datetime.fromtimestamp(stamp, timezone.utc).strftime("%Y-%m-%d")
    except (ValueError, OverflowError, OSError): pass
    raw=clean(value)
    try:
        parsed=datetime.fromisoformat(raw.replace("Z","+00:00"))
        return parsed.date().isoformat()
    except ValueError: pass
    for fmt in ("%Y-%m-%d","%d %b %Y","%b %d, %Y","%d/%m/%Y"):
        try: return datetime.strptime(raw[:32],fmt).date().isoformat()
        except ValueError: continue
    return "Not specified"

def concise(text, limit=260):
    text=clean(BeautifulSoup(str(text or ""), "html.parser").get_text(" ", strip=True))
    if len(text)<=limit: return text
    return text[:limit].rsplit(" ",1)[0].rstrip(" ,;:-")+"…"
def normalize_salary(value):
    value=clean(value)
    if not value or value.lower() in {"none","null","0","0.0","not disclosed","not specified"}: return "Not disclosed"
    if "monetaryamount" in value.lower() or "quantitativevalue" in value.lower():
        try:
            obj=json.loads(value); vals=[]
            def walk(node):
                if isinstance(node,dict):
                    for k,v in node.items():
                        if k.lower() in {"value","minvalue","maxvalue"} and isinstance(v,(int,float)) and v>0: vals.append(v)
                        walk(v)
                elif isinstance(node,list):
                    for v in node: walk(v)
            walk(obj)
            if vals: return "–".join(f"{v:g}" for v in vals[:2])
        except Exception: pass
        return "Not disclosed"
    if re.search(r"(?:₹|INR|USD|US\$|\$)\s?0(?:\.0+)?\b",value,re.I): return "Not disclosed"
    return value
GENERIC_PAGE=re.compile(r"^\s*\d+\s+.*\b(?:jobs?|vacancies)\b.*\b20\d{2}\b",re.I)
REMOTE_RESTRICTED_CITIES = ["Pune","Baroda","Vadodara","Mumbai","Bengaluru","Bangalore","Chennai","Kolkata","Ahmedabad","Jaipur","Kochi","Indore","Bhopal","Nagpur","Lucknow","Chandigarh","Coimbatore","Mysuru","Mysore","Surat","Gurugram","Gurgaon","Delhi","Noida","Hyderabad"]
def location_allowed(location, description=""):
    loc=clean(location).lower()
    desc=clean(description)
    if re.search(r"\b(?:remote|work from anywhere)\s*(?:in|within|from)?\s*india\b|\bindia[- ]based remote\b",loc+" "+desc,re.I): return True
    allowed_cities=r"hyderabad|gurugram|gurgaon|delhi|new delhi|noida"
    # Keep multi-location roles if at least one location matches the user's list.
    if re.search(rf"\b(?:{allowed_cities})\b",loc,re.I): return True
    # Explicit Pan-India / All-India listings are eligible; generic "India" alone is not.
    pan_india=r"\b(?:pan[ -]?india|all[ -]?india|across india|anywhere in india|india[ -]wide|multiple locations across india|open across india)\b"
    if re.search(pan_india,loc+" "+desc,re.I): return True
    if not re.search(r"\b(remote|worldwide|anywhere|global|open to all|all countries)\b",loc,re.I): return False
    if re.search(r"not confirmed|unconfirmed|eligibility unknown",loc,re.I): return False
    # A remote label restricted to another city is not eligible for this search.
    explicit=re.search(r"(?:location|work location|job location)\s*:\s*(?:fully\s+)?remote\s*[-–—:]\s*([^.;]+)",desc,re.I)
    remote_tail=explicit.group(1) if explicit else loc
    if re.search(r"\b(?:Pune|Baroda|Vadodara|Mumbai|Bengaluru|Bangalore|Chennai|Kolkata|Ahmedabad|Jaipur|Kochi|Indore|Bhopal|Nagpur|Lucknow|Chandigarh|Coimbatore|Mysuru|Mysore|Surat)\b",remote_tail,re.I):
        return False
    return bool(re.search(r"\b(?:India|worldwide|anywhere|global|all countries|open to all)\b",loc,re.I) or re.search(r"\b(?:worldwide|anywhere|global|all countries|open to all)\b",remote_tail,re.I))
def is_security_job_title(title):
    """Require a genuine security job function in the title, not incidental article mentions."""
    title=clean(title).lower()
    if not title or BAD.search(title): return False
    security=r"(?:security|cybersecurity|cyber\\s+security|infosec|siem|soar|soc|threat|detection|incident response|devsecops)"
    role=r"(?:engineer|architect|analyst|consultant|specialist|manager|lead|director|administrator|investigator|officer|operations|operator|researcher|advisor|adviser|hunter|responder|coordinator|principal|associate)"
    return bool(re.search(security,title,re.I) and re.search(role,title,re.I))

def quality_exclusion_reason(item, today):
    """Hard exclusions for non-vacancies, stale unverified pages and closed roles."""
    title=item.get("title","")
    if not is_security_job_title(title):
        return "Title does not identify a security job role"
    path=urlparse(item.get("url","")).path.lower()
    if re.search(r"/(?:news(?:-releases?)?|press(?:-releases?)?|blogs?|articles?|insights|announcements?)(?:/|$)",path):
        return "News, press release or editorial page"
    status=str(item.get("page_status","")).lower()
    if re.search(r"http (?:404|410)",status):
        return "Vacancy page unavailable"
    if item.get("page_closed"):
        return "Vacancy page indicates the role is closed or filled"
    valid=item.get("valid_through","")
    try:
        if valid and valid!="Not specified" and datetime.fromisoformat(valid[:10]).date()<today:
            return "Vacancy closing date has passed"
    except ValueError:
        pass
    posted=item.get("date_posted","")
    try:
        posted_date=datetime.strptime(posted[:10],"%Y-%m-%d").date()
        age=(today-posted_date).days
        has_future_close=False
        try: has_future_close=bool(valid and valid!="Not specified" and datetime.fromisoformat(valid[:10]).date()>=today)
        except ValueError: pass
        trusted_feed=item.get("source_name")=="Himalayas" and item.get("page_status")=="Listed in Himalayas API"
        if age>45 and not item.get("structured_jobposting_found") and not has_future_close and not trusted_feed:
            return f"Stale listing ({age} days old) without current vacancy metadata"
    except (TypeError,ValueError):
        pass
    return ""

def valid_search_hit(title,url):
    title=clean(title); path=urlparse(url).path.lower().rstrip("/")
    if not title or GENERIC_PAGE.search(title) or re.search(r"\b(?:jobs?|vacancies)\s+(?:in|for|at)\b",title,re.I): return False
    if re.search(r"^(?:hyderabad|india|remote|gurugram|gurgaon|delhi|noida)\s*\|\s*.+\s+careers$",title,re.I): return False
    if re.search(r"/(?:jobs?|careers?|search|job-search|job-categories|category)(?:/(?:technology|engineering|security|search|openings|all))?$",path): return False
    if re.search(r"/(?:blogs?|news(?:-releases?)?|press(?:-releases?)?|articles?|insights|announcements?|company|about)(?:/|$)",path): return False
    if re.search(r"(?:jobs-in-|job-search|search-results|category=|/category/)",path): return False
    return True
def search_queries():
    # One canonical employer entry per configured company. Query variants are
    # generated separately so coverage counts employers, not query strings.
    qs=[]
    seen=set()
    for employer in VENDORS+GCCS:
        key=norm_company(employer)
        if key in seen: continue
        seen.add(key)
        qs.append((employer, f'"{employer}" cybersecurity careers jobs India Hyderabad remote'))
    return qs

def employer_search_variants(employer):
    """High-recall role families; one narrow query must not stand in for coverage."""
    return [
        f'"{employer}" (security engineer OR cybersecurity engineer OR information security engineer OR application security OR product security) (Hyderabad OR India OR remote) (jobs OR careers)',
        f'"{employer}" (SIEM OR SOAR OR Splunk OR Chronicle OR SOC OR security operations OR detection engineer OR incident response) (Hyderabad OR India OR remote) (jobs OR careers)',
        f'"{employer}" (cloud security OR IAM OR identity security OR threat prevention OR threat detection OR cyber defense OR vulnerability management OR DevSecOps) (Hyderabad OR India OR remote) (jobs OR careers)',
    ]

def broad_search_queries():
    return [
        ("New Hyderabad GCCs",'new GCC Hyderabad 2026 cybersecurity security engineer SIEM SOAR jobs'),
        ("New Hyderabad GCCs",'Hyderabad global capability centre expansion information security careers 2026'),
        ("Delhi NCR discovery",'Delhi OR Gurgaon OR Gurugram OR Noida security engineer SIEM SOAR detection engineer cybersecurity jobs'),
        ("Delhi NCR GCC discovery",'Delhi NCR Gurgaon Gurugram Noida GCC security operations SIEM SOAR detection careers'),
        ("Hyderabad discovery",'Hyderabad security engineer cloud security SIEM SOAR jobs'),
        ("Pan-India discovery",'"Pan India" OR "All India" security engineer SIEM SOAR detection jobs')
    ]

def bing_rss_search(session, query, timeout=8):
    response=session.get("https://www.bing.com/search",params={"q":query,"format":"rss"},timeout=timeout)
    response.raise_for_status()
    try:
        root=ET.fromstring(response.content)
    except ET.ParseError:
        return []
    out=[]
    for item in root.findall(".//item"):
        title=clean(item.findtext("title"))
        url=clean(item.findtext("link"))
        snippet=clean(item.findtext("description"))
        if title and url:
            out.append({"title":title,"href":url,"body":snippet})
    return out

def duckduckgo_html_search(session, query, timeout=8):
    response=session.get("https://html.duckduckgo.com/html/",params={"q":query},timeout=timeout)
    response.raise_for_status()
    soup=BeautifulSoup(response.text,"html.parser")
    out=[]
    for anchor in soup.select("a.result__a"):
        href=clean(anchor.get("href"))
        if not href: continue
        parsed=parse_qs(urlparse(href).query)
        href=unquote(parsed.get("uddg",[href])[0])
        parent=anchor.find_parent(class_="result")
        snippet=clean(parent.select_one(".result__snippet").get_text(" ",strip=True)) if parent and parent.select_one(".result__snippet") else ""
        title=clean(anchor.get_text(" ",strip=True))
        if title and href.startswith("http"):
            out.append({"title":title,"href":href,"body":snippet})
    return out

def api_row(title, company, location, url, description="", salary="Not disclosed", source="API"):
    title=clean(title); url=clean(url); location=clean(location)
    if not title or not url or BAD.search(title+" "+url): return None
    # Require an actual security vacancy title; security-related article content is insufficient.
    if not is_security_job_title(title): return None
    # This dashboard prioritises India. Accept explicitly India-based roles and truly worldwide remote roles;
    # do not label US/Europe-only vacancies as "Remote India".
    loc=location.lower()
    # Only the six requested location buckets are eligible; generic India and other cities are excluded.
    allowed=location_allowed(location,description)
    if not allowed: return None
    return {"title":title,"url":url,"snippet":clean(description)[:4500],"target_employer":clean(company) or "API discovery","search_query":source,"api_company":clean(company),"api_location":location or "Not specified","api_salary":clean(salary) or "Not disclosed","discovery_source":source}

def discover():
    rows={}; health={}
    def add(row):
        if not row: return
        key=row["url"].split("?")[0].rstrip("/").lower()
        rows.setdefault(key,row)
    # Public job feeds; each source is isolated so one outage cannot stop discovery.
    feeds=[
      ("RemoteOK","https://remoteok.com/api",lambda j: api_row(j.get("position"),j.get("company"),j.get("location") or "Remote",j.get("url"),j.get("description") or " ".join(j.get("tags") or []),j.get("salary") or "Not disclosed","RemoteOK")),
      ("Arbeitnow","https://www.arbeitnow.com/api/job-board-api?page=1",lambda j: api_row(j.get("title"),j.get("company_name"),j.get("location") or ("Remote" if j.get("remote") else ""),j.get("url"),j.get("description") or "", "Not disclosed","Arbeitnow")),
      ("Jobicy","https://jobicy.com/api/v2/remote-jobs?count=50&tag=security",lambda j: api_row(j.get("jobTitle"),j.get("companyName"),j.get("candidateRequiredLocation") or j.get("jobGeo") or "",j.get("url"),j.get("jobDescription") or "",j.get("annualSalaryTo") or "Not disclosed","Jobicy")),
      ("Remotive","https://remotive.com/api/remote-jobs?search=security&limit=50",lambda j: api_row(j.get("title"),j.get("company_name"),j.get("candidate_required_location") or "Remote",j.get("url"),j.get("description") or "",j.get("salary") or "Not disclosed","Remotive"))
    ]
    session=requests.Session(); session.headers.update(HEADERS)
    for name,url,mapper in feeds:
        try:
            response=session.get(url,timeout=18); response.raise_for_status(); body=response.json()
            items=body if isinstance(body,list) else body.get("data",body.get("jobs",[]))
            count=0
            for item in items:
                row=mapper(item)
                if row: add(row); count+=1
            health[name]={"status":"ok","matching_jobs":count}
        except Exception as e:
            health[name]={"status":"error","error":str(e)[:220]}
            print(f"Source {name} failed: {str(e)[:180]}")
    # Himalayas public remote-jobs API: India-filtered search; keep its application link unchanged.
    try:
        queries_h=["security engineer","security operations","SIEM","SOAR","detection engineer","incident response"]
        hcount=0
        for term in queries_h:
            params=urlencode({"q":term,"country":"IN","sort":"recent","page":1})
            response=session.get("https://himalayas.app/jobs/api/search?"+params,timeout=18)
            response.raise_for_status()
            body=response.json()
            items=body.get("jobs",body.get("results",[])) if isinstance(body,dict) else []
            for item in items:
                title=clean(item.get("title")); company=clean(item.get("companyName"))
                desc_html=str(item.get("description") or item.get("excerpt") or "")
                desc_soup=BeautifulSoup(desc_html,"html.parser")
                desc=desc_soup.get_text(" ",strip=True)
                bullets=[clean(node.get_text(" ",strip=True)) for node in desc_soup.find_all("li") if clean(node.get_text(" ",strip=True))]
                restrictions=item.get("locationRestrictions") or []
                location="Remote India" if restrictions else "Remote India (worldwide eligible)"
                guid=clean(item.get("guid"))
                source_url=guid if guid.startswith("http") else ("https://himalayas.app"+(guid if guid.startswith("/") else "/"+guid) if guid else "")
                apply_link=clean(item.get("applicationLink"))
                if not source_url or not apply_link: continue
                expiry=item.get("expiryDate")
                if expiry:
                    try:
                        if float(expiry)<time.time(): continue
                    except (TypeError,ValueError): pass
                salary="Not disclosed"
                if item.get("minSalary") is not None or item.get("maxSalary") is not None:
                    currency=clean(item.get("currency") or "")
                    lo=item.get("minSalary"); hi=item.get("maxSalary")
                    amount=(str(lo) if lo is not None else "")+("–"+str(hi) if hi is not None and hi!=lo else "")
                    salary=clean(currency+" "+amount+" / "+clean(item.get("salaryPeriod") or "annual"))
                row=api_row(title,company,location,source_url,desc,salary,"Himalayas")
                if not row: continue
                row.update({"snippet":desc[:4500],"api_bullets":bullets,"apply_url":apply_link,"source_url":source_url,"source_name":"Himalayas","api_employment_type":item.get("employmentType") or "Not specified","api_date_posted":item.get("pubDate"),"api_valid_through":expiry})
                add(row); hcount+=1
        hcount=sum(1 for x in rows.values() if x.get("discovery_source")=="Himalayas")
        health["Himalayas"]={"status":"ok","matching_jobs":hcount,"note":"India-filtered remote listings; source listing and employer application links are labelled separately."}
    except Exception as e:
        health["Himalayas"]={"status":"error","error":str(e)[:220]}
        print("Source Himalayas failed:",str(e)[:180])
    # Direct Hyderabad employer-page watchlist complements remote-only feeds.
    watch_count=0
    for company,title,location,url,source,experience,note in HYDERABAD_WATCHLIST:
        row=api_row(title,company,location,url,"Hyderabad security engineering opportunity; full role details are fetched from the listing.","Not disclosed",source)
        if not row: continue
        row.update({"source_url":url,"source_name":source,"api_experience":experience,"apply_url":url,"verification_note":note})
        add(row); watch_count+=1
    health["Hyderabad employer watchlist"]={"status":"configured","matching_jobs":watch_count,"note":"Direct Hyderabad listings are re-fetched and enriched each scheduled run."}
    # Regression-backed official vacancies found during the independent employer audit.
    # These are re-fetched during enrichment every run; stale/removed pages are excluded
    # by the normal active-status checks rather than being treated as permanent vacancies.
    official_audit_seeds=[
        ("Synchrony","Analyst, HPA Monitoring Analyst, Information Security (L9)","Hyderabad, Delhi, Bengaluru, Mumbai, Kolkata, India",
         "https://www.synchronycareers.com/en/job/hyderabad/analyst-hpa-monitoring-analyst-information-security-l9/49398/101981576464",
         "Official employer careers","Up to 7 years","Splunk, privileged access monitoring, IAM/PAM security investigations; posted 24 Nov 2026."),
        ("HSBC","Cyber Threat Prevention, Senior Associate Director, Cybersecurity","Hyderabad, Telangana, India",
         "https://apply.careers.hsbc.com/job/Hyderabad-CYBER-THREAT-PREVENTION%2C-SR-ASSO-DIRECTOR%2C-CYBERSECURITY-TG-500032/1378788857/",
         "Official employer careers","Not specified","Cyber threat prevention, SIEM/log management, EDR policy tuning; closing date shown as 2 Dec 2026."),
        ("Wells Fargo","Senior Information Security Engineer","Hyderabad, Telangana, India",
         "https://www.wellsfargojobs.com/en/jobs/r-564930/senior-information-security-engineer/",
         "Official employer careers","4+ years","Security engineering, incident response, log review, automation; posting end date 20 Dec 2026."),
    ]
    audit_seed_count=0
    for company,title,location,url,source,experience,note in official_audit_seeds:
        row=api_row(title,company,location,url,note,"Not disclosed",source)
        if row:
            row.update({"source_url":url,"source_name":source,"api_experience":experience,
                        "apply_url":url,"verification_note":note,"audit_regression_seed":True})
            add(row); audit_seed_count+=1
    health["Official audit regression seeds"]={"status":"configured","matching_jobs":audit_seed_count,
        "note":"Known official employer vacancies are re-fetched each run; expired or removed postings are excluded."}
    # Search all configured employers with two independent providers in a bounded
    # global queue. Do not serially wait employer-by-employer or run slow fallback
    # backends for every empty query: that made a full run take tens of minutes.
    employer_coverage=[]
    broad_coverage=[]
    all_queries=search_queries()
    primary_providers=["Bing RSS","DDGS Metasearch"]
    provider_counts_global={p:0 for p in primary_providers}
    provider_errors_global=[]
    backend_probe={"status":"pending","providers":primary_providers,"attempts":[]}
    def run_provider(provider, query):
        if provider=="Bing RSS":
            local_session=requests.Session()
            local_session.headers.update(HEADERS)
            return bing_rss_search(local_session,query,timeout=8)
        # Use DDGS metasearch (its selected backend may fall back across engines).
        # Retry one transient transport failure; genuine empty results are not retried.
        for attempt in range(2):
            try:
                with DDGS(timeout=8) as search_client:
                    return list(search_client.text(query,max_results=10,region="in-en",backend="google") or [])
            except Exception as exc:
                if attempt or "no results found" in str(exc).lower(): raise
    tasks=[]
    query_by_company={}
    for employer,_ in all_queries:
        variants=employer_search_variants(employer)
        query_by_company[employer]=variants
        for q in variants:
            for provider in primary_providers:
                tasks.append(("employer",employer,q,provider))
    broad_tasks=[]
    for label,q in broad_search_queries():
        for provider in primary_providers:
            tasks.append(("broad",label,q,provider))
    results_by_key={}
    # Keep provider concurrency bounded: DDGS can fan out to multiple engines,
    # and excessive parallel HTTP/2 sessions trigger connection resets.
    # Eight workers retain parallel discovery while reducing upstream pressure.
    with ThreadPoolExecutor(max_workers=8) as pool:
        future_map={pool.submit(run_provider,provider,q):(kind,label,q,provider)
                    for kind,label,q,provider in tasks}
        for future in as_completed(future_map):
            kind,label,q,provider=future_map[future]
            key=(kind,label)
            bucket=results_by_key.setdefault(key,{"hits":[],"counts":{},"errors":[],"providers":[],"query_hits":set()})
            bucket["providers"].append(provider)
            try:
                found=future.result()
                bucket["counts"][provider]=bucket["counts"].get(provider,0)+len(found)
                if found: bucket["query_hits"].add(q)
                bucket["hits"].extend(found)
                provider_counts_global[provider]+=len(found)
            except Exception as search_error:
                message=str(search_error)[:180]
                bucket["counts"][provider]=0
                if "no results found" not in message.lower():
                    bucket["errors"].append(provider+": "+message)
                    provider_errors_global.append(provider+": "+message)
    backend_probe={"status":"ok" if any(provider_counts_global.values()) else "no_results",
                   "providers":primary_providers,
                   "provider_result_counts":provider_counts_global,
                   "provider_errors":list(dict.fromkeys(provider_errors_global))[:12],
                   "note":"Bing RSS and DDGS Metasearch are independently attempted for every employer and broad query."}
    for employer,_ in all_queries:
        category="Cybersecurity vendor" if employer in VENDORS else "GCC"
        bucket=results_by_key.get(("employer",employer),{"hits":[],"counts":{},"errors":[],"providers":[]})
        collected={}
        for hit in bucket["hits"]:
            hit_url=clean(hit.get("href") or hit.get("url"))
            if hit_url: collected.setdefault(hit_url.split("?")[0].rstrip("/").lower(),hit)
        matched=0
        for hit in collected.values():
            url=clean(hit.get("href") or hit.get("url"))
            title=clean(hit.get("title"))
            snippet=clean(hit.get("body") or hit.get("snippet"))
            if not url or not title or BAD.search(title+" "+url) or not valid_search_hit(title,url): continue
            role_signal=r"security|cyber|infosec|information security|siem|soar|splunk|chronicle|detection|threat|incident response|soc|devsecops|identity|iam|vulnerability|cyber defense|cyber defence"
            if not re.search(role_signal,title,re.I): continue
            if not re.search(role_signal,title+" "+snippet,re.I): continue
            add({"title":title,"url":url,"snippet":snippet,"target_employer":employer,
                 "search_query":" | ".join(query_by_company[employer]),"api_location":"Not specified",
                 "search_query_location":"India priority; full page location check",
                 "discovery_source":"Employer search",
                 "search_providers":list(dict.fromkeys(bucket["providers"]))})
            matched+=1
        seen=len(collected)
        errors=list(dict.fromkeys(bucket["errors"]))
        status="match" if matched else ("partial" if errors else ("no_results_returned" if seen==0 else "results_filtered_out"))
        employer_coverage.append({"company":employer,"category":category,"status":status,
            "queries_attempted":len(query_by_company[employer]),"queries_with_results":len(bucket.get("query_hits",set())),
            "results_seen":seen,"candidate_links":matched,"matching_jobs":matched,
            "provider_result_counts":bucket["counts"],"provider_errors":errors[:8],
            "error":"; ".join(errors)[:500],"backends_tested":primary_providers})
    for label,q in broad_search_queries():
        bucket=results_by_key.get(("broad",label),{"hits":[],"counts":{},"errors":[],"providers":[]})
        seen=len(bucket["hits"]); matched=0
        for hit in bucket["hits"]:
            url=clean(hit.get("href") or hit.get("url"))
            title=clean(hit.get("title"))
            snippet=clean(hit.get("body") or hit.get("snippet"))
            if not url or not title or BAD.search(title+" "+url) or not valid_search_hit(title,url): continue
            if not re.search(r"security|cyber|siem|soar|detection|threat|incident|soc|devsecops",title+" "+snippet,re.I): continue
            add({"title":title,"url":url,"snippet":snippet,"target_employer":label,
                 "search_query":q,"api_location":"Not specified",
                 "search_query_location":"India priority; full page location check",
                 "discovery_source":"Broad search",
                 "search_providers":list(dict.fromkeys(bucket["providers"]))})
            matched+=1
        errors=list(dict.fromkeys(bucket["errors"]))
        broad_coverage.append({"query":label,"status":"error" if errors else ("match" if matched else ("no_results_returned" if seen==0 else "results_filtered_out")),
            "results_seen":seen,"matching_jobs":matched,"provider_result_counts":bucket["counts"],
            "provider_errors":errors[:6],"backends_tested":primary_providers})
    unique_coverage={norm_company(x["company"]):x for x in employer_coverage}
    employer_coverage=list(unique_coverage.values())
    checked=len(employer_coverage)
    companies_with_provider_errors=sum(1 for x in employer_coverage if x.get("provider_errors"))
    raw_seen=sum(x["results_seen"] for x in employer_coverage)
    providers_used=primary_providers
    health["Employer-by-employer search"]={"status":"ok" if checked==len(all_queries) and not provider_errors_global else "partial",
        "companies_configured":len(all_queries),"companies_checked":checked,"companies_with_provider_errors":companies_with_provider_errors,
        "companies_with_matches":sum(1 for x in employer_coverage if x["matching_jobs"]),
        "candidate_links":sum(x["matching_jobs"] for x in employer_coverage),
        "matching_jobs":sum(x["matching_jobs"] for x in employer_coverage),"raw_results_seen":raw_seen,
        "providers_used":providers_used,"primary_providers_required":primary_providers,
        "provider_result_counts":provider_counts_global,"backend_probe":backend_probe,
        "note":"Bing RSS and DDGS Metasearch are independently attempted for every employer. Candidate links are leads, not verified vacancies; no results is not proof of no vacancy."}
    health["Employer metasearch"]={"status":"ok" if checked==len(all_queries) and not provider_errors_global else "partial",
        "raw_results_seen":raw_seen,"candidate_links":sum(x["matching_jobs"] for x in employer_coverage),
        "matching_jobs":sum(x["matching_jobs"] for x in employer_coverage),
        "queries_attempted":len(employer_coverage),"providers_used":providers_used,
        "provider_result_counts":provider_counts_global,"backend_probe":backend_probe}
    health["Broad market discovery"]={"status":"ok" if all(x["status"] not in {"error"} for x in broad_coverage) else "partial",
        "queries_attempted":len(broad_coverage),"raw_results_seen":sum(x["results_seen"] for x in broad_coverage),
        "matching_jobs":sum(x["matching_jobs"] for x in broad_coverage),"providers_used":providers_used}
    health["_broad_coverage"]=broad_coverage
    health["_employer_coverage"]=employer_coverage
    print("Source health:",json.dumps({k:v for k,v in health.items() if k!="_employer_coverage"},ensure_ascii=False))
    return list(rows.values()),health

def norm_company(value):
    value=clean(value).lower().replace("&"," and ")
    return re.sub(r"[^a-z0-9]","",value)
def company_classification(result):
    actual=norm_company(result.get("company",""))
    target=norm_company(result.get("target_employer",""))
    tracked={norm_company(v):v for v in VENDORS+GCCS}
    aliases={"microsoft":"Microsoft Security","google":"Google","googlecloud":"Google Cloud Security","deutscheborse":"Deutsche Börse Group","spglobal":"S&P Global","crowdstrikeinc":"CrowdStrike","paloaltonetworksinc":"Palo Alto Networks"}
    actual_match=tracked.get(actual) or aliases.get(actual)
    target_match=tracked.get(target) or aliases.get(target)
    watch={norm_company(x[0]):x[0] for x in HYDERABAD_WATCHLIST}
    watch_match=watch.get(actual) or watch.get(target)
    if actual_match:
        return {"company_tracking":"Tracked company","tracked_company":True,"tracked_company_name":actual_match,"watchlist_company":bool(watch_match)}
    if target_match:
        return {"company_tracking":"Tracked target · employer unverified","tracked_company":True,"tracked_company_name":target_match,"watchlist_company":bool(watch_match)}
    if watch_match:
        return {"company_tracking":"Hyderabad watchlist","tracked_company":False,"tracked_company_name":"","watchlist_company":True}
    return {"company_tracking":"External discovery","tracked_company":False,"tracked_company_name":"","watchlist_company":False}

def employer_identity_matches(actual, target):
    actual_key=norm_company(actual)
    target_key=norm_company(target)
    if not actual_key or not target_key: return False
    aliases={
        "microsoftsecurity":"microsoft","microsoft":"microsoftsecurity",
        "googlecloudsecurity":"google","googlecloud":"google",
        "deutscheborsegroup":"deutscheborse","deutscheborse":"deutscheborsegroup",
        "spglobal":"spglobalinc","spglobalinc":"spglobal",
        "paloaltonetworks":"paloaltonetworksinc","paloaltonetworksinc":"paloaltonetworks",
        "crowdstrike":"crowdstrikeinc","crowdstrikeinc":"crowdstrike",
        "securonix":"securonixinc","securonixinc":"securonix",
        "fortinet":"fortinetinc","fortinetinc":"fortinet",
        "cloudflare":"cloudflareinc","cloudflareinc":"cloudflare"
    }
    if actual_key==target_key or aliases.get(actual_key)==target_key or aliases.get(target_key)==actual_key: return True
    # Ignore common legal suffixes and business-unit descriptors while requiring
    # all remaining identity tokens to agree (e.g. "S&P Global Inc." vs "S&P Global").
    ignored={"inc","incorporated","llc","ltd","limited","plc","corp","corporation","company","co","group","holdings","the","security","cloud","ag","se","gmbh","sa","bv","nv","pte","pvt","private","systems","technologies","technology"}
    actual_tokens={t for t in re.findall(r"[a-z0-9]+",clean(actual).lower()) if t not in ignored}
    target_tokens={t for t in re.findall(r"[a-z0-9]+",clean(target).lower()) if t not in ignored}
    return bool(actual_tokens and target_tokens and (actual_tokens.issubset(target_tokens) or target_tokens.issubset(actual_tokens)))

def is_known_ats_host(host):
    host=(host or "").lower().split(":")[0]
    ats=("greenhouse.io","lever.co","myworkdayjobs.com","ashbyhq.com","smartrecruiters.com","icims.com","workable.com","jobvite.com","bamboohr.com","recruitee.com","workday.com","successfactors.com","oraclecloud.com","phenompeople.com","taleo.net")
    return any(host==domain or host.endswith("."+domain) for domain in ats)

def employer_host_matches(host, employer_name):
    ignored={"inc","incorporated","llc","ltd","limited","plc","corp","corporation","company","co","group","holdings","the","systems","technologies","technology","ag","se","gmbh","sa","bv","nv","pte","pvt","private"}
    host_labels=[p for p in re.split(r"[^a-z0-9]+",(host or "").lower()) if p and p not in {"www","careers","jobs","com","net","org","co","in","uk"}]
    employer_tokens=[p for p in re.findall(r"[a-z0-9]+",clean(employer_name).lower()) if p not in ignored]
    employer_core="".join(employer_tokens)
    return bool(employer_core and any(employer_core in label or label in employer_core for label in host_labels))

def find_jobposting(obj):
    if isinstance(obj,dict):
        kind=obj.get("@type",[])
        if isinstance(kind,str): kind=[kind]
        if any("JobPosting" in str(k) for k in kind): return obj
        for value in obj.values():
            found=find_jobposting(value)
            if found: return found
    elif isinstance(obj,list):
        for value in obj:
            found=find_jobposting(value)
            if found: return found
    return None
def enrich(row):
    result={**row,"company":row.get("api_company") or "Employer not verified","location":row.get("api_location") or "Not specified","description":row["snippet"],"responsibilities":[],"requirements":[],"skills":[],"salary":row.get("api_salary") or "Not disclosed","employment_type":row.get("api_employment_type") or "Not specified","experience":row.get("api_experience") or "Not specified","date_posted":format_posted_date(row.get("api_date_posted")),"valid_through":datetime.fromtimestamp(row["api_valid_through"],timezone.utc).strftime("%Y-%m-%d") if row.get("api_valid_through") else "Not specified","apply_url":row.get("apply_url") or row["url"],"source_url":row.get("source_url") or row["url"],"source_name":row.get("source_name") or row.get("discovery_source","Job source"),"source_domain":urlparse(row["url"]).netloc,"page_status":"Search result only","discovery_source":row.get("discovery_source","DuckDuckGo")}
    if row.get("source_name")=="Himalayas":
        for skill in SKILLS:
            if re.search(re.escape(skill),result["description"],re.I): result["skills"].append(skill)
        bullets=row.get("api_bullets") or []
        req_bullets=[b for b in bullets if re.search(r"requirement|qualification|experience|years|must have|you have|we are looking for",b,re.I)]
        exp_text=" ".join(req_bullets)
        exp_matches=re.findall(r"(?:minimum|min\.?|at least|experience\s*:\s*)\s*(\d{1,2})\s*\+?\s*(?:years|yrs)",exp_text,re.I)
        if not exp_matches:
            exp_matches=re.findall(r"(\d{1,2})\s*\+\s*(?:years|yrs)\s+(?:of\s+)?experience",exp_text,re.I)
        if exp_matches:
            result["experience"]=str(min(map(int,exp_matches)))+"+ years (from requirements)"
        req_bullets=req_bullets[:3]
        result["requirements"]=[concise(b,140) for b in req_bullets]
        result["responsibilities"]=[concise(b,140) for b in bullets if b not in req_bullets and not re.search(r"winning as one team|customer driven innovation|agility in action|our culture|we value collaboration",b,re.I)][:3]
        result["page_status"]="Listed in Himalayas API"
        result["salary"]=normalize_salary(result.get("salary"))
        result["description"]=concise(result.get("description") or result.get("snippet"),260)
        # Never mistake a job-board listing for an employer application URL.
        result["apply_url"]=result["source_url"]
        result["apply_link_type"]="job_board"
        result["apply_link_label"]="Apply / view on Himalayas"
        result["verification_note"]="Discovered through Himalayas. The employer application destination is not assumed; use the clearly labelled source listing unless a direct employer/ATS link is found on the listing page."
        try:
            page=requests.get(result["source_url"],headers=HEADERS,timeout=8,allow_redirects=True)
            if page.ok and "text/html" in page.headers.get("content-type",""):
                soup=BeautifulSoup(page.text[:1_500_000],"html.parser")
                ats_hosts=("greenhouse.io","lever.co","myworkdayjobs.com","ashbyhq.com","smartrecruiters.com","icims.com","workable.com","jobvite.com","bamboohr.com","recruitee.com","workday.com")
                excluded_hosts=("himalayas.app","linkedin.com","indeed.com","glassdoor.com","ziprecruiter.com","facebook.com","twitter.com","x.com","instagram.com")
                candidates=[]
                for anchor in soup.find_all("a",href=True):
                    href=urljoin(page.url,anchor.get("href",""))
                    parsed=urlparse(href)
                    if parsed.scheme not in ("http","https") or not parsed.netloc: continue
                    host=parsed.netloc.lower().split(":")[0]
                    if any(host==d or host.endswith("."+d) for d in excluded_hosts): continue
                    label=clean(" ".join([anchor.get_text(" ",strip=True),anchor.get("aria-label",""),anchor.get("title","")]))
                    path=parsed.path.lower()
                    is_ats=any(host==d or host.endswith("."+d) for d in ats_hosts)
                    # Generic /job or /careers links may be navigation or unrelated vacancies.
                    # Accept known ATS domains, or an explicit apply action in the anchor label.
                    explicit_apply=bool(re.search(r"\bapply(?:\s+now|\s+for\s+this\s+job)?\b",label,re.I))
                    if is_ats or explicit_apply:
                        candidates.append((0 if is_ats else 1,href,label or "Employer application"))
                if candidates:
                    candidates.sort(key=lambda item:item[0])
                    result["apply_url"]=candidates[0][1]
                    result["apply_link_type"]="direct"
                    result["apply_link_label"]="Apply on employer website"
                    result["verification_note"]="A direct external employer/ATS application link was found on the Himalayas listing page."
                    result["page_status"]="Himalayas listing checked; external application link found"
        except Exception as e:
            result["verification_note"]+=" Direct-link check could not be completed: "+str(e)[:120]
        return result
    try:
        r=requests.get(row["url"],headers=HEADERS,timeout=12,allow_redirects=True)
        result["page_status"]=f"Fetched (HTTP {r.status_code})"
        if r.status_code in (404,410):
            result["page_status"]=f"Unavailable (HTTP {r.status_code})"
            result["verification_note"]="The source page returned an unavailable/gone status; do not treat this as an active vacancy."
        if r.ok and "text/html" in r.headers.get("content-type",""):
            soup=BeautifulSoup(r.text[:1_500_000],"html.parser")
            job=None
            for node in soup.select('script[type="application/ld+json"]'):
                try:
                    job=find_jobposting(json.loads(node.string or node.get_text()))
                    if job: break
                except Exception: pass
            if job:
                result["structured_jobposting_found"]=True
                result["page_status"]="Structured JobPosting found; check closing date"
                result["verification_note"]="Structured JobPosting metadata was found. Employer identity and vacancy dates are checked separately."
                org=job.get("hiringOrganization",{})
                org_name=clean(org.get("name")) if isinstance(org,dict) else ""
                result["structured_hiring_organization"]=org_name
                result["structured_employer_match"]=employer_identity_matches(org_name,row.get("target_employer","")) if org_name else False
                if org_name: result["company"]=org_name
                result["date_posted"]=format_posted_date(job.get("datePosted"))
                result["valid_through"]=clean(job.get("validThrough") or "Not specified")
                result["employment_type"]=clean(job.get("employmentType") or "Not specified")
                jl=job.get("jobLocation")
                if jl:
                    locs=jl if isinstance(jl,list) else [jl]
                    bits=[]
                    for loc in locs:
                        addr=loc.get("address",{}) if isinstance(loc,dict) else {}
                        if isinstance(addr,dict):
                            bits += [clean(addr.get(k)) for k in ["addressLocality","addressRegion","addressCountry"] if addr.get(k)]
                    if bits: result["location"]=", ".join(dict.fromkeys(bits))
                resp=job.get("responsibilities")
                quals=job.get("qualifications") or job.get("skills")
                if resp:
                    raw_resp=resp if isinstance(resp,list) else [resp]
                    result["responsibilities"]=[concise(v,140) for v in raw_resp[:3]]
                if quals:
                    raw_quals=quals if isinstance(quals,list) else [quals]
                    result["requirements"]=[concise(v,140) for v in raw_quals[:3]]
                exp=job.get("experienceRequirements")
                if exp:
                    exp_items=exp if isinstance(exp,list) else [exp]
                    months=next((e.get("monthsOfExperience") for e in exp_items if isinstance(e,dict) and e.get("monthsOfExperience")),None)
                    if months: result["experience"]=str(int(months)//12)+"+ years"
                    else: result["experience"]=clean(exp if isinstance(exp,str) else json.dumps(exp))
                sal=job.get("baseSalary")
                if sal: result["salary"]=clean(json.dumps(sal,ensure_ascii=False))
                desc=job.get("description")
                if desc: result["description"]=clean(BeautifulSoup(str(desc),"html.parser").get_text(" ",strip=True))[:2400]
            if result["date_posted"]=="Not specified":
                published=None
                for selector,attr in [('meta[property="article:published_time"]',"content"),('meta[itemprop="datePosted"]',"content"),('meta[name="date"]',"content"),('time[datetime]',"datetime")]:
                    tag=soup.select_one(selector)
                    if tag and tag.get(attr):
                        published=format_posted_date(tag.get(attr))
                        if published!="Not specified": break
                if published: result["date_posted"]=published
            if not job and r.status_code==200:
                result["page_status"]="HTTP 200; vacancy not independently verified"
                result["verification_note"]="The page responds, but no structured JobPosting was found. Confirm that this is an individual, open vacancy before applying."
            for tag in soup(["script","style","noscript","svg"]): tag.decompose()
            text=clean(soup.get_text(" ",strip=True))
            if re.search(r"job (?:is )?no longer available|position (?:has been )?filled|vacancy (?:is )?closed|no longer accepting applications|this role has expired|job has expired",text,re.I):
                result["page_closed"]=True
                result["page_status"]="Vacancy appears closed"
            for sel,field in [('meta[name="description"]','description'),('meta[property="og:description"]','description')]:
                tag=soup.select_one(sel)
                if tag and tag.get("content") and len(tag["content"])>len(result[field]): result[field]=clean(tag["content"])
            target=clean(row["target_employer"])
            # Search-target mentions in snippets/page text are not proof of the hiring employer.
            # Only structured hiringOrganization metadata or a clearly matching employer domain
            # may populate the company field; otherwise keep the target as unverified.
            target_host=norm_company(urlparse(row["url"]).hostname or "")
            target_key=norm_company(target)
            if result["company"]=="Employer not verified" and target_key and target_key in target_host:
                result["company"]=target
            m=re.search(r"(Hyderabad|Gurugram|Gurgaon|Delhi|New Delhi|Noida)",text,re.I)
            if m and result["location"] in ["Not specified","Remote"]: result["location"]=m.group(1)
            if result["location"] in ["Not specified","India"] and re.search(r"\b(?:pan[ -]?india|all[ -]?india|across india|anywhere in india|india[ -]wide|multiple locations across india|open across india)\b",text,re.I):
                result["location"]="Pan-India"
            if result["location"] in ["Not specified","India","Remote"] and re.search(r"\b(?:remote|work from anywhere)\s*(?:in|within|from)?\s*india\b|\bindia[- ]based remote\b",text,re.I): result["location"]="Remote India"
            sal=re.search(r"(?:₹|INR|USD|US\$|\$)\s?[\d,.]+\s?(?:k|K|LPA|lakh|lakhs|per annum|/year|/yr|annually)",text,re.I)
            if sal and not re.search(r"\$\s?0(?:\.0+)?\b",sal.group(0)): result["salary"]=sal.group(0)
            for s in SKILLS:
                if re.search(re.escape(s),text,re.I): result["skills"].append(s)
            result["description"]=result["description"] if len(result["description"])>180 else text[:1800]
            if re.search(r"remote|work from home",text,re.I) and result["location"] in ["Remote","Worldwide","Not specified"]:
                result["location"]="Remote (worldwide eligibility not confirmed)" if result["location"]=="Not specified" else "Remote ("+result["location"]+")"
    except Exception as e: result["fetch_error"]=str(e)[:180]
    result["salary"]=normalize_salary(result.get("salary"))
    result["description"]=concise(result.get("description") or result.get("snippet"),260)
    result["responsibilities"]=[concise(v,140) for v in (result.get("responsibilities") or [])[:3]]
    result["requirements"]=[concise(v,140) for v in (result.get("requirements") or [])[:3]]
    return result
def rank(x):
    t=x["title"].lower(); blob=(t+" "+x["description"]+" "+" ".join(x["skills"])).lower()
    title_points=0
    if "security engineer" in t or "cybersecurity engineer" in t: title_points+=22
    elif any(k in t for k in ["siem","soar","security operations","soc engineer"]): title_points+=18
    elif any(k in t for k in ["security","cyber","detection","incident response","threat"]): title_points+=12
    if any(k in t for k in ["detection","incident response","threat","siem","soar"]): title_points+=8
    if any(k in t for k in ["senior","lead","staff","principal"]): title_points+=5
    title=min(35,title_points)
    skill_terms=["google secops","chronicle","splunk","soar","siem","yara-l","bindplane","cribl","sentinel","crowdstrike","detection engineering","detection rules","incident response","log ingestion","log parsing","alert tuning","vulnerability management","cloud infrastructure","cloud security","threat hunting","aws","azure","gcp"]
    skill=min(35,sum(4 for k in skill_terms if k in blob))
    loc=x["location"].lower()
    location=20 if "hyderabad" in loc else 18 if "remote india" in loc else 16 if any(k in loc for k in ["delhi","gurgaon","gurugram","noida"]) else 15 if "india" in loc else 12 if "remote" in loc else 3
    seniority=5 if re.search(r"senior|lead|staff|principal",t) else 2
    exp_text=x.get("experience","").lower()
    exp_match=re.search(r"(\d{1,2})\s*\+?\s*(?:years|yrs)",exp_text)
    required_years=int(exp_match.group(1)) if exp_match else None
    experience=7 if required_years is not None and required_years<=7 else 0
    experience_penalty=0 if required_years is None or required_years<=7 else (5 if required_years<=10 else 10 if required_years<=12 else 22)
    x["experience_fit"]="Not specified" if required_years is None else ("Within 7-year profile" if required_years<=7 else ("Stretch: role asks 8–10 years" if required_years<=10 else ("Stretch: role asks 11–12 years" if required_years<=12 else f"Significant experience gap: role asks {required_years}+ years")))
    employer=5 if x["company"]!="Employer not verified" else 0
    penalties=18 if re.search(r"intern|junior|graduate|entry.level|analyst i\b",t) else 0
    # Fresh postings should not be buried below older listings with similar profile fit.
    freshness=0
    posted=x.get("date_posted","")
    try:
        age_days=(datetime.now(timezone.utc).date()-datetime.strptime(posted[:10],"%Y-%m-%d").date()).days
        if 0 <= age_days <= 3: freshness=12
        elif 0 <= age_days <= 7: freshness=9
        elif 0 <= age_days <= 14: freshness=5
    except (TypeError,ValueError):
        age_days=None
    x["freshness_points"]=freshness
    x["score"]=max(0,min(100,title+skill+location+seniority+experience+employer-penalties-experience_penalty+freshness))
    x["relevance_tier"]="Tier 1 · Strong match" if x["score"]>=70 else ("Tier 2 · Adjacent match" if x["score"]>=50 else "Tier 3 · Stretch opportunity")
    x["fit_reasons"]=[]
    if freshness: x["fit_reasons"].append("Recently posted; freshness boost applied")
    if any(k in blob for k in ["google secops","chronicle","splunk","soar","siem"]): x["fit_reasons"].append("Direct SIEM/SOAR platform alignment")
    if any(k in blob for k in ["detection","incident response","threat hunting","alert tuning"]): x["fit_reasons"].append("Detection, investigation and response engineering alignment")
    if any(k in blob for k in ["log ingestion","log parsing","normalization"]): x["fit_reasons"].append("Log onboarding and telemetry engineering alignment")
    if "hyderabad" in loc: x["fit_reasons"].append("Preferred Hyderabad location")
    elif "remote india" in loc: x["fit_reasons"].append("Remote India eligibility indicated")
    elif "remote" in loc: x["fit_reasons"].append("Remote opportunity; country eligibility should be checked")
    if required_years is not None and required_years<=7: x["fit_reasons"].append("Minimum experience requirement is within a 7-year profile")
    elif required_years is not None: x["fit_reasons"].append(f"Experience gap: vacancy asks {required_years}+ years; profile has 7 years")
    if not x["fit_reasons"]: x["fit_reasons"].append("Relevant security role; validate detailed requirements")
    x["description"]=concise(x.get("description") or x.get("snippet"),260)
    x["salary"]=normalize_salary(x.get("salary"))
    x["profile_alignment"]="7-year Security Engineer profile: SIEM/SOAR, Google SecOps, Splunk, detection engineering, incident response and cloud security"
    x["verification_note"]=x.get("verification_note") or "Discovery result only; confirm the role is active and apply on the employer's official careers site."
    return x
def rough_score(x):
    title=x["title"].lower(); blob=(title+" "+x["snippet"]).lower()
    return min(35,10+sum(5 for k in ["security engineer","siem","soar","detection","security platform","security lead"] if k in title))+min(35,sum(4 for k in ["google secops","chronicle","splunk","soar","siem","yara-l","bindplane","cribl","sentinel","crowdstrike","detection engineering"] if k in blob))+ (15 if "hyderabad" in blob else 10 if "remote india" in blob else 5 if "india" in blob else 0)
def publish_snapshot(payload, results):
    payload["results"]=results
    payload["count"]=len(results)
    DATA.mkdir(parents=True,exist_ok=True); ARCHIVE.mkdir(parents=True,exist_ok=True)
    (DATA/"latest.json").write_text(json.dumps(payload,indent=2,ensure_ascii=False),encoding="utf-8")
    dated=datetime.fromisoformat(payload["generated_at_iso"]).strftime("%Y-%m-%d")
    (ARCHIVE/f"{dated}.json").write_text(json.dumps(payload,indent=2,ensure_ascii=False),encoding="utf-8")
    archive_dates=sorted([p.stem for p in ARCHIVE.glob("*.json") if p.name!="index.json"],reverse=True)
    (ARCHIVE/"index.json").write_text(json.dumps({"dates":archive_dates},indent=2),encoding="utf-8")
    fields=["score","title","company","location","salary","employment_type","experience","date_posted","valid_through","url","apply_url","source_url","source_name","description","skills","fit_reasons","page_status"]
    with (DATA/"latest.csv").open("w",newline="",encoding="utf-8-sig") as f:
        w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore"); w.writeheader()
        for x in results: w.writerow({**x,"skills":"; ".join(x.get("skills",[])),"fit_reasons":"; ".join(x.get("fit_reasons",[]))})
def main():

    now=datetime.now(timezone.utc); print("Searching target vendors, GCCs and wider India market…")
    raw,source_health=discover(); discovered_count=len(raw); print(f"Discovered {discovered_count} candidate links")
    DATA.mkdir(parents=True,exist_ok=True); ARCHIVE.mkdir(parents=True,exist_ok=True)
    employer_coverage=source_health.pop("_employer_coverage",[])
    broad_coverage=source_health.pop("_broad_coverage",[])
    health_payload={"generated_at":now.strftime("%Y-%m-%d %H:%M UTC"),"source_health":source_health,"employer_coverage":employer_coverage,"candidate_count":len(raw),"qualified_count":0,"published_count":0}
    (DATA/"health.json").write_text(json.dumps(health_payload,indent=2,ensure_ascii=False),encoding="utf-8")
    if not raw:
        health_payload["run_status"]="degraded_no_candidates" if all(v.get("status") in {"error","degraded"} for v in source_health.values()) else "completed_no_matches"
        (DATA/"health.json").write_text(json.dumps(health_payload,indent=2,ensure_ascii=False),encoding="utf-8")
        payload={"project":"CyberJobHunter","generated_at":now.strftime("%Y-%m-%d %H:%M UTC"),"generated_at_iso":now.isoformat(),"run_status":health_payload["run_status"],"total_candidates":0,"candidates_enriched":0,"qualified_count":0,"count":0,"profile":{"title":"Security Engineer","experience_years":7,"focus":["Google SecOps","Chronicle","Splunk","SIEM","SOAR","YARA-L","BindPlane","Cribl","Detection Engineering","Cloud Security"]},"search_coverage":{"cybersecurity_vendors":len(VENDORS),"named_gccs":len(GCCS),"employer_searches_configured":len(VENDORS)+len(GCCS),"employer_searches_completed":sum(1 for x in employer_coverage if x["status"] not in {"error","search_unavailable"}),"broad_discovery_queries":len(broad_search_queries()),"locations_priority":LOCATIONS+["Multi-location roles including any requested city","Pan-India / All-India roles"]},"employer_coverage":employer_coverage,"broad_search_coverage":broad_coverage,"source_health":source_health,"disclaimer":"No matching candidate links were returned in this run. Check source health and employer career pages; no vacancies are inferred."}
        publish_snapshot(payload,[])
        print("Published an empty, timestamped snapshot; see source health for discovery status.")
        return
    # Enrich every discovered candidate; dashboard display remains capped at MAX_RESULTS.
    raw=sorted(raw,key=lambda r:(bool(company_classification({"company":r.get("api_company") or "","target_employer":r.get("target_employer","")})["tracked_company"]),rough_score(r)),reverse=True)
    def safe_enrich(candidate):
        try:
            return rank(enrich(candidate))
        except Exception as exc:
            fallback={**candidate,
                "company":candidate.get("api_company") or "Employer not verified",
                "location":candidate.get("api_location") or "Not specified",
                "description":candidate.get("snippet",""),
                "salary":candidate.get("api_salary") or "Not disclosed",
                "experience":candidate.get("api_experience") or "Not specified",
                "date_posted":format_posted_date(candidate.get("api_date_posted")),
                "valid_through":"Not specified",
                "apply_url":candidate.get("apply_url") or candidate.get("url",""),
                "source_url":candidate.get("source_url") or candidate.get("url",""),
                "source_name":candidate.get("source_name") or candidate.get("discovery_source","Job source"),
                "page_status":"Enrichment failed: "+str(exc)[:140],
                "skills":[],"fit_reasons":[],"responsibilities":[],"requirements":[]}
            return rank(fallback)
    with ThreadPoolExecutor(max_workers=12) as pool:
        enriched=list(pool.map(safe_enrich,raw))
    for item in enriched:
        item.update(company_classification(item))
        page_status=str(item.get("page_status",""))
        apply_type=str(item.get("apply_link_type",""))
        source_host=urlparse(item.get("url","")).hostname or ""
        structured_org=item.get("structured_hiring_organization","")
        target_host_match=employer_host_matches(source_host,structured_org)
        official_source=bool(item.get("structured_jobposting_found") and item.get("structured_employer_match") and (is_known_ats_host(source_host) or target_host_match or item.get("source_name")=="Employer careers"))
        ats_destination=apply_type=="direct" and urlparse(item.get("apply_url","")).netloc.lower() not in {"himalayas.app","linkedin.com"}
        item["employer_verified"]=official_source
        item["application_link_verified"]=bool(official_source or ats_destination)
        item["employer_verification_status"]="Official employer posting verified (structured vacancy + matching hiring organisation)" if official_source else ("Employer application link found; posting not independently verified" if ats_destination else "Employer not independently verified")
        if item["company_tracking"]=="Tracked company":
            item["score"]=min(100,item["score"]+6)
            item["fit_reasons"].append("Employer belongs to the configured target list")
        elif item["company_tracking"]=="Tracked target · employer unverified":
            item["score"]=min(100,item["score"]+3)
            item["fit_reasons"].append("Search was run for a configured target; employer identity still needs confirmation")
        if item["employer_verified"]:
            item["score"]=min(100,item["score"]+10)
            item["fit_reasons"].append("Official employer vacancy independently verified")
        item["source_label"]=item.get("source_name") or item.get("discovery_source","Job source")
    today=now.date()
    def is_current(x):
        if re.search(r"HTTP (?:404|410)",x.get("page_status","")): return False
        valid=x.get("valid_through","")
        try:
            if valid and valid!="Not specified" and datetime.fromisoformat(valid[:10]).date()<today: return False
        except ValueError: pass
        # Do not reject a vacancy solely because its posting date is old or unavailable.
        # Explicit expiry dates and confirmed 404/410 responses remain hard exclusions.
        return x["score"]>=35
    for item in enriched:
        item["location_eligible"]=location_allowed(item.get("location",""),item.get("description",""))
        item["quality_exclusion_reason"]=quality_exclusion_reason(item,today)
        item["active_status_check"]="expired_or_unavailable" if not is_current(item) else "not_confirmed_active"
        item["dashboard_eligible"]=bool(item["location_eligible"] and is_current(item) and not item["quality_exclusion_reason"])
        if not item["location_eligible"]: item["exclusion_reason"]="Outside configured location scope"
        elif not is_current(item): item["exclusion_reason"]="Expired/removed or below minimum relevance score"
        elif item["quality_exclusion_reason"]: item["exclusion_reason"]=item["quality_exclusion_reason"]
        else: item["exclusion_reason"]=""
    inventory_payload={"generated_at":now.strftime("%Y-%m-%d %H:%M UTC"),"total_candidates":discovered_count,"enriched_candidates":len(enriched),"candidates":enriched}
    (DATA/"candidates.json").write_text(json.dumps(inventory_payload,indent=2,ensure_ascii=False),encoding="utf-8")
    enriched=[x for x in enriched if x["dashboard_eligible"]]
    if not enriched:
        health_payload["qualified_count"]=0
        health_payload["published_count"]=0
        health_payload["run_status"]="completed_no_qualified_matches"
        (DATA/"health.json").write_text(json.dumps(health_payload,indent=2,ensure_ascii=False),encoding="utf-8")
        payload={"project":"CyberJobHunter","generated_at":now.strftime("%Y-%m-%d %H:%M UTC"),"generated_at_iso":now.isoformat(),"run_status":"completed_no_qualified_matches","total_candidates":discovered_count,"candidates_enriched":discovered_count,"qualified_count":0,"count":0,"profile":{"title":"Security Engineer","experience_years":7,"focus":["Google SecOps","Chronicle","Splunk","SIEM","SOAR","YARA-L","BindPlane","Cribl","Detection Engineering","Cloud Security"]},"search_coverage":{"cybersecurity_vendors":len(VENDORS),"named_gccs":len(GCCS),"employer_searches_configured":len(VENDORS)+len(GCCS),"employer_searches_completed":sum(1 for x in employer_coverage if x["status"] not in {"error","search_unavailable"}),"broad_discovery_queries":len(broad_search_queries()),"locations_priority":LOCATIONS+["Multi-location roles including any requested city","Pan-India / All-India roles"]},"employer_coverage":employer_coverage,"broad_search_coverage":broad_coverage,"source_health":source_health,"disclaimer":"No candidates met the relevance threshold in this run. Check source health and employer career pages."}
        publish_snapshot(payload,[])
        print("Published a timestamped zero-result snapshot; previous listings are not shown as current.")
        return
    # Freshness is the primary ordering key; relevance breaks ties.
    # Prefer confirmed employer vacancies, then jobs from the 85 tracked employers,
    # then profile fit and freshness. This prevents third-party remote feeds from
    # crowding every tracked-company posting out of the shortlist.
    enriched.sort(key=lambda x:(bool(x.get("employer_verified")),bool(x.get("tracked_company")),x["score"],x.get("freshness_points",0),"hyderabad" in x["location"].lower(),"remote india" in x["location"].lower()),reverse=True)
    # Deduplicate canonical URLs and near-identical titles at the same employer.
    from difflib import SequenceMatcher
    chosen=[]; seen_urls=set()
    for x in enriched:
        canonical=re.sub(r"[?#].*$","",x.get("url","")).rstrip("/").lower()
        if canonical in seen_urls: continue
        # Use the target employer when the hiring organisation is not yet
        # verified. Otherwise unrelated companies all collapse into the same
        # "Employer not verified" bucket and legitimate vacancies get discarded.
        company_identity=x.get("company") if x.get("company")!="Employer not verified" else x.get("target_employer","")
        company_key=norm_company(company_identity)
        title_key=re.sub(r"[^a-z0-9]+"," ",x.get("title","").lower()).strip()
        duplicate=False
        for kept in chosen:
            kept_identity=kept.get("company") if kept.get("company")!="Employer not verified" else kept.get("target_employer","")
            if norm_company(kept_identity)!=company_key: continue
            kept_title=re.sub(r"[^a-z0-9]+"," ",kept.get("title","").lower()).strip()
            if title_key==kept_title or SequenceMatcher(None,title_key,kept_title).ratio()>=0.90:
                duplicate=True; break
        if duplicate: continue
        seen_urls.add(canonical); chosen.append(x)
        if len(chosen)>=MAX_RESULTS: break
    stamp=now.strftime("%Y-%m-%d %H:%M UTC")
    health_payload["qualified_count"]=len(enriched); health_payload["published_count"]=len(chosen)
    health_payload["verified_employer_postings"]=sum(1 for x in enriched if x.get("employer_verified"))
    health_payload["tracked_employer_candidates"]=sum(1 for x in enriched if x.get("tracked_company"))
    health_payload["published_verified_employer_postings"]=sum(1 for x in chosen if x.get("employer_verified"))
    health_payload["published_tracked_employer_postings"]=sum(1 for x in chosen if x.get("tracked_company"))
    (DATA/"health.json").write_text(json.dumps(health_payload,indent=2,ensure_ascii=False),encoding="utf-8")
    payload={"project":"CyberJobHunter","generated_at":stamp,"generated_at_iso":now.isoformat(),"total_candidates":discovered_count,"candidates_enriched":discovered_count,"qualified_count":len(enriched),"count":len(chosen),"profile":{"title":"Security Engineer","experience_years":7,"focus":["Google SecOps","Chronicle","Splunk","SIEM","SOAR","YARA-L","BindPlane","Cribl","Detection Engineering","Cloud Security"]},"search_coverage":{"cybersecurity_vendors":len(VENDORS),"named_gccs":len(GCCS),"employer_searches_configured":len(VENDORS)+len(GCCS),"employer_searches_completed":sum(1 for x in employer_coverage if x["status"] not in {"error","search_unavailable"}),"broad_discovery_queries":len(broad_search_queries()),"locations_priority":LOCATIONS+["Multi-location roles including any requested city","Pan-India / All-India roles"]},"employer_coverage":employer_coverage,"broad_search_coverage":broad_coverage,"source_health":source_health,"results":chosen,"discovery_quality":{"employer_search_providers_required":["Bing RSS","DDGS Metasearch"],"verified_employer_postings":sum(1 for x in enriched if x.get("employer_verified")),"tracked_employer_candidates":sum(1 for x in enriched if x.get("tracked_company")),"published_verified_employer_postings":sum(1 for x in chosen if x.get("employer_verified")),"published_tracked_employer_postings":sum(1 for x in chosen if x.get("tracked_company"))},"disclaimer":"Employer searches use two independent providers per query. Only a fetched individual vacancy with structured JobPosting metadata and a matching hiring organisation is marked employer-verified. Search results and job-board listings remain leads, not confirmed vacancies."}
    payload["run_status"]="completed"
    publish_snapshot(payload,chosen)
    print(f"Published {len(chosen)} ranked jobs to docs/data at {stamp}")
if __name__=="__main__": main()
