"""Technology & version detection + CPE normalisation + vendor (third-party) signatures.

Every detection records: product, version, evidence (exact string), source, confidence.
"""
from __future__ import annotations

import re

# (product, cpe_vendor, cpe_product, category, matchers)
# matcher: (where, regex, version_group|None, confidence)
#   where in: header:<name>, cookie, html, title, meta:<name>, script_url, js_lib, favicon
SIGS = [
    ("nginx", "f5", "nginx", "web-server", [("header:server", r"nginx(?:/(\d+\.\d+(?:\.\d+)?))?", 1, 0.95)]),
    ("OpenResty", "openresty", "openresty", "web-server", [("header:server", r"openresty(?:/([\d.]+))?", 1, 0.95)]),
    ("Apache HTTP Server", "apache", "http_server", "web-server", [("header:server", r"Apache(?:/(\d+\.\d+\.\d+))?(?! Tomcat|-Coyote)", 1, 0.9)]),
    ("Microsoft IIS", "microsoft", "internet_information_services", "web-server", [("header:server", r"Microsoft-IIS(?:/([\d.]+))?", 1, 0.95)]),
    ("Microsoft HTTPAPI", "microsoft", "httpapi", "web-server", [("header:server", r"Microsoft-HTTPAPI(?:/([\d.]+))?", 1, 0.9)]),
    ("Apache Tomcat", "apache", "tomcat", "app-server", [("header:server", r"Apache[- ]Coyote|Tomcat(?:/([\d.]+))?", 1, 0.8),
                                                        ("html", r"Apache Tomcat/(\d+\.\d+\.\d+)", 1, 0.9)]),
    ("Jetty", "eclipse", "jetty", "app-server", [("header:server", r"Jetty\(?([\d.]+)?", 1, 0.9)]),
    ("Oracle WebLogic", "oracle", "weblogic_server", "app-server", [("header:server", r"WebLogic(?: Server)? ?([\d.]+)?", 1, 0.85),
                                                                   ("html", r"Oracle WebLogic Server", None, 0.7)]),
    ("IBM HTTP Server", "ibm", "http_server", "web-server", [("header:server", r"IBM_HTTP_Server(?:/([\d.]+))?", 1, 0.9)]),
    ("IBM WebSphere", "ibm", "websphere_application_server", "app-server", [("header:server", r"WebSphere", None, 0.8),
                                                                           ("cookie", r"\bLtpaToken2?\b", None, 0.5)]),
    ("LiteSpeed", "litespeedtech", "litespeed_web_server", "web-server", [("header:server", r"LiteSpeed", None, 0.9)]),
    ("Envoy", "envoyproxy", "envoy", "proxy", [("header:server", r"envoy", None, 0.9), ("header:x-envoy-upstream-service-time", r".", None, 0.8)]),
    ("Kong Gateway", "konghq", "kong_gateway", "api-gateway", [("header:server", r"kong(?:/([\d.]+))?", 1, 0.9), ("header:via", r"kong/([\d.]+)", 1, 0.9),
                                                                ("header:x-kong-proxy-latency", r".", None, 0.85)]),
    ("Apigee", "google", "apigee", "api-gateway", [("header:server", r"apigee", None, 0.85)]),
    ("IBM API Connect", "ibm", "api_connect", "api-gateway", [("header:x-global-transaction-id", r".", None, 0.6), ("html", r"API Connect", None, 0.5)]),
    ("PHP", "php", "php", "language", [("header:x-powered-by", r"PHP/(\d+\.\d+\.\d+)", 1, 0.95), ("cookie", r"\bPHPSESSID\b", None, 0.7)]),
    ("ASP.NET", "microsoft", "asp.net", "framework", [("header:x-aspnet-version", r"([\d.]+)", 1, 0.95), ("header:x-powered-by", r"ASP\.NET", None, 0.9),
                                                      ("cookie", r"\bASP\.NET_SessionId\b|\.ASPXAUTH", None, 0.8), ("html", r"__VIEWSTATE", None, 0.7)]),
    ("ASP.NET MVC", "microsoft", "asp.net_mvc", "framework", [("header:x-aspnetmvc-version", r"([\d.]+)", 1, 0.95)]),
    ("Express", "expressjs", "express", "framework", [("header:x-powered-by", r"Express", None, 0.9)]),
    ("Next.js", "vercel", "next.js", "framework", [("header:x-powered-by", r"Next\.js ?([\d.]+)?", 1, 0.9), ("html", r"/_next/static/", None, 0.85)]),
    ("Nuxt", "nuxt", "nuxt", "framework", [("html", r"/_nuxt/|window\.__NUXT__", None, 0.85)]),
    ("Java Servlet", "oracle", "java", "language", [("cookie", r"\bJSESSIONID\b", None, 0.6)]),
    ("Spring Boot", "vmware", "spring_boot", "framework", [("html", r"Whitelabel Error Page", None, 0.85)]),
    ("Angular", "angular", "angular", "js-framework", [("meta:ng-version", r"(\d+\.\d+\.\d+)", 1, 0.95), ("js_lib:angular", r"(.+)", 1, 0.8)]),
    ("AngularJS", "angularjs", "angular.js", "js-framework", [("js_lib:angularjs", r"(.+)", 1, 0.9), ("html", r"\bng-app\b", None, 0.6)]),
    ("React", "facebook", "react", "js-framework", [("js_lib:react", r"(.+)", 1, 0.8), ("html", r"data-reactroot|__REACT_DEVTOOLS", None, 0.6)]),
    ("Vue.js", "vuejs", "vue.js", "js-framework", [("js_lib:vue", r"(.+)", 1, 0.85), ("html", r"data-v-[0-9a-f]{8}", None, 0.6)]),
    ("jQuery", "jquery", "jquery", "js-library", [("js_lib:jquery", r"(.+)", 1, 0.95), ("script_url", r"jquery[.-]?(\d+\.\d+\.\d+)(?:\.min)?\.js", 1, 0.85),
                                                  ("script_url", r"jquery(?:\.min)?\.js", None, 0.6)]),
    ("jQuery UI", "jqueryui", "jquery_ui", "js-library", [("script_url", r"jquery-ui[.-]?(\d+\.\d+\.\d+)?", 1, 0.8)]),
    ("Bootstrap", "getbootstrap", "bootstrap", "js-library", [("js_lib:bootstrap", r"(.+)", 1, 0.9), ("script_url", r"bootstrap[.-]?(\d+\.\d+\.\d+)?(?:\.bundle)?(?:\.min)?\.js", 1, 0.7)]),
    ("Lodash", "lodash", "lodash", "js-library", [("js_lib:lodash", r"(.+)", 1, 0.85)]),
    ("Moment.js", "momentjs", "moment", "js-library", [("js_lib:moment", r"(.+)", 1, 0.85)]),
    ("WordPress", "wordpress", "wordpress", "cms", [("meta:generator", r"WordPress ?([\d.]+)?", 1, 0.95), ("html", r"/wp-content/|/wp-includes/", None, 0.85)]),
    ("Drupal", "drupal", "drupal", "cms", [("meta:generator", r"Drupal ?(\d+)?", 1, 0.95), ("header:x-generator", r"Drupal ?(\d+)?", 1, 0.95)]),
    ("Joomla", "joomla", "joomla\\!", "cms", [("meta:generator", r"Joomla!? ?([\d.]+)?", 1, 0.95)]),
    ("Adobe Experience Manager", "adobe", "experience_manager", "cms", [("html", r"/etc\.clientlibs/|/content/dam/", None, 0.85)]),
    ("Sitecore", "sitecore", "experience_platform", "cms", [("cookie", r"SC_ANALYTICS_GLOBAL_COOKIE", None, 0.85), ("html", r"/-/media/", None, 0.5)]),
    ("Liferay", "liferay", "liferay_portal", "cms", [("header:liferay-portal", r"Liferay.*?([\d.]+)?", 1, 0.95), ("html", r"Liferay\.", None, 0.7)]),
    ("Microsoft SharePoint", "microsoft", "sharepoint_server", "cms", [("header:microsoftsharepointteamservices", r"([\d.]+)", 1, 0.95)]),
    ("Outlook Web App", "microsoft", "exchange_server", "mail", [("html", r"/owa/auth/|OutlookSession", None, 0.85), ("header:x-owa-version", r"([\d.]+)", 1, 0.95)]),
    ("Citrix Gateway", "citrix", "netscaler_gateway", "vpn", [("cookie", r"\bNSC_[A-Za-z0-9_]+", None, 0.8), ("html", r"/vpn/index\.html|Citrix Gateway", None, 0.8)]),
    ("Fortinet FortiGate", "fortinet", "fortios", "vpn", [("html", r"/remote/login|fgt_lang", None, 0.8)]),
    ("Pulse Secure", "ivanti", "connect_secure", "vpn", [("html", r"/dana-na/", None, 0.9)]),
    ("F5 BIG-IP", "f5", "big-ip_local_traffic_manager", "load-balancer", [("cookie", r"\bBIGipServer[^=]*|\bTS01[0-9a-f]{6}", None, 0.8), ("header:server", r"BigIP|BIG-IP", None, 0.9)]),
    ("Cloudflare", "cloudflare", "cloudflare", "cdn-waf", [("header:server", r"cloudflare", None, 0.98), ("header:cf-ray", r".", None, 0.98)]),
    ("Akamai", "akamai", "akamai", "cdn-waf", [("header:server", r"AkamaiGHost|AkamaiNetStorage", None, 0.95), ("header:x-akamai-transformed", r".", None, 0.9)]),
    ("Imperva Incapsula", "imperva", "incapsula", "cdn-waf", [("header:x-cdn", r"Incapsula|Imperva", None, 0.95), ("cookie", r"\bincap_ses_|\bvisid_incap_", None, 0.95)]),
    ("AWS CloudFront", "amazon", "cloudfront", "cdn-waf", [("header:via", r"CloudFront", None, 0.95), ("header:x-amz-cf-id", r".", None, 0.95)]),
    ("AWS ELB", "amazon", "elastic_load_balancing", "load-balancer", [("cookie", r"\bAWSALB", None, 0.9), ("header:server", r"awselb", None, 0.95)]),
    ("Azure Front Door", "microsoft", "azure_front_door", "cdn-waf", [("header:x-azure-ref", r".", None, 0.95)]),
    ("Varnish", "varnish-cache", "varnish", "cache", [("header:via", r"varnish", None, 0.9), ("header:x-varnish", r".", None, 0.85)]),
]

# Third-party vendor signatures: host substring -> (vendor, category)
VENDORS = {
    "googletagmanager.com": ("Google Tag Manager", "analytics"), "google-analytics.com": ("Google Analytics", "analytics"),
    "googleadservices.com": ("Google Ads", "analytics"), "doubleclick.net": ("Google DoubleClick", "analytics"),
    "gstatic.com": ("Google Static", "cdn"), "googleapis.com": ("Google APIs", "cloud"), "recaptcha": ("Google reCAPTCHA", "identity"),
    "facebook.net": ("Meta Pixel", "analytics"), "facebook.com": ("Meta", "analytics"), "connect.facebook": ("Meta SDK", "analytics"),
    "linkedin.com": ("LinkedIn Insight", "analytics"), "licdn.com": ("LinkedIn", "analytics"), "twitter.com": ("X/Twitter", "analytics"),
    "hotjar.com": ("Hotjar", "analytics"), "clarity.ms": ("Microsoft Clarity", "analytics"), "moengage": ("MoEngage", "crm"),
    "clevertap": ("CleverTap", "crm"), "webengage": ("WebEngage", "crm"), "netcore": ("Netcore", "crm"), "insider": ("Insider", "crm"),
    "salesforce": ("Salesforce", "crm"), "force.com": ("Salesforce", "crm"), "exacttarget": ("Salesforce Marketing Cloud", "crm"),
    "zendesk": ("Zendesk", "crm"), "freshchat": ("Freshworks", "crm"), "freshdesk": ("Freshworks", "crm"), "haptik": ("Haptik", "crm"),
    "yellow.ai": ("Yellow.ai", "crm"), "yellowmessenger": ("Yellow.ai", "crm"), "kore.ai": ("Kore.ai", "crm"), "gupshup": ("Gupshup", "crm"),
    "razorpay": ("Razorpay", "payments"), "billdesk": ("BillDesk", "payments"), "payu": ("PayU", "payments"), "ccavenue": ("CCAvenue", "payments"),
    "paytm": ("Paytm", "payments"), "juspay": ("Juspay", "payments"), "npci": ("NPCI", "payments"), "cashfree": ("Cashfree", "payments"),
    "cloudflare": ("Cloudflare", "cdn"), "cdnjs": ("cdnjs (Cloudflare)", "cdn"), "jsdelivr": ("jsDelivr", "cdn"), "unpkg": ("unpkg", "cdn"),
    "akamai": ("Akamai", "cdn"), "akamaized": ("Akamai", "cdn"), "edgekey": ("Akamai", "cdn"), "edgesuite": ("Akamai", "cdn"),
    "cloudfront.net": ("AWS CloudFront", "cdn"), "amazonaws.com": ("AWS", "cloud"), "azure": ("Microsoft Azure", "cloud"),
    "azureedge": ("Azure CDN", "cdn"), "azurewebsites": ("Azure App Service", "cloud"), "windows.net": ("Microsoft Azure", "cloud"),
    "trafficmanager.net": ("Azure Traffic Manager", "cloud"), "googleusercontent": ("Google Cloud", "cloud"), "appspot.com": ("Google Cloud", "cloud"),
    "fastly": ("Fastly", "cdn"), "incapdns": ("Imperva", "cdn"), "impervadns": ("Imperva", "cdn"), "sucuri": ("Sucuri", "cdn"),
    "jquery.com": ("jQuery CDN", "cdn"), "bootstrapcdn": ("BootstrapCDN", "cdn"), "fonts.googleapis": ("Google Fonts", "cdn"),
    "typekit": ("Adobe Fonts", "cdn"), "adobedtm": ("Adobe Launch", "analytics"), "omtrdc": ("Adobe Analytics", "analytics"),
    "demdex": ("Adobe Audience Manager", "analytics"), "adobe": ("Adobe", "analytics"), "youtube": ("YouTube", "other"),
    "vimeo": ("Vimeo", "other"), "okta": ("Okta", "identity"), "auth0": ("Auth0", "identity"), "microsoftonline": ("Microsoft Entra ID", "identity"),
    "onelogin": ("OneLogin", "identity"), "pingidentity": ("Ping Identity", "identity"), "outlook.com": ("Microsoft 365", "email"),
    "protection.outlook.com": ("Microsoft 365 / EOP", "email"), "google.com": ("Google", "other"), "googlemail": ("Google Workspace", "email"),
    "mimecast": ("Mimecast", "email"), "proofpoint": ("Proofpoint", "email"), "pphosted": ("Proofpoint", "email"), "sendgrid": ("SendGrid", "email"),
    "mailchimp": ("Mailchimp", "email"), "zoho": ("Zoho", "email"), "amazonses": ("Amazon SES", "email"), "sparkpost": ("SparkPost", "email"),
    "successfactors": ("SAP SuccessFactors", "hr"), "workday": ("Workday", "hr"), "darwinbox": ("Darwinbox", "hr"), "keka": ("Keka", "hr"),
    "zohorecruit": ("Zoho Recruit", "hr"), "taleo": ("Oracle Taleo", "hr"), "naukri": ("Naukri", "hr"),
    "ultradns": ("UltraDNS", "dns"), "nsone": ("NS1", "dns"), "dnsmadeeasy": ("DNS Made Easy", "dns"), "awsdns": ("AWS Route 53", "dns"),
    "cloudflare.com": ("Cloudflare DNS", "dns"), "akam.net": ("Akamai Edge DNS", "dns"), "azure-dns": ("Azure DNS", "dns"),
    "github.io": ("GitHub Pages", "cloud"), "herokuapp": ("Heroku", "cloud"), "netlify": ("Netlify", "cloud"), "vercel": ("Vercel", "cloud"),
    "shopify": ("Shopify", "cloud"), "wpengine": ("WP Engine", "cloud"), "s3.amazonaws": ("AWS S3", "cloud"),
    "sentry": ("Sentry", "analytics"), "newrelic": ("New Relic", "analytics"), "nr-data": ("New Relic", "analytics"),
    "appdynamics": ("AppDynamics", "analytics"), "dynatrace": ("Dynatrace", "analytics"), "segment": ("Segment", "analytics"),
    "mixpanel": ("Mixpanel", "analytics"), "branch.io": ("Branch", "analytics"), "appsflyer": ("AppsFlyer", "analytics"),
    "onesignal": ("OneSignal", "crm"), "firebase": ("Google Firebase", "cloud"), "signzy": ("Signzy", "identity"), "digio": ("Digio", "identity"),
    "karza": ("Karza", "identity"), "idfy": ("IDfy", "identity"), "hyperverge": ("HyperVerge", "identity"), "perfios": ("Perfios", "other"),
    "cibil": ("TransUnion CIBIL", "other"), "experian": ("Experian", "other"),
}

# Known "unclaimed resource" fingerprints for dangling-CNAME takeover checks (passive)
TAKEOVER_SUFFIXES = {
    "s3.amazonaws.com": "AWS S3", "cloudfront.net": "AWS CloudFront", "azurewebsites.net": "Azure App Service",
    "cloudapp.net": "Azure Cloud Service", "trafficmanager.net": "Azure Traffic Manager", "blob.core.windows.net": "Azure Blob",
    "herokuapp.com": "Heroku", "github.io": "GitHub Pages", "netlify.app": "Netlify", "zendesk.com": "Zendesk",
    "freshdesk.com": "Freshdesk", "ghost.io": "Ghost", "pantheonsite.io": "Pantheon", "wpengine.com": "WP Engine",
    "surge.sh": "Surge", "bitbucket.io": "Bitbucket", "readme.io": "ReadMe", "helpscoutdocs.com": "HelpScout",
    "azureedge.net": "Azure CDN", "elasticbeanstalk.com": "AWS Elastic Beanstalk", "shopify.com": "Shopify",
}


def vendor_for_host(host: str) -> tuple[str, str] | None:
    h = (host or "").lower()
    best = None
    for k, v in VENDORS.items():
        if k in h and (best is None or len(k) > len(best[0])):
            best = (k, v)
    return best[1] if best else None


def _norm_ver(v: str | None) -> str:
    if not v:
        return ""
    v = v.strip().strip("()/ ")
    m = re.match(r"\d+(?:\.\d+){0,3}", v)
    return m.group(0) if m else ""


def precision_of(v: str) -> str:
    if not v:
        return "unknown"
    n = v.count(".")
    return "exact" if n >= 2 else "minor" if n == 1 else "major"


def detect(probe: dict) -> list[dict]:
    web = probe.get("web") or {}
    headers = web.get("headers") or {}
    cookies = " ".join(web.get("cookie_names") or [])
    html = (web.get("body_excerpt") or "") + " " + (web.get("title") or "")
    meta = web.get("meta") or {}
    script_urls = [j["url"] for j in probe.get("js", [])] + [r["url"] for r in probe.get("third_party_resources", []) if r.get("type") == "script"]
    js_libs: dict[str, str] = {}
    for j in probe.get("js", []):
        js_libs.update(j.get("libs") or {})
    js_libs.update((probe.get("inline_js") or {}).get("libs") or {})

    found: dict[str, dict] = {}
    for product, cv, cp, cat, matchers in SIGS:
        for where, rx, vg, conf in matchers:
            texts: list[tuple[str, str]] = []
            if where.startswith("header:"):
                hv = headers.get(where.split(":", 1)[1])
                if hv:
                    texts.append((hv, f"HTTP header {where.split(':', 1)[1]}: {hv}"))
            elif where == "cookie" and cookies:
                texts.append((cookies, f"Set-Cookie names: {cookies[:120]}"))
            elif where == "html" and html:
                texts.append((html, "HTML body"))
            elif where.startswith("meta:"):
                mv = meta.get(where.split(":", 1)[1])
                if mv is not None and mv != "":
                    texts.append((mv, f"<meta {where.split(':', 1)[1]}=\"{mv}\">"))
            elif where == "script_url":
                texts.extend((u, f"<script src=\"{u}\">") for u in script_urls)
            elif where.startswith("js_lib:"):
                lv = js_libs.get(where.split(":", 1)[1])
                if lv:
                    texts.append((lv, f"JS bundle banner: {where.split(':', 1)[1]} v{lv}"))
            for text, ev in texts:
                m = re.search(rx, text, re.I)
                if not m:
                    continue
                ver = _norm_ver(m.group(vg)) if vg and m.lastindex and m.lastindex >= vg else ""
                cur = found.get(product)
                score = conf + (0.03 if ver else 0)
                if cur is None or score > cur["_score"]:
                    found[product] = {
                        "product": product, "vendor": cv, "cpe_product": cp, "category": cat,
                        "version": ver, "version_precision": precision_of(ver),
                        "evidence": ev[:300], "source": where, "confidence": round(min(conf, 0.99), 2), "_score": score,
                        "cpe": f"cpe:2.3:a:{cv}:{cp}:{ver or '*'}:*:*:*:*:*:*:*",
                    }
    # TLS stack facts
    tls = probe.get("tls") or {}
    out = []
    for v in found.values():
        v.pop("_score", None)
        out.append(v)
    if tls.get("tls_version") in ("TLSv1", "TLSv1.1"):
        out.append({"product": "Legacy TLS", "vendor": "", "cpe_product": "", "category": "tls", "version": tls["tls_version"],
                    "version_precision": "exact", "evidence": f"Negotiated {tls['tls_version']} / {tls.get('cipher')}", "source": "tls",
                    "confidence": 0.99, "cpe": ""})
    return out
