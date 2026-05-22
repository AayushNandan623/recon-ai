_CNAME_MAP = [
    (["amazonaws.com", "cloudfront.net", "elasticbeanstalk.com", "elb.amazonaws.com", "s3.amazonaws.com", "s3-website"], "aws"),
    (["googleusercontent.com", "storage.googleapis.com", "run.app", "appspot.com", "cloudfunctions.net", "googleapis.com"], "gcp"),
    (["azurewebsites.net", "blob.core.windows.net", "cloudapp.net", "trafficmanager.net", "azure-api.net", "windows.net"], "azure"),
    (["cloudflare.com", "cloudflare.net", "pages.dev", "workers.dev"], "cloudflare"),
    (["fastly.net", "fastlylb.net"], "fastly"),
    (["akamai.net", "akamaized.net", "edgekey.net", "edgesuite.net"], "akamai"),
    (["herokudns.com", "herokuapp.com"], "heroku"),
    (["netlify.com", "netlify.app"], "netlify"),
    (["vercel.app", "vercel-dns.com", "now.sh"], "vercel"),
    (["github.io"], "github"),
    (["pantheonsite.io"], "pantheon"),
    (["shopify.com", "myshopify.com"], "shopify"),
]

_IP_PREFIXES = {
    "aws": ["52.", "54.", "34.", "3.", "18.", "13.", "35.", "44.", "99.", "107."],
    "gcp": ["34.64.", "34.80.", "34.96.", "34.102.", "34.116.", "35.186.", "35.224."],
    "azure": ["20.", "40.", "104.", "137.", "138.", "168.63.", "191."],
}


def detect_cloud_provider(a_records: list[str], cname: str, subdomain: str = "") -> str:
    cname_lower = (cname or "").lower()
    sub_lower = (subdomain or "").lower()
    for patterns, provider in _CNAME_MAP:
        if any(pattern in cname_lower or pattern in sub_lower for pattern in patterns):
            return provider
    for ip in a_records or []:
        for provider, prefixes in _IP_PREFIXES.items():
            if any(ip.startswith(prefix) for prefix in prefixes):
                return provider
    return ""
