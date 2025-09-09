# phishink url
import tldextract
import Levenshtein as lv 


legitame_domain = ["google.com", "facebook.com", "apple.com", "microsoft.com"]

test_url = ["https://g00gle.com", "https://faceb00k.com", "https://apple.com", "http://micros0ft.co"]

def extract_domain(url):
        extracted = tldextract.extract(url)
        print(extracted.subdomain)

def verif(domain_url, legitame_domain, threshold=0.9):
    extracted = tldextract.extract(domain_url)
    domain = f"{extracted.domain}.{extracted.suffix}"
    is_legit = False
    for legit in legitame_domain:
        similarity = lv.ratio(domain, legit)
        if similarity >= threshold:
            print(f"URL is clean: {domain_url} (matched: {legit}, similarity: {similarity:.2f})")
            is_legit = True
            break
    if not is_legit:
        print(f"Phishing detected: {domain_url} (domain: {domain})")

for url in test_url:
    verif(url, legitame_domain)

