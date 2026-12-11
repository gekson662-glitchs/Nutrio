"""Read-only product lookup with bounded cache and request rate."""
import json,re,time,threading,os
from urllib.parse import urlencode
from urllib.request import Request,urlopen
from urllib.error import HTTPError
FIELDS="code,product_name,product_name_pl,brands,quantity,ingredients_text,ingredients_text_pl,allergens_tags,traces_tags,additives_tags,categories,labels,last_modified_t"
CACHE={};LOCK=threading.Lock();HISTORY=[]
class LookupLimit(Exception):pass
def clean_text(v,n=2000):
    return v.strip()[:n] if isinstance(v,str) else ""
def clean_tags(v):
    return [clean_text(x,100) for x in v[:40] if isinstance(x,str)] if isinstance(v,list) else []
def normalize(p):
    if not isinstance(p,dict):return None
    code=clean_text(p.get("code"),30);name=clean_text(p.get("product_name_pl") or p.get("product_name"),180)
    if not re.fullmatch(r"\d{8,14}",code) or not name:return None
    return dict(code=code,name=name,brand=clean_text(p.get("brands"),180),quantity=clean_text(p.get("quantity"),80),ingredients=clean_text(p.get("ingredients_text_pl") or p.get("ingredients_text"),5000),allergens=clean_tags(p.get("allergens_tags")),traces=clean_tags(p.get("traces_tags")),additives=clean_tags(p.get("additives_tags")),categories=clean_text(p.get("categories"),500),labels=clean_text(p.get("labels"),500),updated=p.get("last_modified_t") if type(p.get("last_modified_t")) is int and 0<p["last_modified_t"]<4102444800 else None)
def lookup(query,fetch=None):
    query=" ".join(query.split());code=bool(re.fullmatch(r"\d{8,14}",query));key=query.casefold();now=time.monotonic()
    with LOCK:
        hit=CACHE.get(key)
        if hit and now-hit[0]<900:return hit[1]
        HISTORY[:]=[(t,c) for t,c in HISTORY if now-t<60]
        if sum(c==code for t,c in HISTORY)>=(12 if code else 8):raise LookupLimit()
        HISTORY.append((now,code))
    if code:url="https://world.openfoodfacts.org/api/v2/product/"+query+".json?"+urlencode({"fields":FIELDS})
    else:url="https://world.openfoodfacts.org/cgi/search.pl?"+urlencode({"search_terms":query,"search_simple":1,"action":"process","json":1,"page_size":20,"fields":FIELDS})
    if fetch is None:
        contact=os.getenv("NUTRIO_OFF_CONTACT","local-development")
        req=Request(url,headers={"User-Agent":f"Nutrio/0.9 ({contact})","Accept":"application/json"})
        try:
            with urlopen(req,timeout=12) as r:raw=r.read(1500001)
        except HTTPError as e:
            if e.code==404 and code:return []
            raise
        if len(raw)>1500000:raise ValueError("Response too large")
        data=json.loads(raw)
    else:data=fetch(url)
    if not isinstance(data,dict):raise ValueError("Invalid response")
    items=[data.get("product")] if code else data.get("products",[])
    if not isinstance(items,list):raise ValueError("Invalid results")
    rows=[];seen=set()
    for p in items[:20]:
        row=normalize(p)
        if row and row["code"] not in seen:seen.add(row["code"]);rows.append(row)
    with LOCK:
        if len(CACHE)>=256:CACHE.pop(next(iter(CACHE)))
        CACHE[key]=(now,rows)
    return rows
