"""Nutrio private-beta development backend. Python 3.10+; not a production server.
Run on loopback; configure a separate reviewed HTTPS host before use with real accounts.
"""
import os,json,sqlite3,hashlib,hmac,secrets,time,threading,re,sys
from pathlib import Path
from urllib.parse import urlsplit,parse_qs
from urllib.error import HTTPError,URLError
from http.cookies import SimpleCookie
from http.server import ThreadingHTTPServer,BaseHTTPRequestHandler
from invitations import init_invites,issue,consume,revoke
from product_lookup import lookup,LookupLimit

ROOT=Path(__file__).resolve().parent
DB=Path(os.environ.get("NUTRIO_DB",str(Path.home()/".nutrio"/"nutrio.sqlite3")))
PORT=int(os.environ.get("PORT","8000"))
ORIGIN=os.environ.get("NUTRIO_PUBLIC_ORIGIN",f"http://127.0.0.1:{PORT}").rstrip("/")
URL=urlsplit(ORIGIN)
HTTPS=URL.scheme=="https"
if URL.scheme not in ("http","https") or not URL.hostname or URL.path or URL.query or URL.fragment or URL.username or (not HTTPS and URL.hostname not in ("localhost","127.0.0.1")):raise RuntimeError("Invalid origin")
HOSTS={URL.netloc}
if not HTTPS:HOSTS.update({f"localhost:{PORT}",f"127.0.0.1:{PORT}"})
COOKIE="__Host-nutrio_session" if HTTPS else "nutrio_session"
MAX_STATE=8_000_000; TTL=14*86400; ROUNDS=600000
RATE={}; LOCK=threading.Lock()
PROFILE={"name":"","goal":"Energia na co dzień","activity":"Inna aktywność","frequency":"Według samopoczucia","preferences":"","theme":"auto","season":"auto","cooking":"Dowolnie","diet":"Wszystkie","allergies":"","experience":"Jeszcze nie zaczynam","equipment":"Bez sprzętu","sportFocus":"Technika i sprawność","cookTime":"Dowolnie"}
FIELDS={"meals":("id","date","name","ingredients","slot","icon","photo","productCode","productBrand"),"custom":("id","name","ingredients","category","icon","tags","source","steps"),"plans":("id","date","name","ingredients","slot","icon"),"shopping":("id","name","done"),"activities":("id","date","name","type","time")}
def fresh():
    return {**{k:[] for k in (*FIELDS,"favorites")},"water":{},"notes":{},"profile":PROFILE.copy()}
def connect():
    c=sqlite3.connect(DB,timeout=10)
    c.row_factory=sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    return c
def init():
    DB.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    with connect() as c:
        c.executescript("""PRAGMA journal_mode=WAL;
        CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY AUTOINCREMENT,email TEXT NOT NULL UNIQUE,salt BLOB NOT NULL,password_hash BLOB NOT NULL,state TEXT NOT NULL,revision INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY,user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,expires INTEGER NOT NULL);
        CREATE INDEX IF NOT EXISTS session_user ON sessions(user_id);""")
        init_invites(c)
    try: DB.chmod(0o600)
    except OSError: pass
def digest(token):return hashlib.sha256(token.encode()).hexdigest()
def password_hash(password,salt):return hashlib.pbkdf2_hmac("sha256",password.encode(),salt,ROUNDS)
def rate(key,maximum,seconds):
    now=time.monotonic()
    with LOCK:
        if len(RATE)>10000:
            for k,v in list(RATE.items()):
                if v[1]<=now:del RATE[k]
            if len(RATE)>10000 and key not in RATE:return False
        n,expiry=RATE.get(key,(0,now+seconds))
        if expiry<=now:n,expiry=0,now+seconds
        if n>=maximum:return False
        RATE[key]=(n+1,expiry)
        return True
def clean_state(s):
    if not isinstance(s,dict):raise ValueError()
    out=fresh()
    for k in (*FIELDS,"favorites"):
        items=s.get(k)
        if not isinstance(items,list) or len(items)>10000:raise ValueError()
        if k=="favorites":
            if any(not isinstance(x,str) or len(x)>150 for x in items):raise ValueError()
            out[k]=items
            continue
        for item in items:
            if not isinstance(item,dict) or not isinstance(item.get("id"),str) or not isinstance(item.get("name"),str):raise ValueError()
            clean={}
            for f in FIELDS[k]:
                if f not in item:continue
                x=item[f]
                if f=="done":
                    if type(x) is not bool:raise ValueError()
                elif f=="tags":
                    if not isinstance(x,list) or len(x)>50 or any(not isinstance(y,str) or len(y)>100 for y in x):raise ValueError()
                elif f=="productCode":
                    if not isinstance(x,str) or not re.fullmatch(r"\d{8,14}",x):raise ValueError()
                elif f=="photo":
                    if not isinstance(x,str) or len(x)>65000 or not re.fullmatch(r"data:image/jpeg;base64,[A-Za-z0-9+/=]+",x):raise ValueError()
                elif not isinstance(x,str) or len(x)>10000:raise ValueError()
                clean[f]=x
            out[k].append(clean)
    for k in ("water","notes"):
        v=s.get(k)
        if not isinstance(v,dict) or len(v)>10000:raise ValueError()
        for d,x in v.items():
            if not re.fullmatch(r"\d{4}-\d{2}-\d{2}",d) or (k=="water" and type(x) is not bool) or (k=="notes" and (not isinstance(x,str) or len(x)>10000)):raise ValueError()
            out[k][d]=x
    p=s.get("profile")
    if not isinstance(p,dict):raise ValueError()
    for k in PROFILE:
        x=p.get(k,PROFILE[k])
        if not isinstance(x,str) or len(x)>5000:raise ValueError()
        out["profile"][k]=x
    return out

class Handler(BaseHTTPRequestHandler):
    def allowed_host(self):return self.headers.get("Host","") in HOSTS
    def reply(self,status,data,ctype="application/json; charset=utf-8",cookie=None,location=None,csp=None):
        if isinstance(data,dict):data=json.dumps(data,ensure_ascii=False,separators=(",",":")).encode()
        self.send_response(status)
        self.send_header("Content-Type",ctype)
        self.send_header("Content-Length",str(len(data)))
        self.send_header("Cache-Control","no-store")
        self.send_header("X-Content-Type-Options","nosniff")
        self.send_header("Referrer-Policy","no-referrer")
        self.send_header("X-Frame-Options","DENY")
        self.send_header("Content-Security-Policy",csp or "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; worker-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
        if HTTPS:self.send_header("Strict-Transport-Security","max-age=31536000")
        if cookie:self.send_header("Set-Cookie",cookie)
        if location:self.send_header("Location",location)
        self.end_headers(); self.wfile.write(data)
    def error(self,status,message):return self.reply(status,{"error":message})
    def token(self):
        try:
            v=SimpleCookie(self.headers.get("Cookie",""))[COOKIE].value
            return digest(v) if re.fullmatch(r"[A-Za-z0-9_-]{43}",v) else None
        except (KeyError,ValueError):return None
    def user(self):
        token=self.token()
        if not token:return None
        with connect() as c:
            return c.execute("SELECT users.* FROM users JOIN sessions ON users.id=sessions.user_id WHERE sessions.token=? AND sessions.expires>?",(token,int(time.time()))).fetchone()
    def cookie(self,value,age):
        return f"{COOKIE}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={age}"+("; Secure" if HTTPS else "")
    def new_session(self,c,user_id):
        token=secrets.token_urlsafe(32)
        c.execute("DELETE FROM sessions WHERE expires<=? OR token=?",(int(time.time()),self.token()))
        c.execute("INSERT INTO sessions VALUES(?,?,?)",(digest(token),user_id,int(time.time())+TTL))
        return self.cookie(token,TTL)
    def body(self,limit):
        if self.headers.get("Content-Type","").split(";")[0]!="application/json":raise ValueError()
        size=int(self.headers.get("Content-Length","0"))
        if not 0<size<=limit:raise ValueError()
        d=json.loads(self.rfile.read(size))
        if not isinstance(d,dict):raise ValueError()
        return d
    def do_GET(self):
        if not self.allowed_host():return self.error(403,"Nieprawidłowy adres serwera.")
        path=urlsplit(self.path).path
        if path in ("/","/index.html","/login"):
            u=self.user()
            if path=="/login" and u:return self.reply(303,b"",location="/")
            if path!="/login" and not u:return self.reply(303,b"",location="/login")
            return self.reply(200,(ROOT/("login.html" if path=="/login" else "index.html")).read_bytes(),"text/html; charset=utf-8")
        if path=="/vision-worker.mjs":
            return self.reply(200,(ROOT.parent/"vision-worker.mjs").read_bytes(),"application/javascript; charset=utf-8",csp="default-src 'none'; script-src 'self' https://cdn.jsdelivr.net 'wasm-unsafe-eval'; connect-src https://cdn.jsdelivr.net https://huggingface.co https://*.huggingface.co https://*.hf.co; worker-src 'self' blob:; img-src data: blob:; object-src 'none'")
        if path not in ("/api/account","/api/products","/api/status"):return self.error(404,"Nie znaleziono.")
        u=self.user()
        if not u:return self.error(401,"Zaloguj się.")
        if path=="/api/account":return self.reply(200,{"account_id":u["id"],"email":u["email"],"revision":u["revision"],"state":json.loads(u["state"])})
        if path=="/api/status":return self.reply(200,{"vision_configured":False,"vision_mode":"browser-local","mode":"private-beta"})
        if self.headers.get("X-Nutrio-Account")!=str(u["id"]):return self.error(409,"Konto zmieniło się. Odśwież stronę.")
        q=parse_qs(urlsplit(self.path).query).get("q",[""])[0].strip()
        if not 2<=len(q)<=120:return self.error(400,"Wpisz nazwę produktu lub kod kreskowy.")
        if not rate(("product",u["id"]),15,60):return self.error(429,"Za dużo zapytań.")
        try:return self.reply(200,{"products":lookup(q),"source":"Open Food Facts"})
        except LookupLimit:return self.error(429,"Limit wyszukiwania. Spróbuj za minutę.")
        except (HTTPError,URLError,TimeoutError,OSError,ValueError):return self.error(503,"Baza produktów jest chwilowo niedostępna.")
    def do_POST(self):
        if not self.allowed_host() or self.headers.get("Origin")!=URL.scheme+"://"+self.headers.get("Host",""):return self.error(403,"Żądanie spoza strony.")
        path=self.path
        if path in ("/api/register","/api/login"):
            if not rate(("auth",self.client_address[0]),30,600):return self.error(429,"Za dużo prób.")
            try:
                b=self.body(4096);email=b.get("email","");password=b.get("password","")
                if not isinstance(email,str) or not isinstance(password,str):raise ValueError()
                email=email.strip().lower()
                if len(email)>254 or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+",email) or not 12<=len(password)<=128:raise ValueError()
            except (ValueError,TypeError):return self.error(400,"Podaj poprawny e-mail i hasło od 12 do 128 znaków.")
            if not rate(("email",email),8,600):return self.error(429,"Za dużo prób.")
            with connect() as c:
                if path=="/api/register":
                    c.execute("BEGIN IMMEDIATE")
                    if not consume(c,b.get("invite")):
                        c.rollback()
                        return self.error(403,"Zaproszenie jest nieprawidłowe, wygasło lub zostało wykorzystane.")
                    salt=secrets.token_bytes(16);hashed=password_hash(password,salt)
                    try:
                        cur=c.execute("INSERT INTO users(email,salt,password_hash,state) VALUES(?,?,?,?)",(email,salt,hashed,json.dumps(fresh(),ensure_ascii=False)));uid=cur.lastrowid
                    except sqlite3.IntegrityError:
                        c.rollback()
                        return self.error(409,"Nie udało się utworzyć konta.")
                else:
                    u=c.execute("SELECT * FROM users WHERE email=?",(email,)).fetchone()
                    hashed=password_hash(password,u["salt"] if u else b"\x00"*16)
                    if not u or not hmac.compare_digest(hashed,u["password_hash"]):return self.error(401,"Nieprawidłowy e-mail lub hasło.")
                    uid=u["id"]
                cookie=self.new_session(c,uid)
            return self.reply(200,{"ok":True},cookie=cookie)
        u=self.user()
        if not u:return self.error(401,"Sesja wygasła. Zaloguj się.")
        if self.headers.get("X-Nutrio-Account")!=str(u["id"]):return self.error(409,"Konto zmieniło się w innej karcie. Odśwież stronę.")
        if path=="/api/logout":
            with connect() as c:c.execute("DELETE FROM sessions WHERE token=?",(self.token(),))
            return self.reply(200,{"ok":True},cookie=self.cookie("",0))
        if path=="/api/state":
            try:
                b=self.body(MAX_STATE);revision=b.get("revision")
                if type(revision) is not int or revision<0:raise ValueError()
                state=json.dumps(clean_state(b.get("state")),ensure_ascii=False,separators=(",",":"))
            except (ValueError,TypeError,OverflowError):return self.error(400,"Nieprawidłowy lub za duży dziennik.")
            with connect() as c:
                cur=c.execute("UPDATE users SET state=?,revision=revision+1 WHERE id=? AND revision=?",(state,u["id"],revision))
                if cur.rowcount!=1:return self.error(409,"Dziennik zmienił się na innym urządzeniu. Zapisz kopię i odśwież.")
            return self.reply(200,{"revision":revision+1})
        if path=="/api/delete-account":
            try:
                p=self.body(4096).get("password")
                if not isinstance(p,str) or not 12<=len(p)<=128:raise ValueError()
            except ValueError:return self.error(400,"Podaj hasło.")
            if not rate(("delete",u["id"]),5,600):return self.error(429,"Za dużo prób.")
            if not hmac.compare_digest(password_hash(p,u["salt"]),u["password_hash"]):return self.error(401,"Nieprawidłowe hasło.")
            with connect() as c:c.execute("DELETE FROM users WHERE id=?",(u["id"],))
            return self.reply(200,{"ok":True},cookie=self.cookie("",0))
        if path=="/api/vision":return self.error(503,"Vision Free działa lokalnie.")
        return self.error(404,"Nie znaleziono.")
    def log_message(self,fmt,*args):pass

if __name__=="__main__":
    init()
    if len(sys.argv)>1:
        with connect() as c:
            if sys.argv[1]=="invite":
                token=issue(c,int(sys.argv[2]) if len(sys.argv)>2 else 48)
                print(ORIGIN+"/login#invite="+token)
            elif sys.argv[1]=="revoke":
                import getpass
                print("OK" if revoke(c,getpass.getpass("Token: ")) else "Not found or already used")
            else:raise SystemExit("Use: server.py [invite [hours] | revoke]")
    else:
        print("Nutrio private beta (development only): "+ORIGIN,flush=True)
        ThreadingHTTPServer(("127.0.0.1",PORT),Handler).serve_forever()
