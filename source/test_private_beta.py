"""Integration tests with temporary SQLite and synthetic accounts only."""
import os,tempfile,subprocess,sys,time,socket,unittest,json,urllib.request,urllib.error,http.cookiejar,sqlite3
from pathlib import Path
ROOT=Path(__file__).parent
class PrivateBeta(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory()
        with socket.socket() as sock:
            sock.bind(("127.0.0.1",0));port=sock.getsockname()[1]
        cls.origin=f"http://127.0.0.1:{port}"
        cls.db=Path(cls.tmp.name)/"test.sqlite"
        cls.env={**os.environ,"PORT":str(port),"NUTRIO_DB":str(cls.db),"NUTRIO_PUBLIC_ORIGIN":cls.origin}
        cls.p=subprocess.Popen([sys.executable,str(ROOT/"server.py")],env=cls.env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        for _ in range(100):
            try:
                with urllib.request.urlopen(cls.origin+"/login",timeout=1):break
            except OSError:time.sleep(.05)
        else:
            cls.p.terminate();cls.p.wait();raise RuntimeError("Server did not start")
    @classmethod
    def tearDownClass(cls):
        cls.p.terminate();cls.p.wait();cls.tmp.cleanup()
    def client(self):return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    def req(self,c,path,body=None,account=None,origin=None):
        h={"Origin":origin or self.origin,"Content-Type":"application/json"}
        if account is not None:h["X-Nutrio-Account"]=str(account)
        r=urllib.request.Request(self.origin+path,data=None if body is None else json.dumps(body).encode(),headers=h)
        try:
            with c.open(r,timeout=10) as x:return x.status,json.loads(x.read())
        except urllib.error.HTTPError as e:return e.code,json.loads(e.read())
    def invite(self):
        return subprocess.check_output([sys.executable,str(ROOT/"server.py"),"invite"],env=self.env,text=True).strip().split("#invite=")[1]
    def test_private_flow(self):
        a,b=self.client(),self.client()
        pw="test-only-secret-24!"
        invite1,invite2=self.invite(),self.invite()
        self.assertEqual(self.req(a,"/api/account")[0],401)
        self.assertEqual(self.req(a,"/api/register",{"email":"a@example.test","password":pw})[0],403)
        self.assertEqual(self.req(a,"/api/register",{"email":"a@example.test","password":pw,"invite":invite1})[0],200)
        self.assertEqual(self.req(b,"/api/register",{"email":"b@example.test","password":pw,"invite":invite1})[0],403)
        self.assertEqual(self.req(b,"/api/register",{"email":"b@example.test","password":pw,"invite":invite2})[0],200)
        _,x=self.req(a,"/api/account");_,y=self.req(b,"/api/account")
        aid,bid=x["account_id"],y["account_id"]
        self.assertNotEqual(aid,bid)
        state=x["state"];state["meals"].append({"id":"m1","date":"2026-12-10","name":"Przepis testowy","ingredients":"jabłko, jogurt","slot":"Śniadanie","icon":"🥣"})
        state["profile"]["activity"]="Koszykówka"
        data={"revision":0,"state":state}
        self.assertEqual(self.req(a,"/api/state",data,aid,origin="https://example.test")[0],403)
        self.assertEqual(self.req(b,"/api/state",data,aid)[0],409)
        self.assertEqual(self.req(a,"/api/state",data,aid)[0],200)
        self.assertEqual(self.req(a,"/api/state",data,aid)[0],409)
        self.assertEqual(self.req(b,"/api/account")[1]["state"]["meals"],[])
        self.assertEqual(self.req(a,"/api/logout",{},aid)[0],200)
        self.assertEqual(self.req(a,"/api/account")[0],401)
        c=self.client()
        self.assertEqual(self.req(c,"/api/login",{"email":"a@example.test","password":pw})[0],200)
        self.assertEqual(self.req(c,"/api/account")[1]["state"],state)
        self.assertEqual(self.req(c,"/api/delete-account",{"password":pw},aid)[0],200)
        self.assertEqual(self.req(c,"/api/account")[0],401)
        self.assertEqual(self.req(b,"/api/account")[0],200)
    def test_invite_expiry_revocation_and_rollback(self):
        import invitations
        with sqlite3.connect(":memory:") as c:
            invitations.init_invites(c)
            t=invitations.issue(c)
            self.assertTrue(invitations.revoke(c,t))
            self.assertFalse(invitations.consume(c,t))
            t=invitations.issue(c)
            c.execute("UPDATE invitations SET expires=0 WHERE token_hash=?",(invitations.token_hash(t),))
            self.assertFalse(invitations.consume(c,t))
            t=invitations.issue(c);c.commit()
            self.assertTrue(invitations.consume(c,t));c.rollback()
            self.assertTrue(invitations.consume(c,t))
            self.assertFalse(invitations.consume(c,t))
if __name__=="__main__":unittest.main(verbosity=2)
