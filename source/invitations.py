"""One-use, expiring invitation tokens. Only token hashes are persisted."""
import hashlib
import secrets
import re
import time

def init_invites(c):
    c.execute("""CREATE TABLE IF NOT EXISTS invitations (
        token_hash TEXT PRIMARY KEY, expires INTEGER NOT NULL,
        used_at INTEGER, revoked_at INTEGER
    )""")

def token_hash(token):
    if not isinstance(token,str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}",token):
        return None
    return hashlib.sha256(token.encode("ascii")).hexdigest()

def issue(c, hours=48):
    if type(hours) is not int or not 1 <= hours <= 168:
        raise ValueError("Invite expiry must be 1–168 hours")
    token=secrets.token_urlsafe(32)
    c.execute("INSERT INTO invitations(token_hash,expires) VALUES (?,?)",
              (token_hash(token), int(time.time())+hours*3600))
    return token

def consume(c, token):
    """Call inside the same transaction as creation of the user."""
    digest=token_hash(token)
    if not digest:
        return False
    now=int(time.time())
    return c.execute("""UPDATE invitations SET used_at=?
        WHERE token_hash=? AND expires>? AND used_at IS NULL AND revoked_at IS NULL""",
        (now,digest,now)).rowcount==1

def revoke(c, token):
    digest=token_hash(token)
    return bool(digest and c.execute("""UPDATE invitations SET revoked_at=?
        WHERE token_hash=? AND used_at IS NULL AND revoked_at IS NULL""",
        (int(time.time()),digest)).rowcount==1)
