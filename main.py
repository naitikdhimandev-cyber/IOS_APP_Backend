import os
import re
import json
import time
import hmac
import base64
import shutil
import smtplib
import sqlite3
import hashlib
import secrets
import uuid
import threading
from email.message import EmailMessage
from collections import defaultdict
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import List, Optional
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel

app = FastAPI(title="Outing Backend Server", version="2.2.0")

# --- TOKEN BUCKET RATE LIMITING & REQUEST MANAGEMENT ---
class TokenBucket:
    """Thread-safe Token Bucket for smooth burst + sustained rate limiting."""
    __slots__ = ("capacity", "refill_rate", "tokens", "last_refill", "last_seen")

    def __init__(self, capacity: float, refill_rate: float, now: float):
        self.capacity = capacity
        self.refill_rate = refill_rate
        self.tokens = capacity
        self.last_refill = now
        self.last_seen = now

    def consume(self, now: float, cost: float = 1.0) -> tuple[bool, int, int]:
        elapsed = max(0.0, now - self.last_refill)
        self.tokens = min(self.capacity, self.tokens + elapsed * self.refill_rate)
        self.last_refill = now
        self.last_seen = now

        if self.tokens >= cost:
            self.tokens -= cost
            reset_sec = max(0, int((self.capacity - self.tokens) / self.refill_rate)) if self.refill_rate > 0 else 0
            return True, int(self.tokens), reset_sec

        wait_sec = max(1, int((cost - self.tokens) / self.refill_rate) + 1) if self.refill_rate > 0 else 60
        return False, 0, wait_sec


class RateLimitMiddleware:
    """Per-IP multi-tier Token Bucket middleware with automatic stale bucket eviction."""
    TIERS = {
        "auth": (10.0, 20.0 / 60.0),   # 10 burst, 20 req/min sustained
        "ai":   (15.0, 30.0 / 60.0),   # 15 burst, 30 req/min sustained
        "api":  (60.0, 120.0 / 60.0),  # 60 burst, 120 req/min sustained
    }

    def __init__(self, app_instance, max_buckets: int = 2000, bucket_ttl: float = 300.0):
        self.app_instance = app_instance
        self.max_buckets = max_buckets
        self.bucket_ttl = bucket_ttl
        self.buckets: dict[str, TokenBucket] = {}
        self.lock = threading.Lock()
        self._last_prune = time.monotonic()

    def _classify_tier(self, path: str, method: str) -> str:
        if path.startswith("/api/auth/"):
            return "auth"
        if path.startswith("/api/smart-engine/") or (method == "POST" and path.endswith("/cards")):
            return "ai"
        return "api"

    def _prune_stale_buckets(self, now: float):
        if now - self._last_prune < 60.0 and len(self.buckets) < self.max_buckets:
            return
        self._last_prune = now
        cutoff = now - self.bucket_ttl
        stale = [k for k, b in self.buckets.items() if b.last_seen < cutoff]
        for k in stale:
            del self.buckets[k]
        # Hard cap eviction (oldest seen first)
        if len(self.buckets) >= self.max_buckets:
            by_age = sorted(self.buckets.items(), key=lambda kv: kv[1].last_seen)
            for k, _ in by_age[: len(self.buckets) // 4]:
                del self.buckets[k]

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app_instance(scope, receive, send)
            return

        path = scope.get("path", "/")
        method = scope.get("method", "GET")

        if method == "OPTIONS" or path in ("/", "/api/health"):
            await self.app_instance(scope, receive, send)
            return

        headers = {k.lower(): v for k, v in scope.get("headers", [])}
        forwarded = headers.get(b"x-forwarded-for", b"").decode("utf-8", errors="ignore")
        client_ip = forwarded.split(",")[0].strip() if forwarded else (scope.get("client") or ("unknown", 0))[0]

        tier = self._classify_tier(path, method)
        capacity, refill_rate = self.TIERS[tier]
        bucket_key = f"{client_ip}:{tier}"
        now = time.monotonic()

        with self.lock:
            self._prune_stale_buckets(now)
            bucket = self.buckets.get(bucket_key)
            if bucket is None:
                bucket = TokenBucket(capacity=capacity, refill_rate=refill_rate, now=now)
                self.buckets[bucket_key] = bucket
            allowed, remaining, wait_or_reset = bucket.consume(now)

        limit_int = int(capacity)
        policy = f"token-bucket; tier={tier}; burst={limit_int}"

        if not allowed:
            resp = JSONResponse(
                status_code=429,
                content={
                    "detail": "Rate limit exceeded. Please slow down and try again shortly.",
                    "tier": tier,
                    "retry_after_seconds": wait_or_reset,
                },
                headers={
                    "Retry-After": str(wait_or_reset),
                    "X-RateLimit-Limit": str(limit_int),
                    "X-RateLimit-Remaining": "0",
                    "X-RateLimit-Reset": str(wait_or_reset),
                    "X-RateLimit-Policy": policy,
                },
            )
            await resp(scope, receive, send)
            return

        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                hdrs = list(message.get("headers", []))
                hdrs.append((b"x-ratelimit-limit", str(limit_int).encode()))
                hdrs.append((b"x-ratelimit-remaining", str(remaining).encode()))
                hdrs.append((b"x-ratelimit-reset", str(wait_or_reset).encode()))
                hdrs.append((b"x-ratelimit-policy", policy.encode()))
                message["headers"] = hdrs
            await send(message)

        await self.app_instance(scope, receive, send_with_headers)


class RequestGuardMiddleware:
    """Enforces max payload size, attaches X-Request-ID and X-Process-Time headers, and bumps sync version on writes."""
    MAX_BODY_BYTES = 12 * 1024 * 1024  # 12 MB safety cap

    def __init__(self, app_instance):
        self.app_instance = app_instance

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app_instance(scope, receive, send)
            return

        headers = {k.lower(): v for k, v in scope.get("headers", [])}
        content_len_raw = headers.get(b"content-length", b"0").decode("ascii", errors="ignore")
        try:
            content_len = int(content_len_raw) if content_len_raw else 0
        except ValueError:
            content_len = 0

        if content_len > self.MAX_BODY_BYTES:
            resp = JSONResponse(
                status_code=413,
                content={"detail": "Payload too large. Maximum allowed size is 12 MB."},
            )
            await resp(scope, receive, send)
            return

        req_id = headers.get(b"x-request-id", b"").decode("utf-8", errors="ignore").strip() or uuid.uuid4().hex[:12]
        method = scope.get("method", "GET")
        path = scope.get("path", "/")
        start = time.perf_counter()

        # Hydrate SQLite from MongoDB Atlas before handling API requests if a newer version exists
        if path.startswith("/api/") and path != "/api/health":
            mongo_hydrate_if_stale(force_version_check=(path == "/api/sync/version" or method != "GET"))

        async def send_with_meta(message):
            if message["type"] == "http.response.start":
                status_code = message.get("status", 200)
                if method in ("POST", "PUT", "DELETE", "PATCH") and status_code < 400:
                    if not path.startswith("/api/auth/login") and not path.startswith("/api/auth/signup/send-otp") and not path.startswith("/api/auth/register/check") and not path.startswith("/api/smart-engine/extract"):
                        new_ver = bump_sync_version()
                        mongo_sync_tables_for_path(path, new_ver)
                elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
                hdrs = list(message.get("headers", []))
                hdrs.append((b"x-request-id", req_id.encode()))
                hdrs.append((b"x-process-time", f"{elapsed_ms}ms".encode()))
                message["headers"] = hdrs
            await send(message)

        await self.app_instance(scope, receive, send_with_meta)


_sync_lock = threading.Lock()
_sync_version: int = 1
_sync_updated_at: str = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

def bump_sync_version() -> int:
    global _sync_version, _sync_updated_at
    with _sync_lock:
        _sync_version += 1
        _sync_updated_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        return _sync_version

# --- MONGODB ATLAS PERSISTENCE LAYER (outing_db) ---
_mongo_client = None
_mongo_db = None
_mongo_lock = threading.RLock()
_local_mongo_version: Optional[int] = None
_last_mongo_check: float = 0.0

MONGO_TABLE_PKS = {
    "users": ("id",),
    "crews": ("id",),
    "crew_members": ("crew_id", "user_id"),
    "stories": ("id",),
    "friendships": ("user_id", "friend_id"),
    "friend_requests": ("id",),
    "outings": ("id",),
    "rsvps": ("id",),
    "cards": ("id",),
    "card_votes": ("card_id", "user_id"),
    "card_locks": ("card_id", "user_id"),
    "messages": ("id",),
    "friend_locations": ("user_id",),
    "memories": ("id",),
    "explore_spots": ("id",),
}

def get_mongo_db():
    global _mongo_client, _mongo_db
    uri = os.environ.get("MONGODB_URI", "").strip()
    if not uri:
        return None
    if _mongo_db is not None:
        return _mongo_db
    with _mongo_lock:
        if _mongo_db is not None:
            return _mongo_db
        try:
            from pymongo import MongoClient
            _mongo_client = MongoClient(uri, serverSelectionTimeoutMS=6000)
            db_name = os.environ.get("MONGODB_DB", "outing_db").strip() or "outing_db"
            _mongo_db = _mongo_client[db_name]
            return _mongo_db
        except Exception as e:
            print(f"[MongoDB] Connection init note: {e}")
            return None

def _row_mongo_id(row_dict: dict, pk_cols: tuple[str, ...]) -> str:
    return "|".join(str(row_dict.get(c, "")) for c in pk_cols)

def _sync_single_table_to_mongo(mdb, conn: sqlite3.Connection, table: str):
    pk_cols = MONGO_TABLE_PKS.get(table)
    if not pk_cols:
        return
    rows = conn.execute(f"SELECT * FROM {table}").fetchall()
    docs = []
    for r in rows:
        d = dict(r)
        d["_id"] = _row_mongo_id(d, pk_cols)
        docs.append(d)
    coll = mdb[table]
    coll.delete_many({})
    if docs:
        coll.insert_many(docs, ordered=False)

def _tables_for_path(path: str) -> list[str]:
    if path.startswith("/api/auth/") or path.startswith("/api/users"):
        return ["users", "friend_locations"]
    if "/messages" in path:
        return ["messages"]
    if "/rsvp" in path or "/leave" in path:
        return ["rsvps", "card_locks", "card_votes"]
    if "/cards" in path:
        return ["cards", "card_votes", "card_locks", "outings"]
    if "/memories" in path:
        return ["memories"]
    if "/stories" in path:
        return ["stories"]
    if "/crews" in path:
        return ["crews", "crew_members"]
    if "/friends" in path or "/proximity" in path:
        return ["friendships", "friend_requests", "rsvps"]
    if "/location" in path:
        return ["friend_locations"]
    if "/explore" in path:
        return ["explore_spots"]
    if "/outings" in path:
        return ["outings", "rsvps", "cards", "card_votes", "card_locks", "messages", "memories"]
    return list(MONGO_TABLE_PKS.keys())

def mongo_sync_tables_for_path(path: str, new_version: int):
    mdb = get_mongo_db()
    if mdb is None:
        return
    global _local_mongo_version
    with _mongo_lock:
        try:
            conn = sqlite3.connect(DB_PATH, timeout=15.0)
            conn.row_factory = sqlite3.Row
            for tbl in _tables_for_path(path):
                _sync_single_table_to_mongo(mdb, conn, tbl)
            conn.close()
            now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            mdb["sync_meta"].update_one(
                {"_id": "state"},
                {"$set": {"version": new_version, "updated_at": now_iso}},
                upsert=True,
            )
            _local_mongo_version = new_version
        except Exception as e:
            print(f"[MongoDB] Write sync note: {e}")

def mongo_hydrate_if_stale(force_version_check: bool = False):
    global _local_mongo_version, _last_mongo_check, _sync_version, _sync_updated_at
    mdb = get_mongo_db()
    if mdb is None:
        return
    now_m = time.monotonic()
    if not force_version_check and _local_mongo_version is not None and (now_m - _last_mongo_check) < 5.0:
        return
    with _mongo_lock:
        try:
            _last_mongo_check = now_m
            meta = mdb["sync_meta"].find_one({"_id": "state"})
            if not meta:
                # First-time seed: push bundled SQLite tables into MongoDB Atlas!
                _ensure_sqlite_ready()
                conn = sqlite3.connect(DB_PATH, timeout=15.0)
                conn.row_factory = sqlite3.Row
                for tbl in MONGO_TABLE_PKS:
                    _sync_single_table_to_mongo(mdb, conn, tbl)
                conn.close()
                now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                mdb["sync_meta"].update_one(
                    {"_id": "state"},
                    {"$set": {"version": 1, "updated_at": now_iso}},
                    upsert=True,
                )
                _local_mongo_version = 1
                _sync_version = 1
                _sync_updated_at = now_iso
                return

            remote_ver = int(meta.get("version", 1))
            remote_updated = meta.get("updated_at") or _sync_updated_at
            if _local_mongo_version == remote_ver:
                return

            # Hydrate SQLite from MongoDB Atlas
            _ensure_sqlite_ready()
            with db_write_lock:
                conn = sqlite3.connect(DB_PATH, timeout=30.0)
                conn.execute("PRAGMA foreign_keys = OFF;")
                for tbl in MONGO_TABLE_PKS:
                    docs = list(mdb[tbl].find({}))
                    cols_info = conn.execute(f"PRAGMA table_info({tbl})").fetchall()
                    valid_cols = [c[1] for c in cols_info]
                    if not valid_cols:
                        continue
                    conn.execute(f"DELETE FROM {tbl}")
                    if docs:
                        placeholders = ", ".join("?" for _ in valid_cols)
                        col_list = ", ".join(valid_cols)
                        rows_to_insert = [tuple(d.get(col) for col in valid_cols) for d in docs]
                        conn.executemany(
                            f"INSERT OR REPLACE INTO {tbl} ({col_list}) VALUES ({placeholders})",
                            rows_to_insert,
                        )
                conn.commit()
                conn.execute("PRAGMA foreign_keys = ON;")
                conn.close()

            _local_mongo_version = remote_ver
            with _sync_lock:
                _sync_version = remote_ver
                _sync_updated_at = remote_updated
        except Exception as e:
            print(f"[MongoDB] Hydrate note: {e}")


app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.add_middleware(RateLimitMiddleware)
app.add_middleware(RequestGuardMiddleware)

@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    return JSONResponse(
        status_code=422,
        content={"detail": "Invalid request payload", "errors": exc.errors()},
    )

@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    return JSONResponse(
        status_code=500,
        content={"detail": "Internal server error", "path": request.url.path},
    )

# Resolve writable SQLite DB path (Vercel serverless filesystem is read-only outside /tmp)
_BUNDLED_DB = os.path.join(os.path.dirname(__file__), "outing.db")
if os.environ.get("OUTING_DB_PATH"):
    DB_PATH = os.environ["OUTING_DB_PATH"]
elif os.environ.get("VERCEL"):
    DB_PATH = "/tmp/outing.db"
    if not os.path.exists(DB_PATH) and os.path.exists(_BUNDLED_DB):
        try:
            shutil.copy2(_BUNDLED_DB, DB_PATH)
        except Exception:
            pass
else:
    DB_PATH = _BUNDLED_DB

db_write_lock = threading.RLock()
_db_initialized = False

def _ensure_sqlite_ready():
    global _db_initialized
    if not _db_initialized:
        _db_initialized = True
        try:
            init_db()
        except Exception:
            _db_initialized = False

def get_db(timeout: float = 30.0) -> sqlite3.Connection:
    _ensure_sqlite_ready()
    conn = sqlite3.connect(DB_PATH, timeout=timeout, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA busy_timeout = 30000;")
    return conn

@contextmanager
def db_transaction():
    """Thread-safe write transaction queue for SQLite ensuring no concurrent lock collisions."""
    with db_write_lock:
        conn = get_db()
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

def hash_password(password: str, salt: str = None) -> (str, str):
    if not salt:
        salt = secrets.token_hex(16)
    hashed = hashlib.sha256((password + salt).encode('utf-8')).hexdigest()
    return hashed, salt

def verify_password(password: str, salt: str, hashed: str) -> bool:
    check_hash, _ = hash_password(password, salt)
    return secrets.compare_digest(check_hash, hashed)

def init_db():
    with db_write_lock:
        conn = get_db()
        c = conn.cursor()
        
        # Concurrency & Performance pragmas (WAL mode for simultaneous readers/writers)
        c.execute("PRAGMA journal_mode = WAL;")
        c.execute("PRAGMA synchronous = NORMAL;")
        c.execute("PRAGMA foreign_keys = ON;")
        c.execute("PRAGMA busy_timeout = 30000;")
    
    # 1. Users Table (Real Accounts)
    c.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        username TEXT UNIQUE NOT NULL,
        email TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        password_salt TEXT NOT NULL,
        full_name TEXT NOT NULL,
        city TEXT DEFAULT 'Dehradun, India',
        phone_number TEXT,
        avatar_color TEXT DEFAULT 'FA724C',
        bio TEXT DEFAULT 'Ready to wander!',
        profile_image_base64 TEXT,
        created_at TEXT NOT NULL
    )
    """)
    
    # 1B. Crews Table
    c.execute("""
    CREATE TABLE IF NOT EXISTS crews (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        motto TEXT DEFAULT 'Official Crew',
        accent_emoji TEXT DEFAULT '✨',
        creator_id TEXT,
        image_url TEXT,
        image_base64 TEXT,
        created_at TEXT NOT NULL
    )
    """)
    
    # 1C. Stories Table (Instagram-style 24h stories)
    c.execute("""
    CREATE TABLE IF NOT EXISTS stories (
        id TEXT PRIMARY KEY,
        user_id TEXT,
        user_name TEXT,
        user_avatar TEXT,
        image_url TEXT,
        image_base64 TEXT,
        caption TEXT,
        created_at TEXT NOT NULL
    )
    """)
    
    # 2. Friendships Table
    c.execute("""
    CREATE TABLE IF NOT EXISTS friendships (
        user_id TEXT,
        friend_id TEXT,
        created_at TEXT,
        PRIMARY KEY (user_id, friend_id)
    )
    """)
    
    # 2B. Friend Requests Table
    c.execute("""
    CREATE TABLE IF NOT EXISTS friend_requests (
        id TEXT PRIMARY KEY,
        sender_id TEXT,
        sender_name TEXT,
        target_user_id TEXT,
        status TEXT DEFAULT 'pending',
        created_at TEXT
    )
    """)
    
    # 3. Outings Table
    c.execute("""
    CREATE TABLE IF NOT EXISTS outings (
        id TEXT PRIMARY KEY,
        creator_id TEXT,
        creator_name TEXT,
        title TEXT,
        event_date TEXT,
        venue_name TEXT,
        venue_category TEXT,
        venue_address TEXT,
        notes TEXT,
        created_at TEXT
    )
    """)
    
    # 4. RSVPs Table
    c.execute("""
    CREATE TABLE IF NOT EXISTS rsvps (
        id TEXT PRIMARY KEY,
        outing_id TEXT,
        user_id TEXT,
        user_name TEXT,
        status TEXT,
        updated_at TEXT,
        FOREIGN KEY (outing_id) REFERENCES outings (id)
    )
    """)
    c.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_rsvps_outing_user ON rsvps (outing_id, user_id);")
    
    # 5. Dynamic Cards Table
    c.execute("""
    CREATE TABLE IF NOT EXISTS cards (
        id TEXT PRIMARY KEY,
        outing_id TEXT,
        name TEXT,
        category TEXT,
        location_description TEXT,
        timing TEXT,
        rating REAL,
        votes INTEGER DEFAULT 0,
        icon_name TEXT DEFAULT 'mappin.circle.fill',
        created_by TEXT,
        FOREIGN KEY (outing_id) REFERENCES outings (id)
    )
    """)
    
    # 6. Card Votes Table (prevent duplicate votes by same user)
    c.execute("""
    CREATE TABLE IF NOT EXISTS card_votes (
        card_id TEXT,
        user_id TEXT,
        PRIMARY KEY (card_id, user_id)
    )
    """)
    
    # 6B. Card Locks Table (tracks individual member swipe locks for consensus)
    c.execute("""
    CREATE TABLE IF NOT EXISTS card_locks (
        card_id TEXT,
        user_id TEXT,
        outing_id TEXT,
        locked_at TEXT,
        PRIMARY KEY (card_id, user_id)
    )
    """)
    
    # 6C. Crew Members Table (saved circles of friends)
    c.execute("""
    CREATE TABLE IF NOT EXISTS crew_members (
        crew_id TEXT,
        user_id TEXT,
        user_name TEXT,
        status TEXT DEFAULT 'accepted',
        created_at TEXT NOT NULL,
        PRIMARY KEY (crew_id, user_id)
    )
    """)
    try:
        c.execute("ALTER TABLE crew_members ADD COLUMN status TEXT DEFAULT 'accepted'")
    except Exception:
        pass
    
    # 7. Messages Table
    c.execute("""
    CREATE TABLE IF NOT EXISTS messages (
        id TEXT PRIMARY KEY,
        outing_id TEXT,
        sender_id TEXT,
        sender_name TEXT,
        text TEXT,
        timestamp TEXT,
        FOREIGN KEY (outing_id) REFERENCES outings (id)
    )
    """)
    
    # 8. Friend Live Locations Table
    c.execute("""
    CREATE TABLE IF NOT EXISTS friend_locations (
        user_id TEXT PRIMARY KEY,
        name TEXT,
        latitude REAL,
        longitude REAL,
        status_text TEXT,
        eta_minutes INTEGER,
        distance_km REAL,
        is_at_venue INTEGER DEFAULT 0,
        is_ghost_mode INTEGER DEFAULT 0,
        updated_at TEXT
    )
    """)
    
    # Run automatic migrations for any existing columns
    try:
        f_cols = [info[1] for info in c.execute("PRAGMA table_info(friend_locations);").fetchall()]
        if 'user_id' not in f_cols or 'is_ghost_mode' not in f_cols:
            c.execute("DROP TABLE IF EXISTS friend_locations;")
            c.execute("""
            CREATE TABLE friend_locations (
                user_id TEXT PRIMARY KEY,
                name TEXT,
                latitude REAL,
                longitude REAL,
                status_text TEXT,
                eta_minutes INTEGER,
                distance_km REAL,
                is_at_venue INTEGER DEFAULT 0,
                is_ghost_mode INTEGER DEFAULT 0,
                updated_at TEXT
            );
            """)
        
        # 9. Real Outing Memories / Moments Table
        c.execute("""
        CREATE TABLE IF NOT EXISTS memories (
            id TEXT PRIMARY KEY,
            outing_id TEXT,
            user_id TEXT,
            user_name TEXT,
            caption TEXT,
            image_base64 TEXT,
            image_url TEXT,
            created_at TEXT,
            FOREIGN KEY (outing_id) REFERENCES outings (id)
        )
        """)
        
        # 10. Dynamic Explore Spots (Curated Venues & Nearby Locations)
        c.execute("""
        CREATE TABLE IF NOT EXISTS explore_spots (
            id TEXT PRIMARY KEY,
            name TEXT,
            category TEXT,
            rating REAL,
            icon TEXT,
            image_url TEXT,
            gradient_start TEXT,
            gradient_end TEXT,
            latitude REAL DEFAULT 30.3165,
            longitude REAL DEFAULT 78.0322,
            created_at TEXT
        )
        """)
        
        # Purge any non-existent/mock users from friend_locations
        c.execute("DELETE FROM friend_locations WHERE user_id NOT IN (SELECT id FROM users);")
            
        # Ensure outings has creator & image fields
        o_cols = [info[1] for info in c.execute("PRAGMA table_info(outings);").fetchall()]
        if 'creator_id' not in o_cols:
            c.execute("ALTER TABLE outings ADD COLUMN creator_id TEXT;")
            c.execute("ALTER TABLE outings ADD COLUMN creator_name TEXT;")
            c.execute("ALTER TABLE outings ADD COLUMN created_at TEXT;")
        if 'image_url' not in o_cols:
            c.execute("ALTER TABLE outings ADD COLUMN image_url TEXT;")
            
        mm_cols = [info[1] for info in c.execute("PRAGMA table_info(memories);").fetchall()]
        if 'image_url' not in mm_cols:
            c.execute("ALTER TABLE memories ADD COLUMN image_url TEXT;")
            
        exp_cols = [info[1] for info in c.execute("PRAGMA table_info(explore_spots);").fetchall()]
        if 'latitude' not in exp_cols:
            c.execute("ALTER TABLE explore_spots ADD COLUMN latitude REAL DEFAULT 30.3165;")
        if 'longitude' not in exp_cols:
            c.execute("ALTER TABLE explore_spots ADD COLUMN longitude REAL DEFAULT 78.0322;")
            
        r_cols = [info[1] for info in c.execute("PRAGMA table_info(rsvps);").fetchall()]
        if 'user_id' not in r_cols:
            c.execute("ALTER TABLE rsvps ADD COLUMN user_id TEXT;")
            c.execute("ALTER TABLE rsvps ADD COLUMN updated_at TEXT;")
            
        # Check cards columns for link metadata and lock state
        cd_cols = [info[1] for info in c.execute("PRAGMA table_info(cards);").fetchall()]
        if 'created_by' not in cd_cols:
            c.execute("ALTER TABLE cards ADD COLUMN created_by TEXT;")
        if 'link_url' not in cd_cols:
            c.execute("ALTER TABLE cards ADD COLUMN link_url TEXT;")
        if 'link_title' not in cd_cols:
            c.execute("ALTER TABLE cards ADD COLUMN link_title TEXT;")
        if 'link_image_url' not in cd_cols:
            c.execute("ALTER TABLE cards ADD COLUMN link_image_url TEXT;")
        if 'is_locked' not in cd_cols:
            c.execute("ALTER TABLE cards ADD COLUMN is_locked INTEGER DEFAULT 0;")
            
        # Check outings columns for lock state
        ot_cols = [info[1] for info in c.execute("PRAGMA table_info(outings);").fetchall()]
        if 'is_locked' not in ot_cols:
            c.execute("ALTER TABLE outings ADD COLUMN is_locked INTEGER DEFAULT 0;")
        if 'locked_card_id' not in ot_cols:
            c.execute("ALTER TABLE outings ADD COLUMN locked_card_id TEXT;")
            
        m_cols = [info[1] for info in c.execute("PRAGMA table_info(messages);").fetchall()]
        if 'sender_id' not in m_cols:
            c.execute("ALTER TABLE messages ADD COLUMN sender_id TEXT;")
            
        u_cols = [info[1] for info in c.execute("PRAGMA table_info(users);").fetchall()]
        if 'apple_id' not in u_cols:
            c.execute("ALTER TABLE users ADD COLUMN apple_id TEXT;")
        if 'phone_number' not in u_cols:
            c.execute("ALTER TABLE users ADD COLUMN phone_number TEXT;")
            
        # Seed dynamic explore spots if empty
        cur_spots = c.execute("SELECT COUNT(*) FROM explore_spots").fetchone()[0]
        if cur_spots < 10:
            seed_spots = [
                ("spot_1", "Highland Pine Resort", "Scenic Lookout", 4.8, "mountain.2.fill", "https://images.unsplash.com/photo-1506744038136-46273834b3fb?w=600&q=80", "#2D4637", "#19261C", 30.3872, 78.0825, datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")),
                ("spot_2", "Sunset Harbor Lounge", "Rooftop Cafe", 4.9, "cup.and.saucer.fill", "https://images.unsplash.com/photo-1517248135467-4c7edcad34c4?w=600&q=80", "#5A3728", "#2D1C23", 30.3412, 78.0556, datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")),
                ("spot_3", "Grand Cinema IMAX", "Entertainment", 4.7, "film.fill", "https://images.unsplash.com/photo-1489599849927-2ee91cede3ba?w=600&q=80", "#1E233C", "#121426", 30.3256, 78.0410, datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")),
                ("spot_4", "The Artisan Bakery & Roastery", "Coffee & Food", 4.9, "fork.knife", "https://images.unsplash.com/photo-1501339847302-ac426a4a7cbb?w=600&q=80", "#41281E", "#1E1412", 30.3340, 78.0490, datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")),
                ("spot_5", "Alpine Glacier Trek", "Adventure & Trail", 4.9, "figure.hiking", "https://images.unsplash.com/photo-1464822759023-fed622ff2c3b?w=600&q=80", "#283C4A", "#141E25", 30.4120, 78.1050, datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")),
                ("spot_6", "Venetian Canal Bistro", "Italian Dining", 4.8, "wineglass.fill", "https://images.unsplash.com/photo-1516483638261-f4dbaf036963?w=600&q=80", "#633B2B", "#2E1810", 30.3180, 78.0350, datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")),
                ("spot_7", "Cafe de L'Amour", "Rooftop Cafe", 4.8, "cup.and.saucer.fill", "https://images.unsplash.com/photo-1554118811-1e0d58224f24?w=600&q=80", "#5A3728", "#2D1C23", 30.3390, 78.0510, datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")),
                ("spot_8", "The Rusty Spoon Diner", "American Grill", 4.7, "fork.knife", "https://images.unsplash.com/photo-1555396273-367ea4eb4db5?w=600&q=80", "#41281E", "#1E1412", 30.3280, 78.0440, datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")),
                ("spot_9", "Skyline Brewery & Kitchen", "Gastropub", 4.9, "wineglass.fill", "https://images.unsplash.com/photo-1572116469696-31de0f17cc34?w=600&q=80", "#2E1810", "#1A0E0A", 30.3450, 78.0620, datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")),
                ("spot_10", "PVR Director's Cut", "Entertainment", 4.9, "film.fill", "https://images.unsplash.com/photo-1489599849927-2ee91cede3ba?w=600&q=80", "#1E233C", "#121426", 30.3120, 78.0280, datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")),
                ("spot_11", "Robber's Cave (Guchhupani)", "Scenic Lookout", 4.8, "mountain.2.fill", "https://images.unsplash.com/photo-1432405972618-c60b0225b8f9?w=600&q=80", "#2D4637", "#19261C", 30.3760, 78.0610, datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")),
                ("spot_12", "Orchard Bistro & Pizzeria", "Italian Dining", 4.8, "fork.knife", "https://images.unsplash.com/photo-1513104890138-7c749659a591?w=600&q=80", "#633B2B", "#2E1810", 30.3520, 78.0720, datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")),
                ("spot_13", "First Gear Mountain Cafe", "Rooftop Cafe", 4.9, "cup.and.saucer.fill", "https://images.unsplash.com/photo-1501339847302-ac426a4a7cbb?w=600&q=80", "#4A3B32", "#2A1F18", 30.3950, 78.0920, datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
            ]
            c.executemany("INSERT OR REPLACE INTO explore_spots (id, name, category, rating, icon, image_url, gradient_start, gradient_end, latitude, longitude, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", seed_spots)
        else:
            c.execute("UPDATE explore_spots SET latitude = 30.3872, longitude = 78.0825 WHERE id = 'spot_1';")
            c.execute("UPDATE explore_spots SET latitude = 30.3412, longitude = 78.0556 WHERE id = 'spot_2';")
            c.execute("UPDATE explore_spots SET latitude = 30.3256, longitude = 78.0410 WHERE id = 'spot_3';")
            c.execute("UPDATE explore_spots SET latitude = 30.3340, longitude = 78.0490 WHERE id = 'spot_4';")
            c.execute("UPDATE explore_spots SET latitude = 30.4120, longitude = 78.1050 WHERE id = 'spot_5';")
            c.execute("UPDATE explore_spots SET latitude = 30.3180, longitude = 78.0350 WHERE id = 'spot_6';")
            
        # Ensure default image_url for outings if unset
        c.execute("""
            UPDATE outings SET image_url = 'https://images.unsplash.com/photo-1536440136628-849c177e76a1?w=800&q=80'
            WHERE (image_url IS NULL OR image_url = '') AND (title LIKE '%movie%' OR title LIKE '%cinema%' OR title LIKE '%doomsday%')
              AND id != 'outing_movie_nov10'
        """)
        c.execute("""
            UPDATE outings SET image_url = 'https://images.unsplash.com/photo-1513151233558-d860c5398176?w=800&q=80'
            WHERE (image_url IS NULL OR image_url = '') AND (title LIKE '%birthday%' OR title LIKE '%party%')
              AND id != 'outing_movie_nov10'
        """)
        c.execute("""
            UPDATE outings SET image_url = 'https://images.unsplash.com/photo-1501339847302-ac426a4a7cbb?w=800&q=80'
            WHERE (image_url IS NULL OR image_url = '')
              AND id != 'outing_movie_nov10'
        """)
        
        # Seed completed memory outing: "Movie" done on Nov 10 (no seed photo, user uploads their own)
        c.execute("""
        INSERT OR IGNORE INTO outings (
            id, title, event_date, venue_name, venue_category, venue_address, notes, creator_id, creator_name, created_at, is_locked, locked_card_id, image_url
        ) VALUES (
            'outing_movie_nov10', 'Movie', '2026-11-10T19:30:00Z', 'PVR Cinemas', 'Entertainment', 'Pacific Mall, Rajpur Road, Dehradun', 'Movie night outing. Completed.', 'e1712e37-62d1-4fbf-abc2-4714790ffb09', 'Naitik', '2026-11-10T14:00:00Z', 2, 'card_movie_nov10', ''
        );
        """)
        c.execute("""
        INSERT OR IGNORE INTO cards (
            id, outing_id, name, category, location_description, timing, rating, votes, icon_name, created_by, is_locked
        ) VALUES (
            'card_movie_nov10', 'outing_movie_nov10', 'PVR Cinemas - Screen 3', 'Movie', 'Pacific Mall, Dehradun', '7:30 PM', 4.8, 3, 'film.fill', 'e1712e37-62d1-4fbf-abc2-4714790ffb09', 1
        );
        """)
        c.execute("""
        INSERT OR IGNORE INTO rsvps (id, outing_id, user_name, status, user_id, updated_at)
        VALUES ('rsvp_mov_1', 'outing_movie_nov10', 'Naitik', 'accepted', 'e1712e37-62d1-4fbf-abc2-4714790ffb09', '2026-11-10T14:05:00Z');
        """)
        c.execute("""
        INSERT OR IGNORE INTO rsvps (id, outing_id, user_name, status, user_id, updated_at)
        VALUES ('rsvp_mov_3', 'outing_movie_nov10', 'Rayyan', 'accepted', '8c9e8607-7728-461d-a4d0-58138613dac3', '2026-11-10T14:07:00Z');
        """)
        c.execute("DELETE FROM rsvps WHERE outing_id = 'outing_movie_nov10' AND (user_name = 'Test' OR user_id = '5e9d357f-ef43-482b-8961-c641579250a6');")
        
        # Migrate crews columns
        cr_cols = [info[1] for info in c.execute("PRAGMA table_info(crews);").fetchall()]
        if 'image_url' not in cr_cols:
            c.execute("ALTER TABLE crews ADD COLUMN image_url TEXT;")
        if 'image_base64' not in cr_cols:
            c.execute("ALTER TABLE crews ADD COLUMN image_base64 TEXT;")
    except Exception as e:
        print(f"Migration notice: {e}")
    
    conn.commit()
    conn.close()

# WebSocket Manager
class ConnectionManager:
    def __init__(self):
        self.active_connections: List[WebSocket] = []

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)

    def disconnect(self, websocket: WebSocket):
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)

    async def broadcast(self, message: dict):
        dead_connections = []
        for connection in list(self.active_connections):
            try:
                await connection.send_json(message)
            except Exception:
                dead_connections.append(connection)
        for dc in dead_connections:
            self.disconnect(dc)

manager = ConnectionManager()

# Pydantic Request Models
class UserRegisterRequest(BaseModel):
    full_name: str
    phone_number: Optional[str] = None
    username: str
    password: str
    email: Optional[str] = None
    city: Optional[str] = "Dehradun, India"
    otp_code: Optional[str] = None
    otp_token: Optional[str] = None

class SignupCheckRequest(BaseModel):
    username: str
    phone_number: Optional[str] = None

class SignupSendOTPRequest(BaseModel):
    email: str
    username: str
    phone_number: Optional[str] = None

class UserLoginRequest(BaseModel):
    username_or_email: str
    password: str

class LoginVerifyOTPRequest(BaseModel):
    otp_code: str
    otp_token: str

class MessageCreate(BaseModel):
    sender_id: str
    sender_name: str
    text: str

class RSVPUpdate(BaseModel):
    user_id: str
    user_name: str
    status: str

class LeaveOutingRequest(BaseModel):
    user_id: str
    user_name: Optional[str] = None

class MemoryCreate(BaseModel):
    user_id: str
    user_name: str
    caption: str
    image_base64: str

class CardCreate(BaseModel):
    name: str
    category: Optional[str] = "Venue"
    location_description: Optional[str] = "Location / Link"
    timing: Optional[str] = "Open Hours"
    created_by: Optional[str] = "User"
    link_url: Optional[str] = None
    link_title: Optional[str] = None
    link_image_url: Optional[str] = None

class CardUpdate(BaseModel):
    name: Optional[str] = None
    category: Optional[str] = None
    location_description: Optional[str] = None
    timing: Optional[str] = None
    rating: Optional[float] = None
    is_locked: Optional[int] = None

class OutingCreate(BaseModel):
    creator_id: str
    creator_name: str
    title: str
    event_date: str
    venue_name: Optional[str] = "Deciding Together"
    venue_category: Optional[str] = "Hangout"
    venue_address: Optional[str] = "Vote on cards below"
    notes: Optional[str] = ""
    image_url: Optional[str] = None

class ExploreSpotCreate(BaseModel):
    name: str
    category: str
    rating: float = 4.8
    icon: Optional[str] = "mappin.circle.fill"
    image_url: Optional[str] = None
    gradient_start: Optional[str] = "#324436"
    gradient_end: Optional[str] = "#141A18"
    latitude: Optional[float] = 30.3165
    longitude: Optional[float] = 78.0322

class AppleAuthRequest(BaseModel):
    apple_id: str
    email: Optional[str] = None
    full_name: Optional[str] = None

class UserProfileUpdate(BaseModel):
    user_id: str
    full_name: str
    username: str
    city: str
    phone_number: Optional[str] = None
    bio: Optional[str] = "Ready to wander!"
    avatar_color: Optional[str] = "FA724C"
    profile_image_base64: Optional[str] = None

class CrewCreate(BaseModel):
    name: str
    motto: Optional[str] = "Official Crew"
    accent_emoji: Optional[str] = "✨"
    creator_id: Optional[str] = None
    image_url: Optional[str] = None
    image_base64: Optional[str] = None
    member_ids: Optional[List[str]] = []

class CrewUpdate(BaseModel):
    name: str
    motto: Optional[str] = "Official Crew"
    accent_emoji: Optional[str] = "✨"
    image_url: Optional[str] = None
    image_base64: Optional[str] = None

class StoryCreate(BaseModel):
    user_id: str
    user_name: str
    user_avatar: Optional[str] = None
    image_url: Optional[str] = None
    image_base64: Optional[str] = None
    caption: Optional[str] = ""

class OutingUpdate(BaseModel):
    title: str
    event_date: str
    venue_name: Optional[str] = "Deciding Together"
    venue_category: Optional[str] = "Hangout"
    venue_address: Optional[str] = "Vote on cards below"
    notes: Optional[str] = ""
    image_url: Optional[str] = None

class FriendStatusUpdate(BaseModel):
    user_id: str
    name: str
    status_text: str
    eta_minutes: int = 0
    latitude: Optional[float] = None
    longitude: Optional[float] = None
    distance_km: Optional[float] = None
    is_at_venue: bool = False
    is_ghost_mode: bool = False

class OnMyWayRequest(BaseModel):
    user_id: str
    user_name: str
    eta_minutes: int = 20

class ProximitySendRequest(BaseModel):
    sender_id: str
    sender_name: str
    target_user_id: str
    action_type: str  # "friend_request" or "outing_invite"
    outing_id: Optional[str] = None
    outing_title: Optional[str] = None

class ProximityRespondRequest(BaseModel):
    responder_id: str
    responder_name: str
    sender_id: str
    action: str  # "accept" or "decline"
    action_type: str  # "friend_request" or "outing_invite"
    outing_id: Optional[str] = None

@app.on_event("startup")
def on_startup():
    init_db()

@app.get("/")
def read_root():
    return {"status": "ok", "app": "Outing Real Backend", "time": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}

@app.get("/api/health")
def read_health():
    return {
        "status": "healthy",
        "service": "Outing Backend",
        "storage": "mongodb_atlas" if get_mongo_db() is not None else "sqlite_local",
        "time": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }

@app.get("/api/sync/version")
def get_sync_version():
    """Ultra-lightweight (~50B) delta-check endpoint so iOS skips full downloads when nothing changed."""
    with _sync_lock:
        return {"version": _sync_version, "updated_at": _sync_updated_at}

# --- EMAIL OTP HELPERS (STATELESS HMAC-SIGNED FOR SERVERLESS) ---

def _get_otp_secret() -> bytes:
    raw = os.environ.get("OTP_SECRET") or os.environ.get("VELONA_API_KEY") or "outing-otp-hmac-secret-v1"
    return hashlib.sha256(raw.encode("utf-8")).digest()

def _mask_email(email: str) -> str:
    parts = email.split("@", 1)
    if len(parts) != 2 or len(parts[0]) < 2:
        return email
    local, domain = parts
    return f"{local[0]}***{local[-1]}@{domain}" if len(local) > 2 else f"{local[0]}***@{domain}"

def _create_otp_token(email: str, purpose: str, code: str, user_id: str = "", ttl_seconds: int = 300) -> str:
    payload = {
        "email": email.strip().lower(),
        "purpose": purpose,
        "user_id": user_id,
        "code_hash": hashlib.sha256(code.strip().encode("utf-8")).hexdigest(),
        "exp": int(time.time()) + ttl_seconds,
        "nonce": secrets.token_hex(8),
    }
    payload_b64 = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode("utf-8")).decode("ascii")
    sig = hmac.new(_get_otp_secret(), payload_b64.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{payload_b64}.{sig}"

def _verify_otp_token(token: str, code: str, expected_purpose: str, expected_email: Optional[str] = None) -> dict:
    if not token or "." not in token or not code:
        raise HTTPException(status_code=400, detail="Verification code and token are required.")
    try:
        payload_b64, sig = token.split(".", 1)
        expected_sig = hmac.new(_get_otp_secret(), payload_b64.encode("ascii"), hashlib.sha256).hexdigest()
        if not secrets.compare_digest(sig, expected_sig):
            raise HTTPException(status_code=401, detail="Invalid verification session. Please request a new code.")
        payload = json.loads(base64.urlsafe_b64decode(payload_b64.encode("ascii")).decode("utf-8"))
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=401, detail="Invalid verification session. Please request a new code.")

    if payload.get("purpose") != expected_purpose:
        raise HTTPException(status_code=401, detail="Verification token mismatch.")
    if int(time.time()) > int(payload.get("exp", 0)):
        raise HTTPException(status_code=401, detail="Verification code expired. Please request a new code.")
    if expected_email and payload.get("email") != expected_email.strip().lower():
        raise HTTPException(status_code=400, detail="Email does not match the verification code.")

    submitted_hash = hashlib.sha256(code.strip().encode("utf-8")).hexdigest()
    if not secrets.compare_digest(submitted_hash, payload.get("code_hash", "")):
        raise HTTPException(status_code=401, detail="Incorrect verification code. Please check your email and try again.")
    return payload

def send_otp_email(to_email: str, code: str, purpose: str) -> None:
    subject = f"Outing Verification Code: {code}"
    action_label = "complete your account sign up" if purpose == "signup" else "sign in to your Outing account"
    body_text = (
        f"Hi there,\n\n"
        f"Your Outing verification code is: {code}\n\n"
        f"Enter this 6-digit code in the app to {action_label}.\n"
        f"This code expires in 5 minutes.\n\n"
        f"If you didn't request this, you can safely ignore this email."
    )

    resend_key = os.environ.get("RESEND_API_KEY", "").strip()
    smtp_email = os.environ.get("SMTP_EMAIL", "").strip()
    smtp_pass = os.environ.get("SMTP_APP_PASSWORD", "").strip()

    if resend_key:
        import urllib.request
        from_addr = os.environ.get("RESEND_FROM_EMAIL", "Outing <onboarding@resend.dev>")
        req = urllib.request.Request(
            "https://api.resend.com/emails",
            data=json.dumps({
                "from": from_addr,
                "to": [to_email],
                "subject": subject,
                "text": body_text,
            }).encode("utf-8"),
            headers={
                "Authorization": f"Bearer {resend_key}",
                "Content-Type": "application/json",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=8) as resp:
                if resp.status >= 400:
                    raise HTTPException(status_code=502, detail="Failed to deliver verification email.")
            return
        except HTTPException:
            raise
        except Exception as e:
            raise HTTPException(status_code=502, detail=f"Email delivery error: {e}")

    if smtp_email and smtp_pass:
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = f"Outing <{smtp_email}>"
        msg["To"] = to_email
        msg.set_content(body_text)
        try:
            with smtplib.SMTP_SSL("smtp.gmail.com", 465, timeout=8) as server:
                server.login(smtp_email, smtp_pass)
                server.send_message(msg)
            return
        except Exception as e:
            raise HTTPException(status_code=502, detail=f"Could not send verification email: {e}")

    raise HTTPException(
        status_code=503,
        detail="Email verification is not configured on the server. Set SMTP_EMAIL & SMTP_APP_PASSWORD (or RESEND_API_KEY) in Vercel.",
    )

# --- AUTHENTICATION ENDPOINTS (REAL ACCOUNTS + EMAIL OTP) ---

@app.post("/api/auth/register/check")
def check_signup_availability(item: SignupCheckRequest):
    """Validates username/phone availability before email OTP without writing to DB."""
    conn = get_db()
    c = conn.cursor()
    clean_username = item.username.strip().lower()
    clean_phone = item.phone_number.strip() if item.phone_number else None

    if len(clean_username) < 3:
        conn.close()
        raise HTTPException(status_code=400, detail="Username must be at least 3 characters.")
    if c.execute("SELECT id FROM users WHERE lower(username) = ?", (clean_username,)).fetchone():
        conn.close()
        raise HTTPException(status_code=400, detail="Username already taken. Please choose another.")
    if clean_phone and c.execute("SELECT id FROM users WHERE phone_number = ?", (clean_phone,)).fetchone():
        conn.close()
        raise HTTPException(status_code=400, detail="Phone number already registered. Please sign in.")
    conn.close()
    return {"status": "available"}

@app.post("/api/auth/signup/send-otp")
def send_signup_otp(item: SignupSendOTPRequest):
    """Sends a 6-digit OTP to the user's email without creating any DB record yet."""
    clean_email = item.email.strip().lower()
    clean_username = item.username.strip().lower()
    clean_phone = item.phone_number.strip() if item.phone_number else None

    if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", clean_email):
        raise HTTPException(status_code=400, detail="Please enter a valid email address.")

    conn = get_db()
    c = conn.cursor()
    if c.execute("SELECT id FROM users WHERE lower(email) = ?", (clean_email,)).fetchone():
        conn.close()
        raise HTTPException(status_code=400, detail="This email is already registered. Please sign in instead.")
    if c.execute("SELECT id FROM users WHERE lower(username) = ?", (clean_username,)).fetchone():
        conn.close()
        raise HTTPException(status_code=400, detail="Username already taken. Please choose another.")
    if clean_phone and c.execute("SELECT id FROM users WHERE phone_number = ?", (clean_phone,)).fetchone():
        conn.close()
        raise HTTPException(status_code=400, detail="Phone number already registered. Please sign in.")
    conn.close()

    code = f"{secrets.randbelow(900000) + 100000}"
    send_otp_email(clean_email, code, purpose="signup")
    token = _create_otp_token(email=clean_email, purpose="signup", code=code, ttl_seconds=300)
    return {
        "status": "sent",
        "otp_token": token,
        "masked_email": _mask_email(clean_email),
        "expires_in": 300,
    }

@app.post("/api/auth/register")
def register(item: UserRegisterRequest):
    import uuid
    clean_username = item.username.strip().lower()
    clean_phone = item.phone_number.strip() if item.phone_number else None
    clean_email = item.email.strip().lower() if (item.email and item.email.strip()) else ""
    clean_name = item.full_name.strip()
    clean_city = item.city.strip() if item.city else "Dehradun, India"

    if not clean_email or not item.otp_code or not item.otp_token:
        raise HTTPException(status_code=400, detail="Email verification code is required before creating an account.")

    # Verify OTP FIRST — zero DB writes occur if verification fails!
    _verify_otp_token(
        token=item.otp_token,
        code=item.otp_code,
        expected_purpose="signup",
        expected_email=clean_email,
    )

    conn = get_db()
    c = conn.cursor()
    
    # Double-check uniqueness atomically before insert
    existing = c.execute("SELECT id FROM users WHERE lower(username) = ? OR lower(email) = ?", (clean_username, clean_email)).fetchone()
    if existing:
        conn.close()
        raise HTTPException(status_code=400, detail="Username or email already registered. Please sign in.")
        
    if clean_phone:
        existing_p = c.execute("SELECT id FROM users WHERE phone_number = ?", (clean_phone,)).fetchone()
        if existing_p:
            conn.close()
            raise HTTPException(status_code=400, detail="Phone number already registered. Please sign in.")
    
    user_id = str(uuid.uuid4())
    hashed_pwd, salt = hash_password(item.password)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    
    c.execute("""
        INSERT INTO users (id, username, email, password_hash, password_salt, full_name, city, phone_number, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (user_id, clean_username, clean_email, hashed_pwd, salt, clean_name, clean_city, clean_phone, now))
    
    # Initialize live location entry
    c.execute("""
        INSERT INTO friend_locations (user_id, name, latitude, longitude, status_text, eta_minutes, distance_km, updated_at)
        VALUES (?, ?, 30.3165, 78.0322, 'Joined Outing!', 0, 0, ?)
    """, (user_id, clean_name, now))
    
    conn.commit()
    conn.close()
    
    return {
        "status": "success",
        "user": {
            "id": user_id,
            "username": clean_username,
            "email": clean_email,
            "full_name": clean_name,
            "phone_number": clean_phone,
            "city": clean_city,
            "avatar_color": "FA724C"
        }
    }

@app.post("/api/auth/login/send-otp")
def login_send_otp(item: UserLoginRequest):
    """Step 1 of Login: verifies username/email + password, then emails 6-digit OTP without logging in yet."""
    conn = get_db()
    c = conn.cursor()
    query_raw = item.username_or_email.strip()
    query_lower = query_raw.lower()

    user = c.execute("""
        SELECT * FROM users
        WHERE lower(username) = ? OR lower(email) = ?
    """, (query_lower, query_lower)).fetchone()

    if not user:
        conn.close()
        raise HTTPException(status_code=401, detail="Account not found. Please check your username or email.")

    if not verify_password(item.password, user["password_salt"], user["password_hash"]):
        conn.close()
        raise HTTPException(status_code=401, detail="Incorrect password. Please try again.")

    user_email = (user["email"] or "").strip().lower()
    user_id = user["id"]
    conn.close()

    if not user_email or "@" not in user_email:
        raise HTTPException(status_code=400, detail="No valid email is linked to this account.")

    code = f"{secrets.randbelow(900000) + 100000}"
    send_otp_email(user_email, code, purpose="login")
    token = _create_otp_token(email=user_email, purpose="login", code=code, user_id=user_id, ttl_seconds=300)
    return {
        "status": "otp_required",
        "otp_token": token,
        "masked_email": _mask_email(user_email),
        "expires_in": 300,
    }

@app.post("/api/auth/login/verify-otp")
def login_verify_otp(item: LoginVerifyOTPRequest):
    """Step 2 of Login: verifies OTP and ONLY THEN returns the authenticated user object."""
    payload = _verify_otp_token(
        token=item.otp_token,
        code=item.otp_code,
        expected_purpose="login",
    )
    user_id = payload.get("user_id")
    if not user_id:
        raise HTTPException(status_code=401, detail="Invalid login verification session.")

    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not user:
        conn.close()
        raise HTTPException(status_code=404, detail="User account no longer exists.")

    user_dict = {
        "id": user["id"],
        "username": user["username"],
        "email": user["email"],
        "full_name": user["full_name"],
        "city": user["city"],
        "avatar_color": user["avatar_color"],
        "phone_number": user["phone_number"] if ("phone_number" in user.keys() and user["phone_number"]) else None,
        "bio": user["bio"] if ("bio" in user.keys() and user["bio"]) else None,
        "profile_image_base64": user["profile_image_base64"] if ("profile_image_base64" in user.keys() and user["profile_image_base64"]) else None
    }
    conn.close()
    return {"status": "success", "user": user_dict}

@app.post("/api/auth/login")
def login(item: UserLoginRequest):
    conn = get_db()
    c = conn.cursor()
    query_raw = item.username_or_email.strip()
    query_lower = query_raw.lower()
    
    # Match by username or email
    user = c.execute("""
        SELECT * FROM users 
        WHERE lower(username) = ? 
           OR lower(email) = ?
    """, (query_lower, query_lower)).fetchone()
    
    if not user:
        conn.close()
        raise HTTPException(status_code=401, detail="Account not found. Please check your username or email.")
    
    if not verify_password(item.password, user["password_salt"], user["password_hash"]):
        conn.close()
        raise HTTPException(status_code=401, detail="Incorrect password. Please try again.")
    
    user_dict = {
        "id": user["id"],
        "username": user["username"],
        "email": user["email"],
        "full_name": user["full_name"],
        "city": user["city"],
        "avatar_color": user["avatar_color"],
        "phone_number": user["phone_number"] if ("phone_number" in user.keys() and user["phone_number"]) else None,
        "bio": user["bio"] if ("bio" in user.keys() and user["bio"]) else None,
        "profile_image_base64": user["profile_image_base64"] if ("profile_image_base64" in user.keys() and user["profile_image_base64"]) else None
    }
    conn.close()
    return {"status": "success", "user": user_dict}

@app.post("/api/auth/apple")
def apple_auth(item: AppleAuthRequest):
    conn = get_db()
    c = conn.cursor()
    # 1. Match by existing Apple ID
    user = c.execute("SELECT * FROM users WHERE apple_id = ?", (item.apple_id,)).fetchone()
    if user:
        user_dict = {
            "id": user["id"],
            "username": user["username"],
            "email": user["email"],
            "full_name": user["full_name"],
            "city": user["city"],
            "avatar_color": user["avatar_color"],
            "phone_number": user["phone_number"] if ("phone_number" in user.keys() and user["phone_number"]) else None,
            "bio": user["bio"] if ("bio" in user.keys() and user["bio"]) else None,
            "profile_image_base64": user["profile_image_base64"] if ("profile_image_base64" in user.keys() and user["profile_image_base64"]) else None
        }
        conn.close()
        return {"status": "success", "user": user_dict}
        
    # 2. Match by email ONLY if that account isn't already bound to a different Apple ID
    if item.email and item.email.strip().lower() not in ("", "apple_user@icloud.com"):
        user = c.execute("SELECT * FROM users WHERE lower(email) = ? AND (apple_id IS NULL OR apple_id = '')", (item.email.strip().lower(),)).fetchone()
        if user:
            c.execute("UPDATE users SET apple_id = ? WHERE id = ?", (item.apple_id, user["id"]))
            conn.commit()
            user_dict = {
                "id": user["id"],
                "username": user["username"],
                "email": user["email"],
                "full_name": user["full_name"],
                "city": user["city"],
                "avatar_color": user["avatar_color"]
            }
            conn.close()
            return {"status": "success", "user": user_dict}
            
    # 3. Create fresh real account from Apple ID
    new_user_id = str(uuid.uuid4())
    clean_name = item.full_name.strip() if item.full_name else "Apple Member"
    clean_email = item.email.strip().lower() if item.email else f"apple_{item.apple_id[:8]}@privaterelay.appleid.com"
    clean_username = clean_email.split("@")[0].replace(".", "_")[:15]
    
    # Ensure unique username and email
    existing_u = c.execute("SELECT id FROM users WHERE username = ?", (clean_username,)).fetchone()
    if existing_u:
        clean_username = f"{clean_username}_{secrets.token_hex(2)}"
        
    existing_e = c.execute("SELECT id FROM users WHERE email = ?", (clean_email,)).fetchone()
    if existing_e:
        clean_email = f"apple_{item.apple_id[:8]}_{secrets.token_hex(2)}@privaterelay.appleid.com"
        
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    dummy_hash, dummy_salt = hash_password(secrets.token_hex(16))
    
    c.execute("""
        INSERT INTO users (id, username, email, password_hash, password_salt, full_name, city, avatar_color, bio, apple_id, created_at)
        VALUES (?, ?, ?, ?, ?, ?, 'Dehradun, India', 'FA724C', 'Signed in with Apple', ?, ?)
    """, (new_user_id, clean_username, clean_email, dummy_hash, dummy_salt, clean_name, item.apple_id, now))
    
    c.execute("""
        INSERT OR REPLACE INTO friend_locations (user_id, name, latitude, longitude, status_text, eta_minutes, distance_km, is_at_venue, is_ghost_mode, updated_at)
        VALUES (?, ?, 30.3165, 78.0322, 'Ready to wander!', 0, 0.0, 0, 0, ?)
    """, (new_user_id, clean_name, now))
    
    conn.commit()
    conn.close()
    
    user_dict = {
        "id": new_user_id,
        "username": clean_username,
        "email": clean_email,
        "full_name": clean_name,
        "city": "Dehradun, India",
        "avatar_color": "FA724C"
    }
    return {"status": "success", "user": user_dict}

@app.get("/api/users")
def get_all_users():
    conn = get_db()
    rows = conn.execute("SELECT id, username, full_name, city, avatar_color, profile_image_base64 FROM users ORDER BY created_at DESC").fetchall()
    users = [dict(r) for r in rows]
    conn.close()
    return users

@app.get("/api/users/{user_id}")
def get_user_profile(user_id: str):
    conn = get_db()
    c = conn.cursor()
    row = c.execute("SELECT id, username, email, full_name, city, phone_number, avatar_color, bio, profile_image_base64, created_at FROM users WHERE id = ?", (user_id,)).fetchone()
    conn.close()
    if not row:
        raise HTTPException(status_code=404, detail="User not found")
    return dict(row)

@app.put("/api/users/profile")
async def update_user_profile(item: UserProfileUpdate):
    conn = get_db()
    c = conn.cursor()
    
    # Check if user exists
    user = c.execute("SELECT * FROM users WHERE id = ?", (item.user_id,)).fetchone()
    if not user:
        conn.close()
        raise HTTPException(status_code=404, detail="User not found")
        
    if item.profile_image_base64 is not None:
        c.execute("""
            UPDATE users 
            SET full_name = ?, username = ?, city = ?, phone_number = ?, bio = ?, avatar_color = ?, profile_image_base64 = ?
            WHERE id = ?
        """, (item.full_name, item.username, item.city, item.phone_number, item.bio, item.avatar_color, item.profile_image_base64, item.user_id))
    else:
        c.execute("""
            UPDATE users 
            SET full_name = ?, username = ?, city = ?, phone_number = ?, bio = ?, avatar_color = ?
            WHERE id = ?
        """, (item.full_name, item.username, item.city, item.phone_number, item.bio, item.avatar_color, item.user_id))
        
    # Also update friend_locations display name
    c.execute("UPDATE friend_locations SET name = ? WHERE user_id = ?", (item.full_name, item.user_id))
    
    updated_user = c.execute("SELECT id, username, email, full_name, city, phone_number, avatar_color, bio, profile_image_base64 FROM users WHERE id = ?", (item.user_id,)).fetchone()
    conn.commit()
    conn.close()
    
    user_dict = dict(updated_user)
    await manager.broadcast({"type": "user_profile_updated", "data": user_dict})
    return {"status": "success", "user": user_dict}

@app.delete("/api/friends/{friend_id}")
async def remove_friend(friend_id: str, user_id: str):
    conn = get_db()
    c = conn.cursor()
    c.execute("DELETE FROM friendships WHERE (user_id = ? AND friend_id = ?) OR (user_id = ? AND friend_id = ?)", (user_id, friend_id, friend_id, user_id))
    conn.commit()
    conn.close()
    
    event = {"type": "friend_removed", "data": {"user_id": user_id, "friend_id": friend_id}}
    await manager.broadcast(event)
    return {"status": "removed"}

# --- CREWS ENDPOINTS (REAL SYNCED CREWS) ---

class CrewRespondRequest(BaseModel):
    user_id: str
    status: str  # "accepted" or "declined"

@app.get("/api/crews")
def list_crews(user_id: Optional[str] = None):
    conn = get_db()
    rows = conn.execute("SELECT * FROM crews ORDER BY created_at DESC").fetchall()
    crews = []
    for r in rows:
        c_dict = dict(r)
        members = conn.execute("SELECT user_id, user_name, COALESCE(status, 'accepted') as status FROM crew_members WHERE crew_id = ?", (r["id"],)).fetchall()
        
        # Accepted members
        accepted_members = [m for m in members if m["status"] == "accepted"]
        c_dict["members_count"] = len(accepted_members)
        c_dict["member_ids"] = [m["user_id"] for m in accepted_members]
        c_dict["members"] = [dict(m) for m in members]
        
        is_creator = (c_dict.get("creator_id") == user_id)
        user_member_rec = next((m for m in members if m["user_id"] == user_id), None)
        
        # If user_id is passed, ONLY return crews where the user is creator OR invited OR accepted member!
        if user_id:
            if not is_creator and not user_member_rec:
                continue
                
        user_status = "accepted" if is_creator else (user_member_rec["status"] if user_member_rec else None)
        c_dict["user_status"] = user_status
        c_dict["is_member"] = (user_status == "accepted")
        c_dict["is_pending_invite"] = (user_status == "invited")
        
        # Outings associated with this crew
        crew_outings = conn.execute("""
            SELECT DISTINCT o.id, o.title, o.event_date, o.venue_name, o.venue_category, o.image_url
            FROM outings o
            JOIN rsvps r ON o.id = r.outing_id
            WHERE r.user_id IN (SELECT user_id FROM crew_members WHERE crew_id = ? AND COALESCE(status, 'accepted') = 'accepted')
            ORDER BY o.event_date DESC
        """, (r["id"],)).fetchall()
        c_dict["outings"] = [dict(o) for o in crew_outings]
        c_dict["outings_count"] = len(crew_outings)
        crews.append(c_dict)
    conn.close()
    return crews

@app.get("/api/crews/{crew_id}/outings")
def get_crew_outings(crew_id: str):
    conn = get_db()
    crew_outings = conn.execute("""
        SELECT DISTINCT o.id, o.title, o.event_date, o.venue_name, o.venue_category, o.image_url, o.notes
        FROM outings o
        JOIN rsvps r ON o.id = r.outing_id
        WHERE r.user_id IN (SELECT user_id FROM crew_members WHERE crew_id = ? AND COALESCE(status, 'accepted') = 'accepted')
        ORDER BY o.event_date DESC
    """, (crew_id,)).fetchall()
    outings = [dict(o) for o in crew_outings]
    conn.close()
    return outings

@app.post("/api/crews/{crew_id}/members")
async def add_crew_member(crew_id: str, user_id: str, user_name: Optional[str] = "Friend"):
    conn = get_db()
    c = conn.cursor()
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    c.execute("""
        INSERT OR REPLACE INTO crew_members (crew_id, user_id, user_name, status, created_at)
        VALUES (?, ?, ?, 'invited', ?)
    """, (crew_id, user_id, user_name, now))
    conn.commit()
    conn.close()
    await manager.broadcast({"type": "crew_updated", "data": {"id": crew_id}})
    return {"status": "invited", "crew_id": crew_id, "user_id": user_id}

@app.post("/api/crews/{crew_id}/respond")
async def respond_crew_invite(crew_id: str, item: CrewRespondRequest):
    conn = get_db()
    c = conn.cursor()
    action = item.status.strip().lower()
    if action in ["accepted", "accept", "join"]:
        c.execute("UPDATE crew_members SET status = 'accepted' WHERE crew_id = ? AND user_id = ?", (crew_id, item.user_id))
    else:
        c.execute("DELETE FROM crew_members WHERE crew_id = ? AND user_id = ?", (crew_id, item.user_id))
    conn.commit()
    conn.close()
    await manager.broadcast({"type": "crew_updated", "data": {"id": crew_id}})
    return {"status": "success", "crew_id": crew_id, "action": action}

@app.delete("/api/crews/{crew_id}/members/{user_id}")
async def remove_crew_member(crew_id: str, user_id: str):
    conn = get_db()
    c = conn.cursor()
    c.execute("DELETE FROM crew_members WHERE crew_id = ? AND user_id = ?", (crew_id, user_id))
    conn.commit()
    conn.close()
    await manager.broadcast({"type": "crew_updated", "data": {"id": crew_id}})
    return {"status": "removed", "crew_id": crew_id, "user_id": user_id}

@app.post("/api/crews")
async def create_crew(item: CrewCreate):
    import uuid
    new_id = str(uuid.uuid4())
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    conn = get_db()
    c = conn.cursor()
    c.execute("""
        INSERT INTO crews (id, name, motto, accent_emoji, creator_id, image_url, image_base64, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (new_id, item.name, item.motto or "Official Crew", item.accent_emoji or "✨", item.creator_id, item.image_url, item.image_base64, now))
    
    # Creator is auto-accepted member
    if item.creator_id:
        c_user = c.execute("SELECT full_name FROM users WHERE id = ?", (item.creator_id,)).fetchone()
        c_name = c_user[0] if c_user else "You"
        c.execute("""
            INSERT OR REPLACE INTO crew_members (crew_id, user_id, user_name, status, created_at)
            VALUES (?, ?, ?, 'accepted', ?)
        """, (new_id, item.creator_id, c_name, now))
        
    # Invited friends start with 'invited' status
    if item.member_ids:
        for mid in item.member_ids:
            if mid == item.creator_id:
                continue
            u_row = c.execute("SELECT full_name FROM users WHERE id = ?", (mid,)).fetchone()
            u_name = u_row[0] if u_row else "Friend"
            c.execute("""
                INSERT OR REPLACE INTO crew_members (crew_id, user_id, user_name, status, created_at)
                VALUES (?, ?, ?, 'invited', ?)
            """, (new_id, mid, u_name, now))
            
    conn.commit()
    conn.close()
    
    crew_payload = {
        "id": new_id,
        "name": item.name,
        "motto": item.motto or "Official Crew",
        "accent_emoji": item.accent_emoji or "✨",
        "creator_id": item.creator_id,
        "image_url": item.image_url,
        "image_base64": item.image_base64,
        "created_at": now
    }
    await manager.broadcast({"type": "crew_created", "data": crew_payload})
    return crew_payload

@app.put("/api/crews/{crew_id}")
async def update_crew(crew_id: str, item: CrewUpdate):
    conn = get_db()
    c = conn.cursor()
    c.execute("""
        UPDATE crews
        SET name = ?, motto = ?, accent_emoji = ?,
            image_url = COALESCE(?, image_url),
            image_base64 = COALESCE(?, image_base64)
        WHERE id = ?
    """, (item.name, item.motto, item.accent_emoji, item.image_url, item.image_base64, crew_id))
    conn.commit()
    
    updated = c.execute("SELECT * FROM crews WHERE id = ?", (crew_id,)).fetchone()
    conn.close()
    if not updated:
        raise HTTPException(status_code=404, detail="Crew not found")
        
    crew_dict = dict(updated)
    await manager.broadcast({"type": "crew_updated", "data": crew_dict})
    return crew_dict

@app.delete("/api/crews/{crew_id}")
async def delete_crew(crew_id: str):
    conn = get_db()
    c = conn.cursor()
    c.execute("DELETE FROM crews WHERE id = ?", (crew_id,))
    c.execute("DELETE FROM crew_members WHERE crew_id = ?", (crew_id,))
    conn.commit()
    conn.close()
    
    await manager.broadcast({"type": "crew_deleted", "data": {"id": crew_id}})
    return {"status": "deleted", "id": crew_id}

# --- STORIES ENDPOINTS (INSTAGRAM-STYLE STORIES) ---

@app.get("/api/stories")
def list_stories():
    conn = get_db()
    rows = conn.execute("SELECT * FROM stories ORDER BY created_at DESC").fetchall()
    stories = [dict(r) for r in rows]
    conn.close()
    return stories

@app.post("/api/stories")
async def create_story(item: StoryCreate):
    import uuid
    new_id = str(uuid.uuid4())
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    conn = get_db()
    c = conn.cursor()
    c.execute("""
        INSERT INTO stories (id, user_id, user_name, user_avatar, image_url, image_base64, caption, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (new_id, item.user_id, item.user_name, item.user_avatar, item.image_url, item.image_base64, item.caption or "", now))
    conn.commit()
    conn.close()
    
    payload = {
        "id": new_id,
        "user_id": item.user_id,
        "user_name": item.user_name,
        "user_avatar": item.user_avatar,
        "image_url": item.image_url,
        "image_base64": item.image_base64,
        "caption": item.caption or "",
        "created_at": now
    }
    await manager.broadcast({"type": "story_created", "data": payload})
    return payload

@app.delete("/api/stories/{story_id}")
async def delete_story(story_id: str):
    conn = get_db()
    c = conn.cursor()
    c.execute("DELETE FROM stories WHERE id = ?", (story_id,))
    conn.commit()
    conn.close()
    await manager.broadcast({"type": "story_deleted", "data": {"id": story_id}})
    return {"status": "deleted", "id": story_id}

# --- EXPLORE ENDPOINTS (DYNAMIC PLACES & VENUES) ---

@app.get("/api/explore")
def list_explore_spots():
    conn = get_db()
    rows = conn.execute("SELECT * FROM explore_spots ORDER BY rating DESC").fetchall()
    spots = [dict(r) for r in rows]
    conn.close()
    return spots

@app.post("/api/explore")
async def create_explore_spot(item: ExploreSpotCreate):
    import uuid
    new_id = str(uuid.uuid4())
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    conn = get_db()
    conn.execute("""
        INSERT INTO explore_spots (id, name, category, rating, icon, image_url, gradient_start, gradient_end, latitude, longitude, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (new_id, item.name, item.category, item.rating, item.icon, item.image_url, item.gradient_start, item.gradient_end, item.latitude or 30.3165, item.longitude or 78.0322, now))
    conn.commit()
    conn.close()
    return {"status": "created", "id": new_id}

# --- OUTINGS ENDPOINTS (REAL USER-CREATED) ---

@app.get("/api/outings")
def list_outings(user_id: Optional[str] = None):
    conn = get_db()
    if user_id and user_id.strip():
        # Strictly isolated: only return outings where creator_id = user_id OR user is part of rsvps (invited, going, maybe)
        clean_uid = user_id.strip()
        query = """
        SELECT DISTINCT o.* FROM outings o
        LEFT JOIN rsvps r ON o.id = r.outing_id
        WHERE o.creator_id = ? OR r.user_id = ?
        ORDER BY o.event_date ASC
        """
        outings = conn.execute(query, (clean_uid, clean_uid)).fetchall()
    else:
        outings = conn.execute("SELECT * FROM outings ORDER BY event_date ASC").fetchall()
    result = []
    for o in outings:
        o_dict = dict(o)
        o_dict["rsvps"] = [dict(r) for r in conn.execute("SELECT * FROM rsvps WHERE outing_id = ?", (o["id"],)).fetchall()]
        raw_cards = conn.execute("SELECT * FROM cards WHERE outing_id = ? ORDER BY votes DESC", (o["id"],)).fetchall()
        cards_list = []
        for rc in raw_cards:
            cd = dict(rc)
            cd["voted_by"] = [r["user_id"] for r in conn.execute("SELECT user_id FROM card_votes WHERE card_id = ?", (rc["id"],)).fetchall()]
            cd["locked_by"] = [r["user_id"] for r in conn.execute("SELECT user_id FROM card_locks WHERE card_id = ?", (rc["id"],)).fetchall()]
            cards_list.append(cd)
        o_dict["cards"] = cards_list
        o_dict["messages"] = [dict(m) for m in conn.execute("SELECT * FROM messages WHERE outing_id = ? ORDER BY timestamp ASC", (o["id"],)).fetchall()]
        result.append(o_dict)
    conn.close()
    return result

@app.post("/api/outings")
async def create_outing(item: OutingCreate):
    import uuid
    new_id = str(uuid.uuid4())
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    conn = get_db()
    c = conn.cursor()
    c.execute("""
        INSERT INTO outings (id, creator_id, creator_name, title, event_date, venue_name, venue_category, venue_address, notes, image_url, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (new_id, item.creator_id, item.creator_name, item.title, item.event_date, item.venue_name, item.venue_category, item.venue_address, item.notes, item.image_url, now))
    
    # Creator automatically RSVP'd as Going
    c.execute("""
        INSERT INTO rsvps (id, outing_id, user_id, user_name, status, updated_at)
        VALUES (?, ?, ?, ?, 'Going', ?)
    """, (str(uuid.uuid4()), new_id, item.creator_id, item.creator_name, now))
    
    conn.commit()
    conn.close()
    
    event = {
        "type": "outing_created",
        "data": {
            "id": new_id,
            "title": item.title,
            "creator_name": item.creator_name,
            "venue_name": item.venue_name
        }
    }
    await manager.broadcast(event)
    return {"status": "created", "id": new_id}

@app.put("/api/outings/{outing_id}")
async def update_outing(outing_id: str, item: OutingUpdate):
    conn = get_db()
    c = conn.cursor()
    if item.image_url:
        c.execute("""
            UPDATE outings
            SET title = ?, event_date = ?, venue_name = ?, venue_category = ?, venue_address = ?, notes = ?, image_url = ?
            WHERE id = ?
        """, (item.title, item.event_date, item.venue_name, item.venue_category, item.venue_address, item.notes, item.image_url, outing_id))
    else:
        c.execute("""
            UPDATE outings
            SET title = ?, event_date = ?, venue_name = ?, venue_category = ?, venue_address = ?, notes = ?
            WHERE id = ?
        """, (item.title, item.event_date, item.venue_name, item.venue_category, item.venue_address, item.notes, outing_id))
    conn.commit()
    
    updated = c.execute("SELECT * FROM outings WHERE id = ?", (outing_id,)).fetchone()
    conn.close()
    if not updated:
        raise HTTPException(status_code=404, detail="Outing not found")
        
    outing_dict = dict(updated)
    await manager.broadcast({"type": "outing_updated", "data": outing_dict})
    return outing_dict

@app.delete("/api/outings/{outing_id}")
async def delete_outing(outing_id: str):
    conn = get_db()
    c = conn.cursor()
    c.execute("DELETE FROM card_votes WHERE card_id IN (SELECT id FROM cards WHERE outing_id = ?)", (outing_id,))
    c.execute("DELETE FROM card_locks WHERE outing_id = ?", (outing_id,))
    c.execute("DELETE FROM cards WHERE outing_id = ?", (outing_id,))
    c.execute("DELETE FROM rsvps WHERE outing_id = ?", (outing_id,))
    c.execute("DELETE FROM messages WHERE outing_id = ?", (outing_id,))
    c.execute("DELETE FROM memories WHERE outing_id = ?", (outing_id,))
    c.execute("DELETE FROM outings WHERE id = ?", (outing_id,))
    conn.commit()
    conn.close()
    
    await manager.broadcast({"type": "outing_deleted", "data": {"id": outing_id}})
    return {"status": "deleted", "id": outing_id}

@app.post("/api/outings/{outing_id}/messages")
async def send_message(outing_id: str, item: MessageCreate):
    import uuid
    msg_id = str(uuid.uuid4())
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    conn = get_db()
    conn.execute(
        "INSERT INTO messages (id, outing_id, sender_id, sender_name, text, timestamp) VALUES (?, ?, ?, ?, ?, ?)",
        (msg_id, outing_id, item.sender_id, item.sender_name, item.text, now)
    )
    conn.commit()
    conn.close()
    
    payload = {
        "id": msg_id,
        "outing_id": outing_id,
        "sender_id": item.sender_id,
        "sender_name": item.sender_name,
        "text": item.text,
        "timestamp": now
    }
    await manager.broadcast({"type": "new_message", "data": payload})
    return payload

class IngestUrlRequest(BaseModel):
    url: str
    shared_by: Optional[str] = "User"

class SmartEngineConfigRequest(BaseModel):
    api_key: str
    provider: Optional[str] = "gemini"

class SmartExtractRequest(BaseModel):
    url: str
    shared_by: Optional[str] = "User"

# --- SMART PLACE ENGINE: DEEP AI & HEURISTIC LINK INGESTION ---

_RUNTIME_AI_KEY = os.environ.get("VELONA_API_KEY") or os.environ.get("GEMINI_API_KEY") or os.environ.get("AI_API_KEY") or "key_live_20261120_a10505c11bb4aff4068a66149ff75166"
_RUNTIME_AI_PROVIDER = "velona" if _RUNTIME_AI_KEY.startswith("key_") else "gemini"

class SmartPlaceEngine:
    @classmethod
    def get_api_key(cls) -> str:
        global _RUNTIME_AI_KEY
        return _RUNTIME_AI_KEY or os.environ.get("VELONA_API_KEY") or os.environ.get("GEMINI_API_KEY") or os.environ.get("AI_API_KEY") or ""

    @classmethod
    def set_api_key(cls, key: str, provider: str = "velona"):
        global _RUNTIME_AI_KEY, _RUNTIME_AI_PROVIDER
        _RUNTIME_AI_KEY = key.strip()
        if _RUNTIME_AI_KEY.startswith("key_") or provider.lower() == "velona":
            _RUNTIME_AI_PROVIDER = "velona"
        else:
            _RUNTIME_AI_PROVIDER = provider.strip()

    @classmethod
    def resolve_canonical_url(cls, raw_url: str) -> tuple[str, str, str]:
        """Follow redirects, handle shortened URLs (maps.app.goo.gl, etc.), return (final_url, domain, path_hint)."""
        import urllib.request, urllib.parse, re
        raw_text = raw_url.strip()

        # Extract embedded URL if user pasted surrounding text (e.g. from WhatsApp/Instagram)
        url_match = re.search(r"https?://[^\s<>\"']+", raw_text)
        if url_match:
            url = url_match.group(0)
        else:
            url = raw_text
            if not url.startswith("http://") and not url.startswith("https://"):
                url = "https://" + url

        final_url = url
        try:
            req = urllib.request.Request(
                url,
                headers={
                    "User-Agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1",
                    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                    "Accept-Language": "en-US,en;q=0.9"
                }
            )
            with urllib.request.urlopen(req, timeout=6) as response:
                final_url = response.geturl() or url
                # For share.google / goo.gl, check if page body contains a maps redirect URL
                temp_domain = urllib.parse.urlparse(final_url).netloc.lower()
                if any(d in temp_domain for d in ["share.google", "goo.gl"]):
                    body_bytes = response.read(50000)
                    body_text = body_bytes.decode("utf-8", errors="ignore")
                    # Look for embedded Google Maps URL in the page
                    maps_link = re.search(r'(https?://(?:www\.)?google\.[a-z.]+/maps/place/[^\s"\'<>]+)', body_text)
                    if maps_link:
                        final_url = maps_link.group(1)
                    else:
                        maps_link2 = re.search(r'(https?://maps\.google\.[a-z.]+/[^\s"\'<>]+)', body_text)
                        if maps_link2:
                            final_url = maps_link2.group(1)
        except Exception as e:
            final_url = url

        # Unpack Google consent redirect if needed
        if "consent.google." in final_url and "continue=" in final_url:
            try:
                parsed_q = urllib.parse.parse_qs(urllib.parse.urlparse(final_url).query)
                if "continue" in parsed_q:
                    final_url = parsed_q["continue"][0]
            except Exception:
                pass

        parsed = urllib.parse.urlparse(final_url)
        domain = parsed.netloc.lower()
        if domain.startswith("www."):
            domain = domain[4:]

        return final_url, domain, parsed.path

    @classmethod
    def scrape_metadata(cls, url: str) -> dict:
        """Extract OpenGraph, Twitter meta, <title>, and JSON-LD schema blocks."""
        import urllib.request, html, re, json
        from html.parser import HTMLParser

        class ComprehensiveParser(HTMLParser):
            def __init__(self):
                super().__init__()
                self.meta = {}
                self.in_title = False
                self.title_tag = ""
                self.in_script = False
                self.script_type = ""
                self.json_ld_raw = []
                self.body_text_parts = []
                self.in_body = False

            def handle_starttag(self, tag, attrs):
                d = dict(attrs)
                tag_lower = tag.lower()
                if tag_lower == "meta":
                    prop = (d.get("property") or d.get("name") or "").lower()
                    content = d.get("content", "")
                    if prop and content:
                        self.meta[prop] = content
                elif tag_lower == "title":
                    self.in_title = True
                elif tag_lower == "script":
                    stype = d.get("type", "").lower()
                    if "ld+json" in stype:
                        self.in_script = True
                        self.script_type = stype
                elif tag_lower == "body":
                    self.in_body = True

            def handle_endtag(self, tag):
                tag_lower = tag.lower()
                if tag_lower == "title":
                    self.in_title = False
                elif tag_lower == "script":
                    self.in_script = False
                    self.script_type = ""
                elif tag_lower == "body":
                    self.in_body = False

            def handle_data(self, data):
                if self.in_title and not self.title_tag:
                    self.title_tag = data.strip()
                elif self.in_script and self.script_type:
                    self.json_ld_raw.append(data.strip())
                elif self.in_body and len(" ".join(self.body_text_parts)) < 3000:
                    cleaned = re.sub(r"\s+", " ", data).strip()
                    if cleaned and not cleaned.startswith("{") and not cleaned.startswith("function"):
                        self.body_text_parts.append(cleaned)

        meta_dict = {}
        title = ""
        description = ""
        image_url = ""
        schema_data = {}
        body_snippet = ""

        try:
            req = urllib.request.Request(
                url,
                headers={
                    "User-Agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1",
                    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                    "Accept-Language": "en-US,en;q=0.9"
                }
            )
            with urllib.request.urlopen(req, timeout=6) as resp:
                content_bytes = resp.read(250000)
                raw_html = content_bytes.decode("utf-8", errors="ignore")
                parser = ComprehensiveParser()
                parser.feed(raw_html)

                meta_dict = parser.meta
                title = parser.meta.get("og:title") or parser.meta.get("twitter:title") or parser.title_tag or ""
                description = parser.meta.get("og:description") or parser.meta.get("twitter:description") or parser.meta.get("description") or ""
                image_url = parser.meta.get("og:image") or parser.meta.get("twitter:image") or ""
                body_snippet = " ".join(parser.body_text_parts)[:1200]

                for raw_json in parser.json_ld_raw:
                    try:
                        parsed_json = json.loads(raw_json)
                        if isinstance(parsed_json, list) and parsed_json:
                            parsed_json = parsed_json[0]
                        if isinstance(parsed_json, dict):
                            schema_type = str(parsed_json.get("@type", "")).lower()
                            if any(k in schema_type for k in ["restaurant", "food", "place", "localbusiness", "movie", "event", "bar", "cafe", "attraction"]):
                                schema_data = parsed_json
                                if not title and parsed_json.get("name"):
                                    title = str(parsed_json["name"])
                                if not description and parsed_json.get("description"):
                                    description = str(parsed_json["description"])
                                if not image_url and parsed_json.get("image"):
                                    img = parsed_json["image"]
                                    if isinstance(img, str):
                                        image_url = img
                                    elif isinstance(img, list) and img:
                                        image_url = img[0] if isinstance(img[0], str) else img[0].get("url", "")
                                    elif isinstance(img, dict):
                                        image_url = img.get("url", "")
                                break
                    except Exception:
                        continue
        except Exception as e:
            print(f"[SmartPlaceEngine] Scrape note for {url}: {e}")

        return {
            "title": html.unescape(title).strip() if title else "",
            "description": html.unescape(description).strip() if description else "",
            "image_url": image_url.strip(),
            "schema_data": schema_data,
            "body_snippet": body_snippet,
            "meta_raw": meta_dict
        }

    @classmethod
    def _infer_with_ai(cls, raw_url: str, canonical_url: str, domain: str, meta: dict, api_key: str) -> Optional[dict]:
        """Calls Velona or Gemini AI API with scraped place signals for deep understanding and structured extraction."""
        import urllib.request, json, re

        prompt = f"""You are the AI Place & Outing Recognition Engine.
A user shared a link to an outing destination, place, cafe, restaurant, movie, or event.
Analyze these signals and extract a clean, concise place card for an iOS outing group planner.

Signals:
- Raw URL: {raw_url}
- Canonical URL: {canonical_url}
- Domain: {domain}
- Page Title: {meta.get('title', '')}
- Description: {meta.get('description', '')}
- Schema.org Data: {json.dumps(meta.get('schema_data', {}))[:500]}
- Page Excerpt: {meta.get('body_snippet', '')[:500]}

Return ONLY a valid JSON object matching this schema:
{{
  "name": "Clean venue/event/place name (remove marketing taglines, city suffixes if redundant, website names like 'Zomato' or 'BookMyShow')",
  "category": "Cafe" | "Restaurant" | "Lounge & Bar" | "Cinema & Movies" | "Tourist Spot" | "Outdoor & Adventure" | "Gaming & Fun" | "Hangout Spot",
  "location_description": "Neighborhood and city (e.g. 'Indiranagar, Bangalore' or 'Bandra West, Mumbai')",
  "timing": "Operating hours or showtimes (e.g. '8:30 AM – 11:00 PM' or '12:00 PM – 1:00 AM')",
  "rating": 4.8,
  "icon_name": "Apple SF Symbol matching the category (e.g. 'cup.and.saucer.fill' for Cafe, 'fork.knife' for Restaurant, 'martini.glass.fill' for Lounge & Bar, 'film.fill' for Cinema & Movies, 'map.fill' for Tourist Spot, 'figure.hiking' for Outdoor, 'gamecontroller.fill' for Gaming, 'sparkles' for Hangout)",
  "summary": "1 punchy sentence describing the vibe and why friends should go together"
}}"""

        # 1. Velona Unified Gateway (OpenAI-compatible)
        if os.environ.get("VELONA_API_KEY") or api_key.startswith("key_") or _RUNTIME_AI_PROVIDER.lower() == "velona":
            models_to_try = ["google/gemini-2.5-flash", "google/gemini-2.5-flash-lite", "openai/gpt-4o-mini"]
            for model_name in models_to_try:
                velona_payload = {
                    "model": model_name,
                    "messages": [
                        {
                            "role": "system",
                            "content": "You are the AI Place & Outing Recognition Engine. Output ONLY valid raw JSON."
                        },
                        {
                            "role": "user",
                            "content": prompt
                        }
                    ],
                    "temperature": 0.2
                }
                try:
                    req = urllib.request.Request(
                        "https://velona.in/v1/chat/completions",
                        data=json.dumps(velona_payload).encode("utf-8"),
                        headers={
                            "Authorization": f"Bearer {api_key}",
                            "Content-Type": "application/json",
                            "User-Agent": "Outing-Backend/2.0"
                        },
                        method="POST"
                    )
                    with urllib.request.urlopen(req, timeout=8) as resp:
                        resp_data = json.loads(resp.read().decode("utf-8"))
                        text = resp_data["choices"][0]["message"]["content"].strip()
                        if text.startswith("```"):
                            text = re.sub(r"^```(?:json)?\s*", "", text)
                            text = re.sub(r"\s*```$", "", text)
                        parsed = json.loads(text)
                        if parsed and parsed.get("name"):
                            return parsed
                except Exception as e:
                    print(f"[SmartPlaceEngine] Velona inference note with model {model_name}: {e}")
                    continue
            return None

        # 2. Native Google Gemini REST Endpoint
        req_body = {
            "contents": [
                {
                    "parts": [{"text": prompt}]
                }
            ],
            "generationConfig": {
                "temperature": 0.2,
                "responseMimeType": "application/json"
            }
        }

        endpoint = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-1.5-flash:generateContent?key={api_key}"
        try:
            req = urllib.request.Request(
                endpoint,
                data=json.dumps(req_body).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST"
            )
            with urllib.request.urlopen(req, timeout=7) as resp:
                resp_data = json.loads(resp.read().decode("utf-8"))
                text = resp_data["candidates"][0]["content"]["parts"][0]["text"].strip()
                parsed = json.loads(text)
                if parsed and parsed.get("name"):
                    return parsed
        except Exception as e:
            print(f"[SmartPlaceEngine] AI inference fallback: {e}")
            return None

    @classmethod
    def _looks_like_gibberish(cls, text: str) -> bool:
        """Detect if extracted text is gibberish (random hash/ID slugs, not real words)."""
        import re
        if not text or len(text) < 2:
            return True
        clean = text.strip()
        # If mostly uppercase + digits mixed (like URL hash IDs)
        alpha_only = re.sub(r"[^a-zA-Z]", "", clean)
        if not alpha_only:
            return True
        # Check for excessive consonant clusters (5+ consecutive consonants)
        vowels = set("aeiouAEIOU")
        max_consonant_run = 0
        current_run = 0
        for ch in alpha_only:
            if ch not in vowels:
                current_run += 1
                max_consonant_run = max(max_consonant_run, current_run)
            else:
                current_run = 0
        if max_consonant_run >= 5:
            return True
        # Check vowel ratio — real English/Hindi place names have ~25%+ vowels
        vowel_count = sum(1 for c in alpha_only if c in vowels)
        ratio = vowel_count / len(alpha_only) if alpha_only else 0
        if len(alpha_only) >= 6 and ratio < 0.22:
            return True
        if ratio > 0.85:
            return True
        # Mixed case without spaces looks like a hash (e.g. "UXjW5MIFuJvXuKM4M")
        if re.match(r"^[A-Za-z0-9]{8,}$", clean) and sum(1 for c in clean if c.isupper()) > len(clean) * 0.3:
            return True
        # Multi-word title where words lack natural structure: check if the combined
        # text came from a URL hash by looking for camelCase/PascalCase patterns
        words = clean.split()
        if len(words) >= 2 and len(alpha_only) >= 8:
            # Count how many words have a consonant cluster of 3+ and very low vowel ratio
            suspect = 0
            real_count = 0
            for w in words:
                wa = re.sub(r"[^a-zA-Z]", "", w)
                if len(wa) < 3:
                    continue
                real_count += 1
                wv = sum(1 for c in wa if c.lower() in "aeiou")
                wr = wv / len(wa)
                # Find max consonant run in this word
                wmr = 0
                wcr = 0
                for ch in wa:
                    if ch.lower() not in "aeiou":
                        wcr += 1
                        wmr = max(wmr, wcr)
                    else:
                        wcr = 0
                if wmr >= 3 and wr < 0.35:
                    suspect += 1
            if real_count >= 2 and suspect == real_count:
                return True
        return False

    @classmethod
    def _infer_with_heuristics(cls, raw_url: str, canonical_url: str, domain: str, meta: dict, shared_by: str) -> dict:
        """Intelligent heuristic engine that reliably parses Google Maps, Zomato, IG, BMS, etc."""
        import html, re, urllib.parse

        title = meta.get("title", "")
        desc = meta.get("description", "")
        img = meta.get("image_url", "")
        schema = meta.get("schema_data", {})

        # 1. Clean Title or Extract from URL
        if title:
            title = re.sub(r"\s*(\||-|\•|\:)\s*(Zomato|Google Maps|Instagram|Swiggy|Tripadvisor|Reviews|BookMyShow|Yelp|Photos and Videos).*$", "", title, flags=re.I).strip()
            ig_match = re.match(r"^.*?on Instagram:\s*[\"']?(.*?)[\"']?$", title, flags=re.I)
            if ig_match:
                extracted = ig_match.group(1).split("\n")[0].split(".")[0].strip()
                if extracted and len(extracted) < 40:
                    title = extracted
            # If title after cleaning still looks like gibberish, discard it
            if cls._looks_like_gibberish(title):
                title = ""

        # Google Maps URL pattern: /maps/place/Place+Name/@lat,lng or ?q=Place+Name
        if not title or "google maps" in title.lower() or domain.startswith("maps."):
            maps_match = re.search(r"/maps/place/([^/@]+)", canonical_url)
            if maps_match:
                raw_place = urllib.parse.unquote_plus(maps_match.group(1)).replace("+", " ").strip()
                if raw_place:
                    title = raw_place
            else:
                q_match = re.search(r"[?&]q=([^&]+)", canonical_url)
                if q_match:
                    raw_place = urllib.parse.unquote_plus(q_match.group(1)).replace("+", " ").strip()
                    if raw_place and not raw_place.replace(".", "").replace(",", "").isdigit():
                        title = raw_place

        # If still no title, derive from path slug
        if not title:
            path_parts = [p for p in urllib.parse.urlparse(canonical_url).path.split("/") if p and domain not in p and len(p) > 2]
            if path_parts:
                # If last part is an ID like ET00311714 or all digits, check preceding part
                slug = path_parts[-1]
                if (re.match(r"^[A-Z0-9]{5,}$", slug) or slug.isdigit()) and len(path_parts) > 1:
                    slug = path_parts[-2]
                slug = re.sub(r"[0-9_\-]+", " ", slug).strip().title()
                if slug and not cls._looks_like_gibberish(slug):
                    title = slug
            if not title:
                title = domain.split(".")[0].capitalize() + " Destination"

        # Final gibberish check — if extracted title still looks like a hash/ID, replace with friendly fallback
        if cls._looks_like_gibberish(title):
            # Try description as a name source
            if desc and len(desc) < 60 and not cls._looks_like_gibberish(desc):
                title = desc.split(".")[0].split("|")[0].strip().title()
            else:
                friendly_domain = domain.replace("share.google", "Google").replace("maps.app.goo.gl", "Google Maps").split(".")[0].capitalize()
                title = f"Shared Spot via {friendly_domain}"

        # 2. Categorization & Timing & Icons & High-Res Fallback Images
        combined = (title + " " + desc + " " + canonical_url + " " + domain + " " + str(schema)).lower()

        if any(k in combined for k in ["movie", "cinema", "pvr", "inox", "cinepolis", "imax", "film", "theater", "theatre", "bookmyshow", "showtime"]):
            category = "Cinema & Movies"
            timing = "10:00 AM – 12:30 AM"
            icon_name = "film.fill"
            fallback_img = "https://images.unsplash.com/photo-1536440136628-849c177e76a1?w=800&q=80"
        elif any(k in combined for k in ["pub", "bar", "brewery", "brewpub", "lounge", "cocktail", "club", "taproom", "speakeasy", "nightclub", "beer", "wine", "alcohol", "liquor"]):
            category = "Lounge & Bar"
            timing = "4:00 PM – 1:00 AM"
            icon_name = "martini.glass.fill"
            fallback_img = "https://images.unsplash.com/photo-1514933651103-005eec06c04b?w=800&q=80"
        elif any(k in combined for k in ["cafe", "coffee", "bakery", "roastery", "espresso", "starbucks", "barista", "latte", "cappuccino", "cold brew"]):
            category = "Cafe"
            timing = "8:30 AM – 10:30 PM"
            icon_name = "cup.and.saucer.fill"
            fallback_img = "https://images.unsplash.com/photo-1501339847302-ac426a4a7cbb?w=800&q=80"
        elif any(k in combined for k in ["trek", "hike", "waterfall", "falls", "mountain", "camp", "trail", "adventure", "safari"]):
            category = "Outdoor & Adventure"
            timing = "6:00 AM – 6:30 PM"
            icon_name = "figure.hiking"
            fallback_img = "https://images.unsplash.com/photo-1464822759023-fed622ff2c3b?w=800&q=80"
        elif any(k in combined for k in ["arcade", "bowling", "karting", "gaming", "laser tag", "escape room", "vr"]):
            category = "Gaming & Fun"
            timing = "11:00 AM – 11:00 PM"
            icon_name = "gamecontroller.fill"
            fallback_img = "https://images.unsplash.com/photo-1511512578047-dfb367046420?w=800&q=80"
        elif any(k in combined for k in ["view", "lookout", "park", "lake", "temple", "monument", "tourist", "fort", "palace", "museum", "beach"]):
            category = "Tourist Spot"
            timing = "8:00 AM – 7:30 PM"
            icon_name = "map.fill"
            fallback_img = "https://images.unsplash.com/photo-1507525428034-b723cf961d3e?w=800&q=80"
        elif any(k in combined for k in ["restaurant", "dining", "kitchen", "dhaba", "pizza", "burger", "bistro", "zomato", "swiggy", "food", "diner", "eatery", "sushi"]):
            category = "Restaurant"
            timing = "11:30 AM – 11:30 PM"
            icon_name = "fork.knife"
            fallback_img = "https://images.unsplash.com/photo-1517248135467-4c7edcad34c4?w=800&q=80"
        else:
            category = "Hangout Spot"
            timing = "10:00 AM – 10:00 PM"
            icon_name = "sparkles"
            fallback_img = "https://images.unsplash.com/photo-1516483638261-f4dbaf036963?w=800&q=80"

        # 3. Location Description
        loc_desc = desc if desc else f"Discovered on {domain}"
        if len(loc_desc) > 95:
            loc_desc = loc_desc[:92] + "..."

        final_img = img if img and img.startswith("http") else fallback_img

        return {
            "name": title,
            "category": category,
            "location_description": loc_desc,
            "timing": timing,
            "rating": 4.8,
            "icon_name": icon_name,
            "image_url": final_img,
            "summary": f"Shared by {shared_by} via {domain}"
        }

    @classmethod
    def extract_smart_card(cls, raw_url: str, shared_by: str = "User") -> dict:
        """Master pipeline orchestrating canonicalization, metadata scraping, AI inference and heuristic fallback."""
        canonical_url, domain, path = cls.resolve_canonical_url(raw_url)
        meta = cls.scrape_metadata(canonical_url)

        api_key = cls.get_api_key()
        ai_result = None
        engine_used = "heuristic"

        if api_key:
            ai_result = cls._infer_with_ai(raw_url, canonical_url, domain, meta, api_key)
            if ai_result:
                engine_used = "ai"

        heuristic_result = cls._infer_with_heuristics(raw_url, canonical_url, domain, meta, shared_by)

        if ai_result:
            ai_name = ai_result.get("name") or ""
            final_name = heuristic_result["name"] if cls._looks_like_gibberish(ai_name) else ai_name
            final_cat = ai_result.get("category") or heuristic_result["category"]
            final_loc = ai_result.get("location_description") or heuristic_result["location_description"]
            final_timing = ai_result.get("timing") or heuristic_result["timing"]
            try:
                final_rating = float(ai_result.get("rating") or heuristic_result["rating"])
            except Exception:
                final_rating = 4.8
            final_icon = ai_result.get("icon_name") or heuristic_result["icon_name"]
            final_img = ai_result.get("image_url") or heuristic_result["image_url"]
            final_summary = ai_result.get("summary") or heuristic_result["summary"]
        else:
            final_name = heuristic_result["name"]
            final_cat = heuristic_result["category"]
            final_loc = heuristic_result["location_description"]
            final_timing = heuristic_result["timing"]
            final_rating = float(heuristic_result["rating"])
            final_icon = heuristic_result["icon_name"]
            final_img = heuristic_result["image_url"]
            final_summary = heuristic_result["summary"]

        return {
            "engine": engine_used,
            "name": final_name,
            "category": final_cat,
            "location_description": final_loc,
            "timing": final_timing,
            "rating": final_rating,
            "icon_name": final_icon,
            "link_url": canonical_url,
            "link_title": final_name,
            "link_image_url": final_img,
            "summary": final_summary,
            "domain": domain
        }

# --- SMART ENGINE ENDPOINTS ---

@app.get("/api/smart-engine/config")
async def get_smart_engine_config():
    """Returns the current state and capabilities of the Smart Place Engine."""
    key = SmartPlaceEngine.get_api_key()
    return {
        "status": "active",
        "ai_enabled": bool(key),
        "ai_provider": _RUNTIME_AI_PROVIDER if key else None,
        "key_masked": f"{key[:4]}...{key[-4:]}" if len(key) > 8 else ("configured" if key else "not_configured"),
        "fallback": "intelligent_heuristics",
        "supported_sources": [
            "Google Maps & Short links (maps.app.goo.gl)",
            "Instagram Reels & Posts",
            "Zomato & Swiggy Restaurants",
            "BookMyShow Cinemas & Events",
            "TripAdvisor & Yelp",
            "Any custom blog or travel website"
        ]
    }

@app.post("/api/smart-engine/config")
async def set_smart_engine_config(config: SmartEngineConfigRequest):
    """Allows setting or updating the Velona / Gemini AI Key dynamically."""
    if not config.api_key.strip():
        raise HTTPException(status_code=400, detail="API key cannot be empty")
    SmartPlaceEngine.set_api_key(config.api_key, config.provider or "gemini")
    return {
        "status": "success",
        "message": f"Smart Engine AI key configured successfully using {config.provider or 'gemini'}.",
        "ai_enabled": True
    }

@app.post("/api/smart-engine/extract")
async def extract_smart_place_endpoint(request: SmartExtractRequest):
    """Standalone endpoint to inspect and extract smart outing cards from any shared link."""
    url = request.url.strip()
    if not url:
        raise HTTPException(status_code=400, detail="URL cannot be empty")
    extracted = SmartPlaceEngine.extract_smart_card(url, request.shared_by or "User")
    return {
        "status": "success",
        "engine": extracted.get("engine", "heuristic"),
        "place": extracted
    }

@app.post("/api/outings/{outing_id}/cards/from_url")
async def add_card_from_url(outing_id: str, item: IngestUrlRequest):
    """Ingests a shared URL into an outing card using the Smart Place Engine with complete deduplication."""
    import uuid
    url = item.url.strip()
    if not url:
        raise HTTPException(status_code=400, detail="URL cannot be empty")

    smart = SmartPlaceEngine.extract_smart_card(url, item.shared_by or "User")
    place_name = smart["name"]
    canonical_url = smart["link_url"]

    with db_transaction() as conn:
        # Deduplication check: Avoid duplicate cards within the same outing
        existing = conn.execute(
            "SELECT * FROM cards WHERE outing_id = ? AND (link_url = ? OR LOWER(name) = LOWER(?))",
            (outing_id, canonical_url, place_name)
        ).fetchone()
        if existing:
            card_dict = dict(existing)
            card_dict["voted_by"] = [r["user_id"] for r in conn.execute("SELECT user_id FROM card_votes WHERE card_id = ?", (existing["id"],)).fetchall()]
            card_dict["locked_by"] = [r["user_id"] for r in conn.execute("SELECT user_id FROM card_locks WHERE card_id = ?", (existing["id"],)).fetchall()]
            return card_dict

        card_id = str(uuid.uuid4())
        conn.execute("""
            INSERT INTO cards (id, outing_id, name, category, location_description, timing, rating, votes, icon_name, created_by, link_url, link_title, link_image_url)
            VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?)
        """, (
            card_id,
            outing_id,
            smart["name"],
            smart["category"],
            smart["location_description"],
            smart["timing"],
            smart["rating"],
            smart["icon_name"],
            item.shared_by or "User",
            canonical_url,
            smart["link_title"],
            smart["link_image_url"]
        ))

        card = conn.execute("SELECT * FROM cards WHERE id = ?", (card_id,)).fetchone()
        card_dict = dict(card)
        card_dict["voted_by"] = []
        card_dict["locked_by"] = []

    await manager.broadcast({"type": "card_added", "data": card_dict})
    return card_dict

@app.post("/api/outings/{outing_id}/cards")
async def add_card(outing_id: str, item: CardCreate):
    import uuid
    conn = get_db()
    existing = conn.execute(
        "SELECT * FROM cards WHERE outing_id = ? AND LOWER(name) = LOWER(?)",
        (outing_id, item.name.strip())
    ).fetchone()
    if existing:
        card_dict = dict(existing)
        card_dict["voted_by"] = [r["user_id"] for r in conn.execute("SELECT user_id FROM card_votes WHERE card_id = ?", (existing["id"],)).fetchall()]
        card_dict["locked_by"] = [r["user_id"] for r in conn.execute("SELECT user_id FROM card_locks WHERE card_id = ?", (existing["id"],)).fetchall()]
        conn.close()
        return card_dict

    card_id = str(uuid.uuid4())
    conn.execute("""
        INSERT INTO cards (id, outing_id, name, category, location_description, timing, rating, votes, icon_name, created_by, link_url, link_title, link_image_url)
        VALUES (?, ?, ?, ?, ?, ?, 4.7, 0, 'mappin.circle.fill', ?, ?, ?, ?)
    """, (card_id, outing_id, item.name, item.category, item.location_description, item.timing, item.created_by, item.link_url, item.link_title, item.link_image_url))
    conn.commit()
    
    card = conn.execute("SELECT * FROM cards WHERE id = ?", (card_id,)).fetchone()
    card_dict = dict(card)
    card_dict["voted_by"] = []
    card_dict["locked_by"] = []
    conn.close()
    
    await manager.broadcast({"type": "card_added", "data": card_dict})
    return card_dict

@app.post("/api/outings/{outing_id}/cards/{card_id}/lock")
async def lock_card(outing_id: str, card_id: str, user_id: Optional[str] = None):
    conn = get_db()
    c = conn.cursor()
    card = c.execute("SELECT * FROM cards WHERE id = ?", (card_id,)).fetchone()
    if not card:
        conn.close()
        raise HTTPException(status_code=404, detail="Card not found")
    
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    uid = user_id or "guest"
    
    # 1. Record that this specific user swiped to lock this card
    c.execute("INSERT OR REPLACE INTO card_locks (card_id, user_id, outing_id, locked_at) VALUES (?, ?, ?, ?)", (card_id, uid, outing_id, now))
    
    # 2. Count total members in the outing (status IN ('Going', 'Invited'))
    total_members = c.execute("SELECT COUNT(*) as count FROM rsvps WHERE outing_id = ? AND LOWER(status) IN ('going', 'invited')", (outing_id,)).fetchone()["count"]
    total_members = max(1, total_members)
    
    # Check that all members have liked before lock is permitted
    votes_count = c.execute("SELECT COUNT(*) as count FROM card_votes WHERE card_id = ?", (card_id,)).fetchone()["count"]
    actual_votes = max(votes_count, card["votes"] or 0)
    if actual_votes < total_members or actual_votes == 0:
        conn.close()
        raise HTTPException(status_code=400, detail=f"All {total_members} members must like this spot before it can be locked.")
    
    # 3. Count how many distinct members have locked this card
    locked_users = [r["user_id"] for r in c.execute("SELECT user_id FROM card_locks WHERE card_id = ?", (card_id,)).fetchall()]
    locks_count = len(locked_users)
    
    is_fully_locked = (locks_count >= total_members)
    card_dict = dict(card)
    if is_fully_locked:
        c.execute("UPDATE cards SET is_locked = 1 WHERE id = ?", (card_id,))
        c.execute("""
            UPDATE outings 
            SET venue_name = ?, venue_category = ?, venue_address = ?, is_locked = 1, locked_card_id = ?
            WHERE id = ?
        """, (card_dict["name"], card_dict["category"], card_dict.get("location_description") or "", card_id, outing_id))
    
    conn.commit()
    conn.close()
    
    payload = {
        "outing_id": outing_id,
        "card_id": card_id,
        "venue_name": card_dict["name"],
        "venue_category": card_dict["category"],
        "venue_address": card_dict.get("location_description") or "",
        "locks_count": locks_count,
        "total_needed": total_members,
        "locked_by": locked_users,
        "is_fully_locked": is_fully_locked
    }
    await manager.broadcast({"type": "card_locked", "data": payload})
    return {"status": "ok", "data": payload}

@app.delete("/api/outings/{outing_id}/cards/{card_id}")
async def delete_card(outing_id: str, card_id: str, user_id: Optional[str] = None):
    conn = get_db()
    c = conn.cursor()
    outing = c.execute("SELECT creator_id, locked_card_id FROM outings WHERE id = ?", (outing_id,)).fetchone()
    if not outing:
        conn.close()
        raise HTTPException(status_code=404, detail="Outing not found")
        
    creator_id = outing["creator_id"]
    if user_id and creator_id and user_id.strip() != creator_id.strip():
        conn.close()
        raise HTTPException(status_code=403, detail="Only the host who created this outing can delete decisions or cards.")
        
    c.execute("DELETE FROM cards WHERE id = ? AND outing_id = ?", (card_id, outing_id))
    c.execute("DELETE FROM card_votes WHERE card_id = ?", (card_id,))
    c.execute("DELETE FROM card_locks WHERE card_id = ?", (card_id,))
    
    # If this card was the locked destination, unlock the outing
    if outing["locked_card_id"] == card_id:
        c.execute("""
            UPDATE outings 
            SET is_locked = 0, locked_card_id = NULL, venue_name = 'Deciding Together', venue_address = 'Vote on cards below'
            WHERE id = ?
        """, (outing_id,))
        
    conn.commit()
    conn.close()
    
    payload = {"outing_id": outing_id, "card_id": card_id}
    await manager.broadcast({"type": "card_deleted", "data": payload})
    return {"status": "deleted", "card_id": card_id}

@app.put("/api/outings/{outing_id}/cards/{card_id}")
async def update_card(outing_id: str, card_id: str, item: CardUpdate):
    conn = get_db()
    c = conn.cursor()
    card = c.execute("SELECT * FROM cards WHERE id = ? AND outing_id = ?", (card_id, outing_id)).fetchone()
    if not card:
        conn.close()
        raise HTTPException(status_code=404, detail="Card not found")
        
    fields = []
    values = []
    if item.name is not None:
        fields.append("name = ?")
        values.append(item.name)
    if item.category is not None:
        fields.append("category = ?")
        values.append(item.category)
    if item.location_description is not None:
        fields.append("location_description = ?")
        values.append(item.location_description)
    if item.timing is not None:
        fields.append("timing = ?")
        values.append(item.timing)
    if item.rating is not None:
        fields.append("rating = ?")
        values.append(item.rating)
    if item.is_locked is not None:
        fields.append("is_locked = ?")
        values.append(item.is_locked)
        
    if fields:
        values.extend([card_id, outing_id])
        c.execute(f"UPDATE cards SET {', '.join(fields)} WHERE id = ? AND outing_id = ?", tuple(values))
        
        # If updated card is locked, reflect into outing venue
        updated_card = c.execute("SELECT * FROM cards WHERE id = ?", (card_id,)).fetchone()
        if updated_card and updated_card["is_locked"] == 1:
            c.execute("""
                UPDATE outings 
                SET venue_name = ?, venue_category = ?, venue_address = ?
                WHERE id = ?
            """, (updated_card["name"], updated_card["category"], updated_card["location_description"], outing_id))
            
    conn.commit()
    res = c.execute("SELECT * FROM cards WHERE id = ?", (card_id,)).fetchone()
    card_dict = dict(res) if res else {}
    conn.close()
    
    if card_dict:
        await manager.broadcast({"type": "card_updated", "data": card_dict})
    return card_dict

@app.post("/api/outings/{outing_id}/invite_crew/{crew_id}")
async def invite_crew_to_outing(outing_id: str, crew_id: str):
    import uuid
    conn = get_db()
    c = conn.cursor()
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    
    outing = c.execute("SELECT title FROM outings WHERE id = ?", (outing_id,)).fetchone()
    outing_title = outing["title"] if outing else "an Outing"
    
    members = c.execute("SELECT user_id, user_name FROM crew_members WHERE crew_id = ?", (crew_id,)).fetchall()
    invited_count = 0
    for m in members:
        u_id = m["user_id"]
        u_name = m["user_name"]
        existing = c.execute("SELECT id FROM rsvps WHERE outing_id = ? AND user_id = ?", (outing_id, u_id)).fetchone()
        if not existing:
            c.execute("""
                INSERT INTO rsvps (id, outing_id, user_id, user_name, status, updated_at)
                VALUES (?, ?, ?, ?, 'Invited', ?)
            """, (str(uuid.uuid4()), outing_id, u_id, u_name, now))
            invited_count += 1
            
            proximity_payload = {
                "id": str(uuid.uuid4()),
                "sender_id": "crew_system",
                "sender_name": "Crew Invite",
                "target_user_id": u_id,
                "action_type": "outing_invite",
                "outing_id": outing_id,
                "outing_title": outing_title,
                "timestamp": now
            }
            await manager.broadcast({"type": "device_proximity", "data": proximity_payload})
            
    conn.commit()
    conn.close()
    
    await manager.broadcast({
        "type": "crew_invited_to_outing",
        "data": {
            "outing_id": outing_id,
            "crew_id": crew_id,
            "invited_count": invited_count
        }
    })
    return {"status": "invited", "count": invited_count}

@app.post("/api/outings/{outing_id}/cards/{card_id}/vote")
async def vote_card(outing_id: str, card_id: str, user_id: str = "guest"):
    conn = get_db()
    c = conn.cursor()
    
    # Check if already voted
    has_voted = c.execute("SELECT user_id FROM card_votes WHERE card_id = ? AND user_id = ?", (card_id, user_id)).fetchone()
    if has_voted:
        # Toggle off
        c.execute("DELETE FROM card_votes WHERE card_id = ? AND user_id = ?", (card_id, user_id))
        c.execute("UPDATE cards SET votes = MAX(0, votes - 1) WHERE id = ?", (card_id,))
    else:
        # Add vote
        c.execute("INSERT OR REPLACE INTO card_votes VALUES (?, ?)", (card_id, user_id))
        c.execute("UPDATE cards SET votes = votes + 1 WHERE id = ?", (card_id,))
    
    card = c.execute("SELECT * FROM cards WHERE id = ?", (card_id,)).fetchone()
    conn.commit()
    
    if card:
        card_data = dict(card)
        card_data["voted_by"] = [r["user_id"] for r in c.execute("SELECT user_id FROM card_votes WHERE card_id = ?", (card_id,)).fetchall()]
        card_data["locked_by"] = [r["user_id"] for r in c.execute("SELECT user_id FROM card_locks WHERE card_id = ?", (card_id,)).fetchall()]
        conn.close()
        await manager.broadcast({"type": "card_voted", "data": card_data})
        return card_data
    conn.close()
    return {"error": "Card not found"}

@app.post("/api/outings/{outing_id}/rsvp")
async def update_rsvp(outing_id: str, item: RSVPUpdate):
    import uuid
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    conn = get_db()
    c = conn.cursor()
    existing = c.execute(
        "SELECT id FROM rsvps WHERE outing_id = ? AND (user_id = ? OR LOWER(user_name) = LOWER(?))",
        (outing_id, item.user_id, item.user_name)
    ).fetchone()
    if existing:
        c.execute("UPDATE rsvps SET status = ?, updated_at = ?, user_id = ?, user_name = ? WHERE id = ?", (item.status, now, item.user_id, item.user_name, existing["id"]))
    else:
        c.execute("INSERT OR REPLACE INTO rsvps (id, outing_id, user_id, user_name, status, updated_at) VALUES (?, ?, ?, ?, ?, ?)", (str(uuid.uuid4()), outing_id, item.user_id, item.user_name, item.status, now))
    conn.commit()
    conn.close()
    
    event = {"type": "rsvp_updated", "outing_id": outing_id, "user_id": item.user_id, "user_name": item.user_name, "status": item.status}
    await manager.broadcast(event)
    return event

@app.post("/api/outings/{outing_id}/leave")
async def leave_outing(outing_id: str, item: LeaveOutingRequest):
    conn = get_db()
    c = conn.cursor()
    c.execute(
        "DELETE FROM rsvps WHERE outing_id = ? AND (user_id = ? OR LOWER(user_name) = LOWER(?))",
        (outing_id, item.user_id, item.user_name or "")
    )
    c.execute("DELETE FROM card_locks WHERE outing_id = ? AND user_id = ?", (outing_id, item.user_id))
    c.execute("DELETE FROM card_votes WHERE user_id = ? AND card_id IN (SELECT id FROM cards WHERE outing_id = ?)", (item.user_id, outing_id))
    conn.commit()
    conn.close()
    
    event = {"type": "rsvp_updated", "outing_id": outing_id, "user_id": item.user_id, "user_name": item.user_name, "status": "left"}
    await manager.broadcast(event)
    return {"status": "left", "outing_id": outing_id, "user_id": item.user_id}

# --- LIVE LOCATIONS & FRIENDS (REAL USERS ONLY) ---

@app.get("/api/friends/locations")
def list_friend_locations():
    conn = get_db()
    # ONLY real accounts that exist in the users table can appear on the Live Map
    query = """
    SELECT f.user_id, u.full_name as name, f.latitude, f.longitude, f.status_text, 
           f.eta_minutes, f.distance_km, f.is_at_venue, f.is_ghost_mode, f.updated_at,
           u.avatar_color, u.profile_image_base64
    FROM friend_locations f
    INNER JOIN users u ON f.user_id = u.id
    WHERE f.is_ghost_mode = 0
    """
    friends = [dict(f) for f in conn.execute(query).fetchall()]
    conn.close()
    return friends

@app.post("/api/friends/status")
async def update_friend_status(item: FriendStatusUpdate):
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    conn = get_db()
    lat = item.latitude if item.latitude is not None else 30.3165
    lon = item.longitude if item.longitude is not None else 78.0322
    dist = item.distance_km if item.distance_km is not None else 0.0
    conn.execute("""
        INSERT OR REPLACE INTO friend_locations (user_id, name, latitude, longitude, status_text, eta_minutes, distance_km, is_at_venue, is_ghost_mode, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (item.user_id, item.name, lat, lon, item.status_text, item.eta_minutes, dist, 1 if item.is_at_venue else 0, 1 if item.is_ghost_mode else 0, now))
    conn.commit()
    conn.close()
    
    payload = item.dict()
    payload["updated_at"] = now
    event = {"type": "friend_status_updated", "data": payload}
    await manager.broadcast(event)
    return event

# --- ON MY WAY / LIVE ETA NOTIFICATION ---

@app.post("/api/outings/{outing_id}/on-my-way")
async def on_my_way(outing_id: str, item: OnMyWayRequest):
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    conn = get_db()
    outing = conn.execute("SELECT * FROM outings WHERE id = ?", (outing_id,)).fetchone()
    if not outing:
        conn.close()
        raise HTTPException(status_code=404, detail="Outing not found")
    outing_dict = dict(outing)
    conn.close()

    event_data = {
        "outing_id": outing_id,
        "outing_title": outing_dict.get("title", ""),
        "user_id": item.user_id,
        "user_name": item.user_name,
        "eta_minutes": item.eta_minutes,
        "message": f"{item.user_name} is on their way! Arriving in ~{item.eta_minutes} minutes 🚀",
        "timestamp": now
    }
    await manager.broadcast({"type": "outing_eta_update", "data": event_data})
    return event_data

# --- MEMORIES & MOMENTS (SHARED PHOTO ALBUMS) ---

@app.get("/api/memories")
def list_all_memories(user_id: Optional[str] = None):
    conn = get_db()
    if user_id and user_id.strip():
        clean_uid = user_id.strip()
        query = """
        SELECT m.* FROM memories m
        INNER JOIN outings o ON m.outing_id = o.id
        LEFT JOIN rsvps r ON o.id = r.outing_id
        WHERE o.creator_id = ? OR r.user_id = ?
        GROUP BY m.id
        ORDER BY m.created_at DESC
        """
        rows = conn.execute(query, (clean_uid, clean_uid)).fetchall()
    else:
        rows = conn.execute("SELECT * FROM memories ORDER BY created_at DESC").fetchall()
    memories = [dict(r) for r in rows]
    conn.close()
    return memories

@app.get("/api/outings/{outing_id}/memories")
def get_outing_memories(outing_id: str):
    conn = get_db()
    rows = conn.execute("SELECT * FROM memories WHERE outing_id = ? ORDER BY created_at DESC", (outing_id,)).fetchall()
    memories = [dict(r) for r in rows]
    conn.close()
    return memories

@app.get("/api/memories/{memory_id}/places")
def get_memory_places(memory_id: str):
    conn = get_db()
    mem = conn.execute("SELECT * FROM memories WHERE id = ?", (memory_id,)).fetchone()
    if not mem:
        conn.close()
        raise HTTPException(status_code=404, detail="Memory not found")
    
    mem_dict = dict(mem)
    outing_row = conn.execute("SELECT * FROM outings WHERE id = ?", (mem_dict["outing_id"],)).fetchone()
    
    title = "Shared Outing"
    event_date = mem_dict.get("created_at", "")
    venue_name = "Destination"
    venue_category = "Hangout"
    venue_address = "Dehradun"
    image_url = mem_dict.get("image_url", "")
    
    if outing_row:
        o = dict(outing_row)
        title = o.get("title") or title
        event_date = o.get("event_date") or event_date
        venue_name = o.get("venue_name") or venue_name
        venue_category = o.get("venue_category") or venue_category
        venue_address = o.get("venue_address") or venue_address
        if not image_url:
            image_url = o.get("image_url", "")
            
    # Fetch final places from locked cards or top voted cards (Strictly NO RSVPs / NO Attendees for privacy)
    raw_cards = conn.execute("SELECT * FROM cards WHERE outing_id = ? ORDER BY is_locked DESC, votes DESC", (mem_dict["outing_id"],)).fetchall()
    places_list = []
    for c in raw_cards:
        cd = dict(c)
        if cd.get("is_locked") == 1 or cd.get("votes", 0) > 0:
            places_list.append({
                "id": cd.get("id"),
                "name": cd.get("name"),
                "category": cd.get("category", "Venue"),
                "location_description": cd.get("location_description", venue_address),
                "timing": cd.get("timing", "11:00 AM – 11:00 PM"),
                "rating": cd.get("rating", 4.8),
                "image_url": cd.get("image_url", image_url)
            })
            
    if not places_list and raw_cards:
        first = dict(raw_cards[0])
        places_list.append({
            "id": first.get("id"),
            "name": first.get("name"),
            "category": first.get("category", "Venue"),
            "location_description": first.get("location_description", venue_address),
            "timing": first.get("timing", "11:00 AM – 11:00 PM"),
            "rating": first.get("rating", 4.8),
            "image_url": first.get("image_url", image_url)
        })
        
    if not places_list:
        places_list.append({
            "id": "main_venue",
            "name": venue_name if venue_name != "Deciding Together" else title,
            "category": venue_category,
            "location_description": venue_address if "Vote" not in venue_address else "Dehradun",
            "timing": "11:00 AM – 11:00 PM",
            "rating": 4.8,
            "image_url": image_url
        })
        
    conn.close()
    
    return {
        "memory_id": mem_dict["id"],
        "outing_id": mem_dict["outing_id"],
        "title": title,
        "user_name": mem_dict["user_name"],
        "caption": mem_dict["caption"],
        "image_url": mem_dict.get("image_url"),
        "image_base64": mem_dict.get("image_base64"),
        "event_date": event_date,
        "venue_name": venue_name,
        "venue_category": venue_category,
        "venue_address": venue_address,
        "places": places_list
    }

@app.post("/api/outings/{outing_id}/memories")
async def add_outing_memory(outing_id: str, item: MemoryCreate):
    import uuid
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    memory_id = str(uuid.uuid4())
    conn = get_db()
    conn.execute("""
        INSERT INTO memories (id, outing_id, user_id, user_name, caption, image_base64, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (memory_id, outing_id, item.user_id, item.user_name, item.caption, item.image_base64, now))
    conn.commit()
    conn.close()
    
    payload = {
        "id": memory_id,
        "outing_id": outing_id,
        "user_id": item.user_id,
        "user_name": item.user_name,
        "caption": item.caption,
        "image_base64": item.image_base64,
        "created_at": now
    }
    await manager.broadcast({"type": "new_memory", "data": payload})
    return payload

@app.get("/api/friends")
def get_user_friends(user_id: str):
    conn = get_db()
    c = conn.cursor()
    query = """
    SELECT u.id, u.username, u.full_name, u.city, u.avatar_color, u.profile_image_base64
    FROM users u
    INNER JOIN friendships f ON f.friend_id = u.id
    WHERE f.user_id = ?
    ORDER BY u.full_name ASC
    """
    rows = c.execute(query, (user_id,)).fetchall()
    friends = [dict(r) for r in rows]
    conn.close()
    return friends

# --- PROXIMITY & SHAKE PROXIMITY ENDPOINTS (REAL-TIME PHYSICAL NUDGE) ---

@app.post("/api/proximity/send")
async def send_proximity(item: ProximitySendRequest):
    if item.sender_id == item.target_user_id:
        return {"status": "self_not_allowed", "data": None}
        
    import uuid
    proximity_id = str(uuid.uuid4())
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    
    conn = get_db()
    c = conn.cursor()
    
    if item.action_type == "friend_request":
        # 1. Prevent duplicate friend requests if already mutual friends
        is_friend = c.execute(
            "SELECT 1 FROM friendships WHERE (user_id = ? AND friend_id = ?) OR (user_id = ? AND friend_id = ?)",
            (item.sender_id, item.target_user_id, item.target_user_id, item.sender_id)
        ).fetchone()
        if is_friend:
            conn.close()
            return {"status": "already_friends", "data": None}
            
        # 2. Prevent duplicate pending requests
        pending = c.execute(
            "SELECT id FROM friend_requests WHERE sender_id = ? AND target_user_id = ? AND status = 'pending'",
            (item.sender_id, item.target_user_id)
        ).fetchone()
        if pending:
            conn.close()
            return {"status": "already_requested", "data": None}
            
        c.execute("""
            INSERT OR REPLACE INTO friend_requests (id, sender_id, sender_name, target_user_id, status, created_at)
            VALUES (?, ?, ?, ?, 'pending', ?)
        """, (proximity_id, item.sender_id, item.sender_name, item.target_user_id, now))
        conn.commit()
        
    elif item.action_type == "outing_invite" and item.outing_id:
        # Look up target user's display name
        t_user = c.execute("SELECT full_name FROM users WHERE id = ?", (item.target_user_id,)).fetchone()
        t_name = t_user["full_name"] if t_user else "Invited Guest"
        
        # 1. Prevent duplicate invite if already RSVP'd or invited
        existing_rsvp = c.execute(
            "SELECT id, status FROM rsvps WHERE outing_id = ? AND (user_id = ? OR lower(user_name) = ?)",
            (item.outing_id, item.target_user_id, t_name.lower().strip())
        ).fetchone()
        if existing_rsvp:
            if existing_rsvp["status"] in ["Going", "Invited", "Maybe"]:
                conn.close()
                return {"status": "already_in_outing", "data": None}
            else:
                c.execute("UPDATE rsvps SET status = 'Invited', user_id = ?, user_name = ?, updated_at = ? WHERE id = ?", (item.target_user_id, t_name, now, existing_rsvp["id"]))
                conn.commit()
        else:
            # Add to RSVPs as 'Invited' so the outing immediately becomes visible and accessible to them!
            c.execute("""
                INSERT INTO rsvps (id, outing_id, user_id, user_name, status, updated_at)
                VALUES (?, ?, ?, ?, 'Invited', ?)
            """, (str(uuid.uuid4()), item.outing_id, item.target_user_id, t_name, now))
            conn.commit()
        
    conn.close()
    
    payload = {
        "id": proximity_id,
        "sender_id": item.sender_id,
        "sender_name": item.sender_name,
        "target_user_id": item.target_user_id,
        "action_type": item.action_type,
        "outing_id": item.outing_id,
        "outing_title": item.outing_title,
        "timestamp": now
    }
    # Broadcast to all live WebSockets so the target's phone vibrates and receives in-app alert!
    await manager.broadcast({"type": "device_proximity", "data": payload})
    return {"status": "sent", "data": payload}

@app.post("/api/proximity/respond")
async def respond_proximity(item: ProximityRespondRequest):
    import uuid
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    conn = get_db()
    c = conn.cursor()
    
    if item.action == "accept":
        if item.action_type == "friend_request":
            c.execute("UPDATE friend_requests SET status = 'accepted' WHERE sender_id = ? AND target_user_id = ?", (item.sender_id, item.responder_id))
            # Record mutual friendship in SQLite
            c.execute("INSERT OR REPLACE INTO friendships (user_id, friend_id, created_at) VALUES (?, ?, ?)", (item.responder_id, item.sender_id, now))
            c.execute("INSERT OR REPLACE INTO friendships (user_id, friend_id, created_at) VALUES (?, ?, ?)", (item.sender_id, item.responder_id, now))
        elif item.action_type == "outing_invite" and item.outing_id:
            # RSVP user as 'Going' - upsert cleanly to never duplicate rows
            existing_rsvp = c.execute(
                "SELECT id FROM rsvps WHERE outing_id = ? AND (user_id = ? OR lower(user_name) = ?)",
                (item.outing_id, item.responder_id, item.responder_name.lower().strip())
            ).fetchone()
            if existing_rsvp:
                c.execute(
                    "UPDATE rsvps SET status = 'Going', user_id = ?, user_name = ?, updated_at = ? WHERE id = ?",
                    (item.responder_id, item.responder_name, now, existing_rsvp["id"])
                )
            else:
                c.execute("""
                    INSERT INTO rsvps (id, outing_id, user_id, user_name, status, updated_at)
                    VALUES (?, ?, ?, ?, 'Going', ?)
                """, (str(uuid.uuid4()), item.outing_id, item.responder_id, item.responder_name, now))
    else:
        if item.action_type == "friend_request":
            c.execute("UPDATE friend_requests SET status = 'declined' WHERE sender_id = ? AND target_user_id = ?", (item.sender_id, item.responder_id))
    
    conn.commit()
    conn.close()
    
    response_payload = {
        "responder_id": item.responder_id,
        "responder_name": item.responder_name,
        "sender_id": item.sender_id,
        "action": item.action,
        "action_type": item.action_type,
        "outing_id": item.outing_id,
        "timestamp": now
    }
    await manager.broadcast({"type": "proximity_responded", "data": response_payload})
    if item.action_type == "outing_invite" and item.action == "accept" and item.outing_id:
        await manager.broadcast({
            "type": "rsvp_updated",
            "data": {
                "outing_id": item.outing_id,
                "user_id": item.responder_id,
                "user_name": item.responder_name,
                "status": "Going"
            }
        })
    return {"status": "responded", "data": response_payload}

@app.get("/api/friends/requests")
def get_friend_requests(user_id: str):
    conn = get_db()
    c = conn.cursor()
    query = """
    SELECT r.id, r.sender_id, r.sender_name, u.username as sender_username, u.city as sender_city, u.avatar_color, u.profile_image_base64 as sender_avatar_base64, r.created_at
    FROM friend_requests r
    LEFT JOIN users u ON r.sender_id = u.id
    WHERE r.target_user_id = ? AND r.status = 'pending'
    ORDER BY r.created_at DESC
    """
    rows = c.execute(query, (user_id,)).fetchall()
    requests = [dict(r) for r in rows]
    conn.close()
    return requests

class FriendRequestSend(BaseModel):
    sender_id: str
    sender_name: str
    target_username_or_id: str

@app.post("/api/friends/request")
async def send_friend_request(item: FriendRequestSend):
    import uuid
    with db_transaction() as conn:
        c = conn.cursor()
        target = c.execute("SELECT id, full_name FROM users WHERE id = ? OR username = ?", (item.target_username_or_id, item.target_username_or_id)).fetchone()
        if not target:
            raise HTTPException(status_code=404, detail="User not found")
            
        target_id = target[0]
        
        # 1. Prevent self request
        if item.sender_id == target_id:
            raise HTTPException(status_code=400, detail="Cannot send friend request to yourself")
            
        # 2. Prevent duplicate friend requests if already mutual friends
        is_friend = c.execute(
            "SELECT 1 FROM friendships WHERE (user_id = ? AND friend_id = ?) OR (user_id = ? AND friend_id = ?)",
            (item.sender_id, target_id, target_id, item.sender_id)
        ).fetchone()
        if is_friend:
            return {"status": "already_friends", "message": "You are already mutual friends"}
            
        # 3. Check if the TARGET already sent a pending request TO the sender (reverse direction)
        reverse_pending = c.execute(
            "SELECT id FROM friend_requests WHERE sender_id = ? AND target_user_id = ? AND status = 'pending'",
            (target_id, item.sender_id)
        ).fetchone()
        if reverse_pending:
            # Auto-accept: both users want to be friends
            now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            c.execute("UPDATE friend_requests SET status = 'accepted' WHERE id = ?", (reverse_pending[0],))
            c.execute("INSERT OR REPLACE INTO friendships (user_id, friend_id, created_at) VALUES (?, ?, ?)", (item.sender_id, target_id, now))
            c.execute("INSERT OR REPLACE INTO friendships (user_id, friend_id, created_at) VALUES (?, ?, ?)", (target_id, item.sender_id, now))
            payload = {
                "id": reverse_pending[0],
                "sender_id": target_id,
                "target_user_id": item.sender_id,
                "status": "accepted",
                "auto_accepted": True
            }
            await manager.broadcast({"type": "friend_request_updated", "data": payload})
            return {"status": "auto_accepted", "message": f"You and {target[1]} are now friends!", "request": payload}
            
        # 4. Prevent duplicate pending requests from same sender
        pending = c.execute(
            "SELECT id FROM friend_requests WHERE sender_id = ? AND target_user_id = ? AND status = 'pending'",
            (item.sender_id, target_id)
        ).fetchone()
        if pending:
            return {"status": "already_requested", "request": {"id": pending[0], "status": "pending"}}
            
        new_id = str(uuid.uuid4())
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        c.execute("""
            INSERT INTO friend_requests (id, sender_id, sender_name, target_user_id, status, created_at)
            VALUES (?, ?, ?, ?, 'pending', ?)
        """, (new_id, item.sender_id, item.sender_name, target_id, now))
    
    payload = {
        "id": new_id,
        "sender_id": item.sender_id,
        "sender_name": item.sender_name,
        "target_user_id": target_id,
        "status": "pending",
        "created_at": now
    }
    await manager.broadcast({"type": "friend_request_received", "data": payload})
    return {"status": "sent", "request": payload}

class FriendRequestRespond(BaseModel):
    request_id: str
    user_id: str
    user_name: str
    sender_id: str
    action: str  # "accept" or "decline"

@app.post("/api/friends/requests/respond")
async def respond_friend_request(item: FriendRequestRespond):
    import uuid
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    
    with db_transaction() as conn:
        c = conn.cursor()
        
        if item.action == "accept":
            c.execute("UPDATE friend_requests SET status = 'accepted' WHERE id = ?", (item.request_id,))
            c.execute("INSERT OR REPLACE INTO friendships (user_id, friend_id, created_at) VALUES (?, ?, ?)", (item.user_id, item.sender_id, now))
            c.execute("INSERT OR REPLACE INTO friendships (user_id, friend_id, created_at) VALUES (?, ?, ?)", (item.sender_id, item.user_id, now))
        else:
            c.execute("UPDATE friend_requests SET status = 'declined' WHERE id = ?", (item.request_id,))
    
    event = {
        "type": "friend_request_updated",
        "data": {
            "request_id": item.request_id,
            "user_id": item.user_id,
            "sender_id": item.sender_id,
            "action": item.action
        }
    }
    await manager.broadcast(event)
    return {"status": "success", "action": item.action}

# --- WEBSOCKET ENDPOINT ---
@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    await manager.connect(websocket)
    client_host = getattr(websocket.client, "host", "unknown")
    client_port = getattr(websocket.client, "port", 0)
    print(f"🟢 [WS] Connected: {client_host}:{client_port} | Total Active: {len(manager.active_connections)}")
    try:
        while True:
            msg = await websocket.receive()
            if msg.get("type") == "websocket.disconnect":
                code = msg.get("code", 1000)
                print(f"🔴 [WS] Client sent disconnect: code={code}")
                break
            if "text" in msg:
                text = msg["text"]
                if text == "ping":
                    await websocket.send_text("pong")
                elif text:
                    print(f"📩 [WS] Received text: {text[:80]}")
    except WebSocketDisconnect as e:
        print(f"🔴 [WS] WebSocketDisconnect: code={e.code}")
    except Exception as e:
        print(f"⚠️ [WS] WebSocket Exception: {type(e).__name__}: {e}")
    finally:
        manager.disconnect(websocket)
        print(f"⚪️ [WS] Cleaned up: {client_host}:{client_port} | Remaining: {len(manager.active_connections)}")

# --- GLOBAL EXCEPTION HANDLER (ERROR INTEGRITY & RESILIENCE) ---
@app.exception_handler(Exception)
async def global_exception_handler(request, exc: Exception):
    print(f"❌ [UNHANDLED ERROR] {request.method} {request.url.path}: {exc}")
    return JSONResponse(
        status_code=500,
        content={"status": "error", "message": "An internal server error occurred.", "detail": str(exc)}
    )

