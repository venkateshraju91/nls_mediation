from fastapi import FastAPI, WebSocket, WebSocketDisconnect, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from typing import Dict, Any
import uuid
import jwt
from datetime import datetime, timedelta
from passlib.context import CryptContext
from db import SessionLocal, init_db, User

# Simple config — in production move to env vars
SECRET_KEY = "change-this-in-prod"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60 * 8

pwd_context = CryptContext(schemes=["pbkdf2_sha256"], deprecated="auto")

# initialize DB
init_db()


def hash_password(password: str) -> str:
    return pwd_context.hash(password)


def verify_password(plain: str, hashed: str) -> bool:
    return pwd_context.verify(plain, hashed)


def create_access_token(data: dict, expires_delta: timedelta | None = None):
    to_encode = data.copy()
    expire = datetime.utcnow() + (expires_delta or timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES))
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)


def decode_access_token(token: str) -> dict | None:
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        return payload
    except Exception:
        return None

app = FastAPI()

# Allow React frontend to communicate (vite dev server)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_methods=["*"],
    allow_headers=["*"],
    allow_credentials=True,
)


# In-memory room state
# rooms: room_id -> { client_id: WebSocket }
rooms: Dict[str, Dict[str, WebSocket]] = {}
# clients: client_id -> metadata
clients: Dict[str, Dict[str, Any]] = {}


@app.get("/")
def home():
    return {"status": "Backend Running ✅"}


@app.post("/signup")
def signup(payload: Dict[str, str], response: Response):
    email = payload.get("email")
    password = payload.get("password")
    if not email or not password:
        raise HTTPException(status_code=400, detail="email and password required")
    db = SessionLocal()
    try:
        existing = db.query(User).filter(User.email == email).first()
        if existing:
            raise HTTPException(status_code=400, detail="user already exists")
        uid = str(uuid.uuid4())
        hashed = hash_password(password)
        rtoken = str(uuid.uuid4())
        expires = datetime.utcnow() + timedelta(days=7)
        user = User(id=uid, email=email, hashed_password=hashed, refresh_token=rtoken, refresh_expires=expires)
        db.add(user)
        db.commit()
        token = create_access_token({"sub": email, "uid": uid})
        # set refresh token as HttpOnly cookie
        response.set_cookie(
            key="refresh_token",
            value=rtoken,
            httponly=True,
            samesite="lax",
            max_age=7 * 24 * 3600,
        )
        return {"access_token": token, "token_type": "bearer"}
    finally:
        db.close()


@app.post("/login")
def login(payload: Dict[str, str], response: Response):
    email = payload.get("email")
    password = payload.get("password")
    if not email or not password:
        raise HTTPException(status_code=400, detail="email and password required")
    db = SessionLocal()
    try:
        user = db.query(User).filter(User.email == email).first()
        if not user or not verify_password(password, user.hashed_password):
            raise HTTPException(status_code=401, detail="invalid credentials")
        token = create_access_token({"sub": email, "uid": user.id})
        # create refresh token
        rtoken = str(uuid.uuid4())
        user.refresh_token = rtoken
        user.refresh_expires = datetime.utcnow() + timedelta(days=7)
        db.add(user)
        db.commit()
        response.set_cookie(
            key="refresh_token",
            value=rtoken,
            httponly=True,
            samesite="lax",
            max_age=7 * 24 * 3600,
        )
        return {"access_token": token, "token_type": "bearer"}
    finally:
        db.close()


@app.post("/refresh")
def refresh(request: Request):
    # read refresh token from HttpOnly cookie
    rtoken = request.cookies.get("refresh_token")
    if not rtoken:
        raise HTTPException(status_code=400, detail="refresh_token required")

    db = SessionLocal()
    try:
        user = db.query(User).filter(User.refresh_token == rtoken).first()
        if not user:
            raise HTTPException(status_code=401, detail="invalid refresh token")
        if not user.refresh_expires or user.refresh_expires < datetime.utcnow():
            user.refresh_token = None
            user.refresh_expires = None
            db.add(user)
            db.commit()
            raise HTTPException(status_code=401, detail="refresh token expired")
        new_token = create_access_token({"sub": user.email, "uid": user.id})
        return {"access_token": new_token}
    finally:
        db.close()


@app.post("/logout")
def logout(request: Request, response: Response):
    rtoken = request.cookies.get("refresh_token")
    if not rtoken:
        raise HTTPException(status_code=400, detail="refresh_token required")

    db = SessionLocal()
    try:
        user = db.query(User).filter(User.refresh_token == rtoken).first()
        if not user:
            raise HTTPException(status_code=400, detail="refresh token not found")
        user.refresh_token = None
        user.refresh_expires = None
        db.add(user)
        db.commit()
        # delete cookie
        response.delete_cookie("refresh_token")
        return {"ok": True}
    finally:
        db.close()


@app.websocket("/ws/{room_id}")
async def websocket_endpoint(websocket: WebSocket, room_id: str):
    await websocket.accept()
    client_id = str(uuid.uuid4())
    try:
        # Expect the first message to be a 'join' with name/role/token
        data = await websocket.receive_json()
        if data.get("type") != "join":
            await websocket.send_json({"type": "error", "message": "first message must be 'join'"})
            await websocket.close()
            return

        token = data.get("token")
        if not token:
            await websocket.send_json({"type": "error", "message": "authentication required"})
            await websocket.close()
            return

        payload = decode_access_token(token)
        if not payload:
            await websocket.send_json({"type": "error", "message": "invalid token"})
            await websocket.close()
            return

        name = data.get("name", "")
        role = data.get("role", "")
        email = payload.get("sub")

        if room_id not in rooms:
            rooms[room_id] = {}

        rooms[room_id][client_id] = websocket
        clients[client_id] = {"name": name, "role": role, "room": room_id, "email": email}

        # Send assigned id back to the client
        await websocket.send_json({"type": "id", "id": client_id})

        # Inform the joining client about existing peers
        peers = [
            {"id": pid, "name": clients[pid]["name"], "role": clients[pid]["role"]}
            for pid in rooms[room_id]
            if pid != client_id
        ]
        await websocket.send_json({"type": "peers", "peers": peers})

        # Notify others about the new peer
        for pid, ws in rooms[room_id].items():
            if pid == client_id:
                continue
            try:
                await ws.send_json({"type": "new-peer", "peer": {"id": client_id, "name": name, "role": role}})
            except Exception:
                pass

        # Main receive loop - forward signaling messages to targets
        while True:
            msg = await websocket.receive_json()
            mtype = msg.get("type")
            if mtype in ("offer", "answer", "candidate"):
                target = msg.get("to")
                if not target:
                    continue
                target_ws = rooms[room_id].get(target)
                if target_ws:
                    # attach sender id and forward
                    payload = {**msg, "from": client_id}
                    await target_ws.send_json(payload)
            else:
                # ignore unknown message types for now
                pass

    except WebSocketDisconnect:
        # Remove client and notify others
        if room_id in rooms and client_id in rooms[room_id]:
            del rooms[room_id][client_id]
        if client_id in clients:
            del clients[client_id]

        # notify remaining peers
        for pid, ws in list(rooms.get(room_id, {}).items()):
            try:
                await ws.send_json({"type": "peer-left", "id": client_id})
            except Exception:
                pass

        # cleanup empty room
        if room_id in rooms and not rooms[room_id]:
            del rooms[room_id]
    except Exception:
        try:
            await websocket.close()
        except Exception:
            pass
